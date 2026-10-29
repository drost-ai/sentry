// Package sensorctl is the sensor deployment lifecycle behind `drostctl
// sensor` (docs/kubernetes-sensors.md): a typed profile, read-only
// discovery, a reviewable plan whose objects are generated from typed
// structures and bound by digest, apply with drift refusal and ownership
// by UID, verification by probed coverage, status and removal that keeps
// evidence. It runs on the operator's machine with the operator's
// Kubernetes and platform-admin credentials; the agents it deploys hold
// only sensor credentials.
package sensorctl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Kube is the operator's Kubernetes API client: reads, server-side apply
// and UID-conditioned deletes, nothing else.
type Kube struct {
	Server, Context string
	// CAFingerprint is the SHA-256 of the API server CA (DER): with the
	// kube-system UID it names the cluster incarnation.
	CAFingerprint string
	http          *http.Client
	token         string
}

// FieldManager names drostctl's server-side apply changes.
const FieldManager = "drostctl-sensor"

type kubeconfig struct {
	CurrentContext string `json:"current-context"`
	Contexts       []struct {
		Name    string `json:"name"`
		Context struct {
			Cluster string `json:"cluster"`
			User    string `json:"user"`
		} `json:"context"`
	} `json:"contexts"`
	Clusters []struct {
		Name    string `json:"name"`
		Cluster struct {
			Server string `json:"server"`
			CA     string `json:"certificate-authority"`
			CAData string `json:"certificate-authority-data"`
		} `json:"cluster"`
	} `json:"clusters"`
	Users []struct {
		Name string `json:"name"`
		User struct {
			ClientCert     string          `json:"client-certificate"`
			ClientCertData string          `json:"client-certificate-data"`
			ClientKey      string          `json:"client-key"`
			ClientKeyData  string          `json:"client-key-data"`
			Token          string          `json:"token"`
			TokenFile      string          `json:"tokenFile"`
			Exec           json.RawMessage `json:"exec"`
			AuthProvider   json.RawMessage `json:"auth-provider"`
		} `json:"user"`
	} `json:"users"`
}

func dataOrFile(data, file string) ([]byte, error) {
	if data != "" {
		return base64.StdEncoding.DecodeString(data)
	}
	if file != "" {
		return os.ReadFile(file)
	}
	return nil, nil
}

// LoadKubeconfig reads a kubeconfig in JSON form (`kubectl config view
// --raw --minify --flatten -o json`) and connects with the named context
// (the current one when empty). Exec and auth-provider plugins are refused:
// drostctl runs no credential helper.
func LoadKubeconfig(path, contextName string) (*Kube, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var kc kubeconfig
	if err := json.Unmarshal(data, &kc); err != nil {
		return nil, fmt.Errorf("kubeconfig %s is not JSON (produce it with `kubectl config view --raw --minify --flatten -o json`): %w", path, err)
	}
	if contextName == "" {
		contextName = kc.CurrentContext
	}
	var clusterName, userName string
	for _, c := range kc.Contexts {
		if c.Name == contextName {
			clusterName, userName = c.Context.Cluster, c.Context.User
		}
	}
	if clusterName == "" {
		return nil, fmt.Errorf("kubeconfig has no context %q", contextName)
	}
	k := &Kube{Context: contextName}
	var caPEM []byte
	for _, c := range kc.Clusters {
		if c.Name == clusterName {
			k.Server = strings.TrimSuffix(c.Cluster.Server, "/")
			if caPEM, err = dataOrFile(c.Cluster.CAData, c.Cluster.CA); err != nil {
				return nil, fmt.Errorf("cluster CA: %w", err)
			}
		}
	}
	if !strings.HasPrefix(k.Server, "https://") || len(caPEM) == 0 {
		return nil, errors.New("the context's cluster needs an https server and its certificate authority")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("the cluster CA holds no certificate")
	}
	block, _ := pem.Decode(caPEM)
	sum := sha256.Sum256(block.Bytes)
	k.CAFingerprint = hex.EncodeToString(sum[:])
	tlsCfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	for _, u := range kc.Users {
		if u.Name != userName {
			continue
		}
		if len(u.User.Exec) > 0 && string(u.User.Exec) != "null" || len(u.User.AuthProvider) > 0 && string(u.User.AuthProvider) != "null" {
			return nil, errors.New("the context's user needs a credential helper; drostctl runs none (use a client certificate or a token)")
		}
		cert, err := dataOrFile(u.User.ClientCertData, u.User.ClientCert)
		if err != nil {
			return nil, err
		}
		key, err := dataOrFile(u.User.ClientKeyData, u.User.ClientKey)
		if err != nil {
			return nil, err
		}
		if len(cert) > 0 {
			pair, err := tls.X509KeyPair(cert, key)
			if err != nil {
				return nil, fmt.Errorf("client certificate: %w", err)
			}
			tlsCfg.Certificates = []tls.Certificate{pair}
		}
		k.token = u.User.Token
		if u.User.TokenFile != "" {
			t, err := os.ReadFile(u.User.TokenFile)
			if err != nil {
				return nil, err
			}
			k.token = strings.TrimSpace(string(t))
		}
	}
	k.http = &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg, Proxy: nil}, Timeout: 60 * time.Second}
	return k, nil
}

// APIError is a Kubernetes API error status.
type APIError struct {
	Code            int
	Reason, Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("kubernetes API %d %s: %s", e.Code, e.Reason, e.Message)
}

// IsNotFound reports a 404.
func IsNotFound(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Code == http.StatusNotFound
}

// IsForbidden reports a 403.
func IsForbidden(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Code == http.StatusForbidden
}

func (k *Kube) do(ctx context.Context, method, path, ctype string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, k.Server+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", FieldManager)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if k.token != "" {
		req.Header.Set("Authorization", "Bearer "+k.token)
	}
	resp, err := k.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var st struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		}
		json.Unmarshal(data, &st)
		return &APIError{Code: resp.StatusCode, Reason: st.Reason, Message: st.Message}
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Get reads one object (or list) into out.
func (k *Kube) Get(ctx context.Context, path string, out any) error {
	return k.do(ctx, http.MethodGet, path, "", nil, out)
}

// Apply server-side applies an object at its path (forcing drostctl's
// field ownership: the caller has already refused objects drostctl does
// not own) and returns the stored object.
func (k *Kube) Apply(ctx context.Context, path string, obj map[string]any) (map[string]any, error) {
	return k.applyAs(ctx, path, obj, FieldManager)
}

func (k *Kube) applyAs(ctx context.Context, path string, obj map[string]any, manager string) (map[string]any, error) {
	body, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	q := url.Values{"fieldManager": {manager}, "force": {"true"}}
	return out, k.do(ctx, http.MethodPatch, path+"?"+q.Encode(), "application/apply-patch+yaml", body, &out)
}

// Delete deletes the object at path only if it still has uid.
func (k *Kube) Delete(ctx context.Context, path, uid string) error {
	body, _ := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Background", "preconditions": map[string]string{"uid": uid}})
	return k.do(ctx, http.MethodDelete, path, "application/json", body, nil)
}
