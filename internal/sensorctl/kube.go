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

	"github.com/drost-ai/sentry/internal/contract"
)

// Kube is the operator's Kubernetes API client: reads, create-only
// creates, UID-conditioned server-side apply and UID-conditioned deletes,
// nothing else.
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
	return ParseKubeconfig(data, contextName)
}

// ParseKubeconfig connects with the named context of a kubeconfig in JSON
// form (see LoadKubeconfig).
func ParseKubeconfig(data []byte, contextName string) (*Kube, error) {
	var kc kubeconfig
	if err := json.Unmarshal(data, &kc); err != nil {
		return nil, fmt.Errorf("kubeconfig is not JSON (produce it with `kubectl config view --raw --minify --flatten -o json`): %w", err)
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
	var err error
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

// IsConflict reports a 409 (an object already exists, or a precondition
// failed).
func IsConflict(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Code == http.StatusConflict
}

// OutcomeUnknown reports whether a failed mutation may still have taken
// effect: no response, or a server-side failure after the request was
// accepted. Client errors (4xx) are definite refusals.
func OutcomeUnknown(err error) bool {
	var ae *APIError
	if !errors.As(err, &ae) {
		return true
	}
	return ae.Code >= 500
}

// metadataAccept asks the API server for an object's metadata only
// (PartialObjectMetadata): ownership checks of Secrets never receive their
// data.
const metadataAccept = "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1,application/json"

func (k *Kube) do(ctx context.Context, method, path, ctype string, body []byte, out any) error {
	return k.doAccept(ctx, method, path, ctype, "application/json", body, out)
}

func (k *Kube) doAccept(ctx context.Context, method, path, ctype, accept string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, k.Server+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", accept)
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

// ObjectMeta is the part of an object's metadata ownership checks read.
type ObjectMeta struct {
	UID               string            `json:"uid"`
	Labels            map[string]string `json:"labels"`
	DeletionTimestamp *time.Time        `json:"deletionTimestamp"`
}

// GetMeta reads an object's metadata only.
func (k *Kube) GetMeta(ctx context.Context, path string) (ObjectMeta, error) {
	var obj struct {
		Metadata ObjectMeta `json:"metadata"`
	}
	err := k.doAccept(ctx, http.MethodGet, path, "", metadataAccept, nil, &obj)
	return obj.Metadata, err
}

// Create creates the object at path and fails with a conflict if any
// object of that name exists: the API server, not an earlier read, fences
// an object someone else created meanwhile.
func (k *Kube) Create(ctx context.Context, path string, obj map[string]any) (map[string]any, error) {
	body, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	q := url.Values{"fieldManager": {FieldManager}}
	return out, k.do(ctx, http.MethodPost, path[:strings.LastIndexByte(path, '/')]+"?"+q.Encode(), "application/json", body, &out)
}

// Apply server-side applies an existing object at its path. uid is the
// object's recorded UID: it goes into the applied metadata, so the API
// server refuses the change (the UID is immutable) when the object was
// replaced since it was recorded. drostctl's field ownership is forced:
// the caller has already refused objects drostctl does not own.
func (k *Kube) Apply(ctx context.Context, path, uid string, obj map[string]any) (map[string]any, error) {
	return k.applyAs(ctx, path, uid, obj, FieldManager)
}

func (k *Kube) applyAs(ctx context.Context, path, uid string, obj map[string]any, manager string) (map[string]any, error) {
	if uid == "" {
		return nil, errors.New("server-side apply needs the object's recorded UID")
	}
	withUID := map[string]any{}
	for key, v := range obj {
		withUID[key] = v
	}
	md := map[string]any{}
	if m, ok := obj["metadata"].(map[string]any); ok {
		for key, v := range m {
			md[key] = v
		}
	}
	md["uid"] = uid
	withUID["metadata"] = md
	body, err := json.Marshal(withUID)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	q := url.Values{"fieldManager": {manager}, "force": {"true"}}
	return out, k.do(ctx, http.MethodPatch, path+"?"+q.Encode(), "application/apply-patch+yaml", body, &out)
}

// Delete asks for the deletion of the object at path only if it still has
// uid. An accepted request is not a completed deletion (finalizers and
// background deletion may keep the object): callers confirm absence.
func (k *Kube) Delete(ctx context.Context, path, uid string) error {
	body, _ := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Background", "preconditions": map[string]string{"uid": uid}})
	return k.do(ctx, http.MethodDelete, path, "application/json", body, nil)
}

// Gone reports whether the object recorded with uid no longer exists at
// path (absent, or replaced by another object of the same name).
func (k *Kube) Gone(ctx context.Context, path, uid string) (bool, error) {
	m, err := k.GetMeta(ctx, path)
	if IsNotFound(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return m.UID != uid, nil
}

// ClusterIncarnation names the cluster the context reaches: the API
// server CA and the kube-system namespace UID.
func (k *Kube) ClusterIncarnation(ctx context.Context) (string, error) {
	m, err := k.GetMeta(ctx, "/api/v1/namespaces/kube-system")
	if err != nil {
		return "", fmt.Errorf("kube-system: %w", err)
	}
	return contract.ClusterIncarnation(k.CAFingerprint, m.UID), nil
}
