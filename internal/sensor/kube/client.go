// Package kube is the sensor agent's minimal Kubernetes API client and
// node inventory (docs/e05-sensor-contract.md sections 3 and 8): list and
// watch of this node's pods with relist after resource-version expiry, the
// node's UID and boot ID, namespace UIDs and the cluster incarnation. It
// decodes only identity and lifetime fields; full pod specifications and
// environment values are never decoded or kept. It uses net/http directly
// (no client library) and only the credentials it is given; it never reads
// a kubeconfig.
package kube

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// Config locates the API server. In a pod, InCluster fills it from the
// service account mount.
type Config struct {
	Server    string // https://host:port
	TokenFile string // re-read on every request (projected tokens rotate)
	CAFile    string
	// Transport overrides the HTTP transport (tests).
	Transport http.RoundTripper
}

// InCluster returns the in-pod configuration.
func InCluster() (Config, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return Config{}, errors.New("not running in a Kubernetes pod (KUBERNETES_SERVICE_HOST unset)")
	}
	const sa = "/var/run/secrets/kubernetes.io/serviceaccount/"
	return Config{Server: "https://" + host + ":" + port, TokenFile: sa + "token", CAFile: sa + "ca.crt"}, nil
}

// Client is a minimal API client.
type Client struct {
	cfg  Config
	http *http.Client
	// CAFingerprint is the SHA-256 of the API server CA certificate (DER).
	CAFingerprint string
	mu            sync.Mutex
	token         string
	tokenRead     time.Time
}

// Timeouts of the default transport and of requests other than watches.
// Found live (KS-19): agents that started a second before kube-proxy had
// programmed the API service waited ~2.5 min on the kernel's connect
// retries before failing. Watches stream until their server-side timeout,
// so for them only connecting, the handshake and the response headers are
// bounded; other requests are bounded as a whole.
var (
	dialTimeout      = 10 * time.Second
	handshakeTimeout = 10 * time.Second
	headerTimeout    = 30 * time.Second
	requestTimeout   = time.Minute
)

// New creates a client.
func New(cfg Config) (*Client, error) {
	c := &Client{cfg: cfg}
	tr := cfg.Transport
	if tr == nil {
		pemBytes, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("cluster CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("cluster CA file holds no certificate")
		}
		block, _ := pem.Decode(pemBytes)
		sum := sha256.Sum256(block.Bytes)
		c.CAFingerprint = hex.EncodeToString(sum[:])
		tr = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, Proxy: nil, IdleConnTimeout: 90 * time.Second,
			DialContext: (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext, TLSHandshakeTimeout: handshakeTimeout, ResponseHeaderTimeout: headerTimeout}
	}
	c.http = &http.Client{Transport: tr}
	return c, nil
}

func (c *Client) bearer() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cfg.TokenFile == "" {
		return "", nil
	}
	if c.token != "" && time.Since(c.tokenRead) < time.Minute {
		return c.token, nil
	}
	data, err := os.ReadFile(c.cfg.TokenFile)
	if err != nil {
		return "", fmt.Errorf("service account token: %w", err)
	}
	c.token, c.tokenRead = strings.TrimSpace(string(data)), time.Now()
	return c.token, nil
}

// StatusError is an API error response.
type StatusError struct {
	Code    int
	Reason  string
	Message string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("kubernetes API %d %s: %s", e.Code, e.Reason, e.Message)
}

// IsGone reports a 410 (resource version expired).
func IsGone(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Code == http.StatusGone
}

// IsForbidden reports a 403.
func IsForbidden(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Code == http.StatusForbidden
}

// UserAgent identifies the agent's API requests (and so its entries in the
// API server's audit log).
const UserAgent = "drost-sentry-sensor"

func (c *Client) do(ctx context.Context, path string, q url.Values) (*http.Response, error) {
	return c.doAs(ctx, path, q, UserAgent)
}

func (c *Client) doAs(ctx context.Context, path string, q url.Values, userAgent string) (*http.Response, error) {
	u := c.cfg.Server + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if tok, err := c.bearer(); err != nil {
		return nil, err
	} else if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		var st struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		}
		json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&st)
		return nil, &StatusError{Code: resp.StatusCode, Reason: st.Reason, Message: st.Message}
	}
	return resp, nil
}

// Get decodes one object.
func (c *Client) Get(ctx context.Context, path string, out any) error {
	return c.GetAs(ctx, path, UserAgent, out)
}

// GetAs is Get with a request-specific user agent (an audit probe marks
// its request so it can recognize it in the audit log).
func (c *Client) GetAs(ctx context.Context, path, userAgent string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	resp, err := c.doAs(ctx, path, nil, userAgent)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out)
}

// ObjectMeta is the metadata Sentry reads.
type ObjectMeta struct {
	UID               string            `json:"uid"`
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace"`
	ResourceVersion   string            `json:"resourceVersion"`
	DeletionTimestamp *time.Time        `json:"deletionTimestamp"`
	OwnerReferences   []OwnerRefMeta    `json:"ownerReferences"`
	Labels            map[string]string `json:"labels"`
}

// OwnerRefMeta is an owner reference.
type OwnerRefMeta struct {
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Controller *bool  `json:"controller"`
}

type containerState struct {
	Running *struct {
		StartedAt time.Time `json:"startedAt"`
	} `json:"running"`
	Terminated *struct {
		StartedAt   time.Time `json:"startedAt"`
		FinishedAt  time.Time `json:"finishedAt"`
		ContainerID string    `json:"containerID"`
	} `json:"terminated"`
}

// ContainerStatus is the part of a container status Sentry reads.
type ContainerStatus struct {
	Name         string         `json:"name"`
	ContainerID  string         `json:"containerID"`
	RestartCount int            `json:"restartCount"`
	ImageID      string         `json:"imageID"`
	State        containerState `json:"state"`
	LastState    containerState `json:"lastState"`
}

// Pod is the part of a pod Sentry reads: identity, node, phase, addresses
// and container instances. Spec beyond the node name is never decoded.
type Pod struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		NodeName string `json:"nodeName"`
	} `json:"spec"`
	Status struct {
		Phase  string `json:"phase"`
		PodIPs []struct {
			IP string `json:"ip"`
		} `json:"podIPs"`
		ContainerStatuses     []ContainerStatus `json:"containerStatuses"`
		InitContainerStatuses []ContainerStatus `json:"initContainerStatuses"`
	} `json:"status"`
}

// Node is the part of a node Sentry reads.
type Node struct {
	Metadata ObjectMeta `json:"metadata"`
	Status   struct {
		NodeInfo struct {
			BootID                  string `json:"bootID"`
			KernelVersion           string `json:"kernelVersion"`
			ContainerRuntimeVersion string `json:"containerRuntimeVersion"`
			KubeletVersion          string `json:"kubeletVersion"`
			Architecture            string `json:"architecture"`
			OSImage                 string `json:"osImage"`
		} `json:"nodeInfo"`
	} `json:"status"`
}

// ClusterIncarnation returns the cluster incarnation ID (CA fingerprint
// and kube-system namespace UID).
func (c *Client) ClusterIncarnation(ctx context.Context) (string, string, error) {
	var ns struct {
		Metadata ObjectMeta `json:"metadata"`
	}
	if err := c.Get(ctx, "/api/v1/namespaces/kube-system", &ns); err != nil {
		return "", "", err
	}
	if !contract.ValidKubeUID(ns.Metadata.UID) {
		return "", "", fmt.Errorf("kube-system namespace UID %q is not a UID", ns.Metadata.UID)
	}
	if c.CAFingerprint == "" {
		return "", "", errors.New("no verified API server CA to anchor the cluster incarnation")
	}
	return contract.ClusterIncarnation(c.CAFingerprint, ns.Metadata.UID), ns.Metadata.UID, nil
}

// PodEvent is one watch event.
type PodEvent struct {
	Type string // ADDED | MODIFIED | DELETED | BOOKMARK
	Pod  Pod
}

// ListPods lists the pods matching fieldSelector and returns the list's
// resource version.
func (c *Client) ListPods(ctx context.Context, fieldSelector string) ([]Pod, string, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	q := url.Values{}
	if fieldSelector != "" {
		q.Set("fieldSelector", fieldSelector)
	}
	resp, err := c.do(ctx, "/api/v1/pods", q)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	var list struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
		Items []Pod `json:"items"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<20)).Decode(&list); err != nil {
		return nil, "", err
	}
	return list.Items, list.Metadata.ResourceVersion, nil
}

// WatchPods streams pod events from resourceVersion until ctx ends, the
// server closes the watch, or an error (a 410 means relist).
func (c *Client) WatchPods(ctx context.Context, fieldSelector, resourceVersion string, fn func(PodEvent) error) (string, error) {
	return c.watchPods(ctx, fieldSelector, resourceVersion, fn, nil)
}

func (c *Client) watchPods(ctx context.Context, fieldSelector, resourceVersion string, fn func(PodEvent) error, opened func()) (string, error) {
	q := url.Values{"watch": {"1"}, "resourceVersion": {resourceVersion}, "allowWatchBookmarks": {"true"}, "timeoutSeconds": {"300"}}
	if fieldSelector != "" {
		q.Set("fieldSelector", fieldSelector)
	}
	resp, err := c.do(ctx, "/api/v1/pods", q)
	if err != nil {
		return resourceVersion, err
	}
	defer resp.Body.Close()
	if opened != nil {
		opened()
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	rv := resourceVersion
	for sc.Scan() {
		var ev struct {
			Type   string          `json:"type"`
			Object json.RawMessage `json:"object"`
		}
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			return rv, fmt.Errorf("watch event does not decode: %w", err)
		}
		if ev.Type == "ERROR" {
			var st struct {
				Code    int    `json:"code"`
				Reason  string `json:"reason"`
				Message string `json:"message"`
			}
			json.Unmarshal(ev.Object, &st)
			return rv, &StatusError{Code: st.Code, Reason: st.Reason, Message: st.Message}
		}
		var p Pod
		if err := json.Unmarshal(ev.Object, &p); err != nil {
			return rv, fmt.Errorf("watch object does not decode: %w", err)
		}
		if p.Metadata.ResourceVersion != "" {
			rv = p.Metadata.ResourceVersion
		}
		if ev.Type == "BOOKMARK" {
			continue
		}
		if err := fn(PodEvent{Type: ev.Type, Pod: p}); err != nil {
			return rv, err
		}
	}
	if err := sc.Err(); err != nil && ctx.Err() == nil {
		return rv, err
	}
	return rv, nil
}
