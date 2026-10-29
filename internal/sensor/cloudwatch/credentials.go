package cloudwatch

import (
	"context"
	"encoding/json"
	"encoding/xml"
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
)

// Credentials are temporary (or, for development, static) AWS credentials.
// They are never logged or written anywhere.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	// Expires is zero for credentials that do not expire.
	Expires time.Time
}

// Provider supplies credentials.
type Provider interface {
	Retrieve(ctx context.Context) (Credentials, error)
}

// Credential sources the adapter accepts.
const (
	// CredsWebIdentity: IAM roles for service accounts (IRSA), a projected
	// service account token exchanged with STS AssumeRoleWithWebIdentity
	// (AWS_ROLE_ARN, AWS_WEB_IDENTITY_TOKEN_FILE).
	CredsWebIdentity = "web_identity"
	// CredsContainer: EKS Pod Identity or another container credentials
	// endpoint (AWS_CONTAINER_CREDENTIALS_FULL_URI with
	// AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE).
	CredsContainer = "container"
	// CredsEnvironment: static keys from AWS_ACCESS_KEY_ID,
	// AWS_SECRET_ACCESS_KEY and AWS_SESSION_TOKEN (development only).
	CredsEnvironment = "environment"
)

// NewProvider builds the named source from the process environment,
// wrapped in a cache that renews temporary credentials before they expire.
func NewProvider(source, region string, hc *http.Client) (Provider, error) {
	var p Provider
	switch source {
	case CredsWebIdentity:
		role, file := os.Getenv("AWS_ROLE_ARN"), os.Getenv("AWS_WEB_IDENTITY_TOKEN_FILE")
		if role == "" || file == "" {
			return nil, errors.New("web_identity credentials need AWS_ROLE_ARN and AWS_WEB_IDENTITY_TOKEN_FILE (IRSA)")
		}
		session := os.Getenv("AWS_ROLE_SESSION_NAME")
		if session == "" {
			session = "drost-sentry-audit"
		}
		p = &WebIdentity{RoleARN: role, TokenFile: file, SessionName: session, Endpoint: stsEndpoint(region), HTTP: hc}
	case CredsContainer:
		full, file := os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI"), os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")
		if full == "" {
			return nil, errors.New("container credentials need AWS_CONTAINER_CREDENTIALS_FULL_URI")
		}
		if err := checkContainerURI(full); err != nil {
			return nil, err
		}
		p = &Container{URI: full, TokenFile: file, HTTP: hc}
	case CredsEnvironment:
		p = Environment{}
	default:
		return nil, fmt.Errorf("unknown credential source %q (web_identity, container or environment)", source)
	}
	return &Cache{Provider: p}, nil
}

func stsEndpoint(region string) string {
	if strings.HasPrefix(region, "cn-") {
		return "https://sts." + region + ".amazonaws.com.cn/"
	}
	return "https://sts." + region + ".amazonaws.com/"
}

// Environment reads static keys from the environment at each retrieval.
type Environment struct{}

// Retrieve implements Provider.
func (Environment) Retrieve(context.Context) (Credentials, error) {
	c := Credentials{AccessKeyID: os.Getenv("AWS_ACCESS_KEY_ID"), SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"), SessionToken: os.Getenv("AWS_SESSION_TOKEN")}
	if c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return Credentials{}, errors.New("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are not set")
	}
	return c, nil
}

// WebIdentity exchanges a projected service account token for role
// credentials with STS (an unsigned request: the token is the proof).
type WebIdentity struct {
	RoleARN, TokenFile, SessionName, Endpoint string
	HTTP                                      *http.Client
}

type stsResponse struct {
	Result struct {
		Credentials struct {
			AccessKeyID     string `xml:"AccessKeyId"`
			SecretAccessKey string `xml:"SecretAccessKey"`
			SessionToken    string `xml:"SessionToken"`
			Expiration      string `xml:"Expiration"`
		} `xml:"Credentials"`
	} `xml:"AssumeRoleWithWebIdentityResult"`
}

type stsError struct {
	Error struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	} `xml:"Error"`
}

// Retrieve implements Provider.
func (w *WebIdentity) Retrieve(ctx context.Context) (Credentials, error) {
	tok, err := os.ReadFile(w.TokenFile)
	if err != nil {
		return Credentials{}, fmt.Errorf("web identity token: %w", err)
	}
	form := url.Values{"Action": {"AssumeRoleWithWebIdentity"}, "Version": {"2011-06-15"}, "RoleArn": {w.RoleARN},
		"RoleSessionName": {w.SessionName}, "WebIdentityToken": {strings.TrimSpace(string(tok))}, "DurationSeconds": {"3600"}}
	req, err := http.NewRequestWithContext(ctx, "POST", w.Endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Credentials{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	resp, err := client(w.HTTP).Do(req)
	if err != nil {
		return Credentials{}, fmt.Errorf("sts: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return Credentials{}, fmt.Errorf("sts: %w", err)
	}
	return ParseSTS(resp.StatusCode, body)
}

// ParseSTS decodes an AssumeRoleWithWebIdentity response.
func ParseSTS(status int, body []byte) (Credentials, error) {
	if status != http.StatusOK {
		var e stsError
		if xml.Unmarshal(body, &e) == nil && e.Error.Code != "" {
			return Credentials{}, fmt.Errorf("sts: %d %s: %s", status, e.Error.Code, bound(e.Error.Message, 256))
		}
		return Credentials{}, fmt.Errorf("sts: status %d", status)
	}
	var r stsResponse
	if err := xml.Unmarshal(body, &r); err != nil {
		return Credentials{}, fmt.Errorf("sts response: %w", err)
	}
	c := r.Result.Credentials
	exp, err := time.Parse(time.RFC3339, c.Expiration)
	if c.AccessKeyID == "" || c.SecretAccessKey == "" || c.SessionToken == "" || err != nil {
		return Credentials{}, errors.New("sts response holds no complete credentials")
	}
	return Credentials{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken, Expires: exp}, nil
}

// Container reads credentials from a container credentials endpoint (EKS
// Pod Identity), authorized by a token file read at each retrieval.
type Container struct {
	URI, TokenFile string
	HTTP           *http.Client
}

// checkContainerURI accepts https, or plain http only to loopback and the
// EKS Pod Identity / ECS link-local agents.
func checkContainerURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("AWS_CONTAINER_CREDENTIALS_FULL_URI is not a URL")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme != "http" {
		return errors.New("AWS_CONTAINER_CREDENTIALS_FULL_URI must be http(s)")
	}
	ip := net.ParseIP(u.Hostname())
	switch {
	case u.Hostname() == "localhost", ip != nil && ip.IsLoopback(), ip != nil && (ip.Equal(net.ParseIP("169.254.170.2")) || ip.Equal(net.ParseIP("169.254.170.23")) || ip.Equal(net.ParseIP("fd00:ec2::23"))):
		return nil
	}
	return errors.New("plain-http container credentials are accepted only from loopback or the EKS Pod Identity agent")
}

type containerCreds struct {
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	Token           string `json:"Token"`
	Expiration      string `json:"Expiration"`
}

// Retrieve implements Provider.
func (c *Container) Retrieve(ctx context.Context) (Credentials, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.URI, nil)
	if err != nil {
		return Credentials{}, err
	}
	if c.TokenFile != "" {
		tok, err := os.ReadFile(c.TokenFile)
		if err != nil {
			return Credentials{}, fmt.Errorf("container credentials token: %w", err)
		}
		req.Header.Set("Authorization", strings.TrimSpace(string(tok)))
	}
	resp, err := client(c.HTTP).Do(req)
	if err != nil {
		return Credentials{}, fmt.Errorf("container credentials: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return Credentials{}, fmt.Errorf("container credentials: %w", err)
	}
	return ParseContainer(resp.StatusCode, body)
}

// ParseContainer decodes a container credentials endpoint response.
func ParseContainer(status int, body []byte) (Credentials, error) {
	if status != http.StatusOK {
		return Credentials{}, fmt.Errorf("container credentials: status %d", status)
	}
	var r containerCreds
	if err := json.Unmarshal(body, &r); err != nil {
		return Credentials{}, fmt.Errorf("container credentials: %w", err)
	}
	if r.AccessKeyID == "" || r.SecretAccessKey == "" {
		return Credentials{}, errors.New("container credentials response holds no keys")
	}
	c := Credentials{AccessKeyID: r.AccessKeyID, SecretAccessKey: r.SecretAccessKey, SessionToken: r.Token}
	if r.Expiration != "" {
		exp, err := time.Parse(time.RFC3339, r.Expiration)
		if err != nil {
			return Credentials{}, errors.New("container credentials expiration is not RFC 3339")
		}
		c.Expires = exp
	}
	return c, nil
}

// RenewBefore is how long before expiry temporary credentials are renewed.
const RenewBefore = 5 * time.Minute

// Cache holds the last credentials and renews them RenewBefore their
// expiry. A failed renewal keeps the old credentials while they are still
// valid; expired credentials are never used.
type Cache struct {
	Provider Provider
	Clock    func() time.Time

	mu      sync.Mutex
	cur     Credentials
	have    bool
	lastErr error
}

// Retrieve implements Provider.
func (c *Cache) Retrieve(ctx context.Context) (Credentials, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now
	if c.Clock != nil {
		now = c.Clock
	}
	t := now()
	if c.have && (c.cur.Expires.IsZero() || t.Before(c.cur.Expires.Add(-RenewBefore))) {
		return c.cur, nil
	}
	fresh, err := c.Provider.Retrieve(ctx)
	if err != nil {
		c.lastErr = err
		if c.have && !c.cur.Expires.IsZero() && t.Before(c.cur.Expires) {
			return c.cur, nil
		}
		return Credentials{}, err
	}
	c.cur, c.have, c.lastErr = fresh, true, nil
	return fresh, nil
}

// LastError is the most recent renewal failure, if the credentials in use
// could not be renewed.
func (c *Cache) LastError() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastErr
}

func client(hc *http.Client) *http.Client {
	if hc != nil {
		return hc
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func bound(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
