package emergency

import (
	"bytes"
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
	"time"
)

// FrontDoorStatus is the part of the front door status the operator
// tooling reads (drost.sentry.frontdoor-status.v1).
type FrontDoorStatus struct {
	Format         string    `json:"format"`
	Installation   string    `json:"installation"`
	Target         string    `json:"target"`
	Mode           string    `json:"mode"`
	RetiredThrough uint64    `json:"retired_through"`
	ReceiptKey     PublicKey `json:"receipt_key"`
	Active         *struct {
		RestorationID string    `json:"restoration_id"`
		Generation    uint64    `json:"generation"`
		ExpiresAt     time.Time `json:"expires_at"`
		Connections   int       `json:"connections"`
	} `json:"active,omitempty"`
	Destination struct {
		ID         string `json:"id"`
		Addr       string `json:"addr"`
		ClientAuth string `json:"client_auth"`
		CertSHA256 string `json:"observed_cert_sha256"`
		ProbeError string `json:"probe_error"`
	} `json:"destination"`
	Counters     map[string]int64 `json:"counters"`
	AuditHeadSeq uint64           `json:"audit_head_seq"`
	StatePending bool             `json:"state_pending"`
	// RetiredThroughPending is a generation retired in memory whose state
	// is not yet written (RetiredThrough is the committed one).
	RetiredThroughPending uint64 `json:"retired_through_pending"`
}

// Client talks to a front door's control listener.
type Client struct {
	BaseURL string
	HTTP    *http.Client
}

// NewClient returns a client for the control URL (http://127.0.0.1:port).
func NewClient(base string) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return nil, errors.New("front door control URL must be http://host:port")
	}
	if ip := net.ParseIP(u.Hostname()); u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, errors.New("the front door control listener is reached on host loopback only")
	}
	return &Client{BaseURL: strings.TrimSuffix(base, "/"), HTTP: &http.Client{Timeout: 15 * time.Second}}, nil
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		json.Unmarshal(data, &e)
		return &ControlError{Status: resp.StatusCode, Kind: e.Error, Message: e.Message}
	}
	return json.Unmarshal(data, out)
}

// ControlError is a refusal from the front door.
type ControlError struct {
	Status  int
	Kind    string
	Message string
}

func (e *ControlError) Error() string {
	return fmt.Sprintf("front door %s (%d): %s", e.Kind, e.Status, e.Message)
}

// Status reads the status; probe also checks the destination.
func (c *Client) Status(ctx context.Context, probe bool) (*FrontDoorStatus, error) {
	path := "/v1/status"
	if probe {
		path += "?probe=1"
	}
	var st FrontDoorStatus
	return &st, c.do(ctx, http.MethodGet, path, nil, &st)
}

// Activate sends an activation.
func (c *Client) Activate(ctx context.Context, token string) error {
	var out map[string]any
	return c.do(ctx, http.MethodPost, "/v1/activations", map[string]string{"activation": token}, &out)
}

// Retire sends a retirement and returns the closure receipt.
func (c *Client) Retire(ctx context.Context, token string) (string, error) {
	var out struct {
		Receipt string `json:"receipt"`
	}
	err := c.do(ctx, http.MethodPost, "/v1/retirements", map[string]string{"retirement": token}, &out)
	return out.Receipt, err
}

// Audit reads raw audit lines after seq, exactly as the chain hashes them.
func (c *Client) Audit(ctx context.Context, after uint64) ([][]byte, uint64, error) {
	return c.AuditLines(ctx, after, 1000)
}

// AuditLines reads at most limit (1 to 1000) audit lines after a sequence
// number, byte-exact, and the log's head.
func (c *Client) AuditLines(ctx context.Context, after uint64, limit int) ([][]byte, uint64, error) {
	var out struct {
		Lines   []string `json:"lines"`
		LastSeq uint64   `json:"last_seq"`
		HeadSeq uint64   `json:"head_seq"`
	}
	err := c.do(ctx, http.MethodGet, fmt.Sprintf("/v1/audit?after_seq=%d&limit=%d", after, limit), nil, &out)
	lines := make([][]byte, len(out.Lines))
	for i, l := range out.Lines {
		lines[i] = []byte(l)
	}
	return lines, out.HeadSeq, err
}

// CertFileSHA256 returns the SHA-256 of the first certificate in a PEM file
// (the leaf an operator reviewed for the restoration path).
func CertFileSHA256(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", fmt.Errorf("%s holds no PEM certificate", path)
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return "", err
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), nil
}

// pendingDoc keeps a signed activation or retirement until the front door
// confirmed it, so a lost response or an interrupted command is completed
// by sending the same token again instead of minting a new generation.
type pendingDoc struct {
	Kind          string    `json:"kind"`
	Token         string    `json:"token"`
	RestorationID string    `json:"restoration_id"`
	Generation    uint64    `json:"generation"`
	ExpiresAt     time.Time `json:"expires_at,omitempty"`
}

// ActivateOptions describe an operator restoration command.
type ActivateOptions struct {
	Signer      *Signer
	CertFile    string
	Reason      string
	Duration    time.Duration
	PendingFile string
	// VerifyURL, when set, is requested through the front door after the
	// activation; VerifyAddr is the front door's client address and
	// VerifyCA the CA that issued the application certificate.
	VerifyURL  string
	VerifyAddr string
	VerifyCA   string
	// VerifyClientCert and VerifyClientKey are presented when the
	// application requires a client certificate.
	VerifyClientCert string
	VerifyClientKey  string
}

// ActivateResult reports an activation.
type ActivateResult struct {
	RestorationID    string    `json:"restoration_id"`
	Generation       uint64    `json:"generation"`
	ExpiresAt        time.Time `json:"expires_at"`
	Resumed          bool      `json:"resumed_pending"`
	CommandToTraffic float64   `json:"command_to_verified_traffic_seconds,omitempty"`
	VerifyStatus     int       `json:"verify_status,omitempty"`
	Coverage         string    `json:"coverage"`
}

// Activate opens the restoration path: it reads the front door, signs an
// activation bound to its installation, target, destination, declared
// client authentication and the reviewed certificate, sends it and, when
// asked, verifies traffic through the restored path.
func Activate(ctx context.Context, c *Client, o ActivateOptions) (*ActivateResult, error) {
	start := time.Now()
	res := &ActivateResult{Coverage: "lost: traffic on the restoration path is not captured or enforced by Sentry"}
	var pend pendingDoc
	if data, err := os.ReadFile(o.PendingFile); err == nil {
		if json.Unmarshal(data, &pend) != nil || pend.Kind != "activation" {
			return nil, fmt.Errorf("%s is not a pending activation; inspect and remove it", o.PendingFile)
		}
		res.Resumed = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if pend.Token == "" {
		st, err := c.Status(ctx, true)
		if err != nil {
			return nil, fmt.Errorf("front door status: %w", err)
		}
		if st.Active != nil {
			return nil, fmt.Errorf("restoration %s generation %d is already open until %s", st.Active.RestorationID, st.Active.Generation, st.Active.ExpiresAt.Format(time.RFC3339))
		}
		if st.Destination.ProbeError != "" {
			return nil, fmt.Errorf("restoration destination is not ready: %s", st.Destination.ProbeError)
		}
		want, err := CertFileSHA256(o.CertFile)
		if err != nil {
			return nil, err
		}
		if st.Destination.CertSHA256 != want {
			return nil, fmt.Errorf("restoration destination presents certificate %.16s, not the reviewed %s (%.16s)", st.Destination.CertSHA256, o.CertFile, want)
		}
		now := time.Now().UTC()
		a := Activation{Installation: st.Installation, Target: st.Target, RestorationID: NewRestorationID(), Generation: st.RetiredThrough + 1,
			Destination: st.Destination.ID, ClientAuth: st.Destination.ClientAuth, CertSHA256: want, Reason: o.Reason,
			IssuedAt: now, ExpiresAt: now.Add(o.Duration), KeyID: o.Signer.KeyID}
		if err := a.Validate(); err != nil {
			return nil, err
		}
		tok, err := o.Signer.Sign(ActivationPrefix, a)
		if err != nil {
			return nil, err
		}
		pend = pendingDoc{Kind: "activation", Token: tok, RestorationID: a.RestorationID, Generation: a.Generation, ExpiresAt: a.ExpiresAt}
		data, _ := json.MarshalIndent(pend, "", "  ")
		if err := writePending(o.PendingFile, data); err != nil {
			return nil, err
		}
	}
	if err := c.Activate(ctx, pend.Token); err != nil {
		var ce *ControlError
		if errors.As(err, &ce) && ce.Status == http.StatusForbidden {
			os.Remove(o.PendingFile)
		}
		return nil, err
	}
	os.Remove(o.PendingFile)
	res.RestorationID, res.Generation, res.ExpiresAt = pend.RestorationID, pend.Generation, pend.ExpiresAt
	if o.VerifyURL != "" {
		var certs []tls.Certificate
		if o.VerifyClientCert != "" {
			cert, err := tls.LoadX509KeyPair(o.VerifyClientCert, o.VerifyClientKey)
			if err != nil {
				return res, fmt.Errorf("restoration path opened; verification client certificate: %w", err)
			}
			certs = append(certs, cert)
		}
		code, err := VerifyThrough(ctx, o.VerifyURL, o.VerifyAddr, o.VerifyCA, 60*time.Second, certs...)
		if err != nil {
			return res, fmt.Errorf("restoration path opened but traffic did not verify: %w", err)
		}
		res.VerifyStatus = code
		res.CommandToTraffic = time.Since(start).Seconds()
	}
	return res, nil
}

// EndOptions describe ending a restoration.
type EndOptions struct {
	Signer       *Signer
	PendingFile  string
	FrontDoorKey *PublicKey
}

// EndResult reports a retirement.
type EndResult struct {
	RestorationID     string    `json:"restoration_id"`
	Generation        uint64    `json:"generation"`
	Receipt           string    `json:"receipt"`
	Cause             string    `json:"cause"`
	ConnectionsClosed int       `json:"connections_closed"`
	ClosedAt          time.Time `json:"closed_at"`
	ReceiptVerified   bool      `json:"receipt_verified"`
}

// End retires the open restoration (or the pending retirement of an
// interrupted earlier call) and verifies the closure receipt.
func End(ctx context.Context, c *Client, o EndOptions) (*EndResult, error) {
	var pend pendingDoc
	if data, err := os.ReadFile(o.PendingFile); err == nil {
		if json.Unmarshal(data, &pend) != nil || pend.Kind != "retirement" {
			return nil, fmt.Errorf("%s is not a pending retirement; inspect and remove it", o.PendingFile)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	st, err := c.Status(ctx, false)
	if err != nil {
		return nil, fmt.Errorf("front door status: %w", err)
	}
	if pend.Token == "" {
		if st.Active == nil {
			return nil, errors.New("no restoration is open at the front door")
		}
		r := Retirement{Installation: st.Installation, Target: st.Target, RestorationID: st.Active.RestorationID, Generation: st.Active.Generation,
			RetiredAt: time.Now().UTC(), KeyID: o.Signer.KeyID}
		tok, err := o.Signer.Sign(RetirementPrefix, r)
		if err != nil {
			return nil, err
		}
		pend = pendingDoc{Kind: "retirement", Token: tok, RestorationID: r.RestorationID, Generation: r.Generation}
		data, _ := json.MarshalIndent(pend, "", "  ")
		if err := writePending(o.PendingFile, data); err != nil {
			return nil, err
		}
	}
	receipt, err := c.Retire(ctx, pend.Token)
	if err != nil {
		var ce *ControlError
		if errors.As(err, &ce) && ce.Kind == "pending" {
			return nil, fmt.Errorf("%w; the retirement is kept in %s: run the same end command again once the front door's state directory is writable", err, o.PendingFile)
		}
		return nil, err
	}
	key := st.ReceiptKey
	if o.FrontDoorKey != nil {
		key = *o.FrontDoorKey
	}
	v, err := NewVerifier(RoleFrontDoor, key)
	if err != nil {
		return nil, err
	}
	var cl Closure
	if err := v.Open(ClosurePrefix, receipt, &cl); err != nil {
		return nil, fmt.Errorf("closure receipt: %w", err)
	}
	if cl.RestorationID != pend.RestorationID || cl.Generation != pend.Generation {
		return nil, errors.New("closure receipt names another restoration")
	}
	os.Remove(o.PendingFile)
	return &EndResult{RestorationID: cl.RestorationID, Generation: cl.Generation, Receipt: receipt, Cause: cl.Cause,
		ConnectionsClosed: cl.ConnectionsClosed, ClosedAt: cl.ClosedAt, ReceiptVerified: o.FrontDoorKey != nil}, nil
}

func writePending(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("pending file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// VerifyThrough requests verifyURL over TLS through addr (the front door's
// client address), verifying the server against caFile and the URL's host
// name, until it answers without a 5xx status or the deadline passes.
func VerifyThrough(ctx context.Context, verifyURL, addr, caFile string, within time.Duration, clientCerts ...tls.Certificate) (int, error) {
	u, err := url.Parse(verifyURL)
	if err != nil || u.Scheme != "https" {
		return 0, errors.New("verify URL must be https")
	}
	tc := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12, Certificates: clientCerts}
	if caFile != "" {
		data, err := os.ReadFile(caFile)
		if err != nil {
			return 0, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(data) {
			return 0, fmt.Errorf("%s holds no certificate", caFile)
		}
		tc.RootCAs = pool
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: tc, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", addr)
		}}}
	deadline := time.Now().Add(within)
	var last error
	for time.Now().Before(deadline) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, verifyURL, nil)
		resp, err := client.Do(req)
		if err == nil {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if resp.StatusCode < 500 {
				return resp.StatusCode, nil
			}
			last = fmt.Errorf("answered %s", resp.Status)
		} else {
			last = err
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	return 0, last
}
