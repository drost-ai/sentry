// Package apiclient is a minimal Go client for the platform API, used by the
// gateway's producer and executor and by drostctl. Each client carries one
// principal's token; it never shares credentials between roles.
package apiclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// Client calls the platform API as one principal.
type Client struct {
	base  string
	token string
	http  *http.Client
}

// New creates a client for base (for example http://127.0.0.1:18080).
func New(base, token string, transport http.RoundTripper) *Client {
	if transport == nil {
		transport = &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 8, IdleConnTimeout: 90 * time.Second, ResponseHeaderTimeout: 60 * time.Second}
	}
	return &Client{base: strings.TrimRight(base, "/"), token: token, http: &http.Client{Transport: transport}}
}

// ReadTokenFile loads a token from an owner-only file.
func ReadTokenFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("token file %s must not be accessible by group or other users", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// Error is a decoded API error response.
type Error struct {
	Status int
	Body   contract.ErrorDetail
}

func (e *Error) Error() string {
	return fmt.Sprintf("platform API %d %s: %s", e.Status, e.Body.Code, e.Body.Message)
}

// Code returns the error code of err if it is an API error.
func Code(err error) contract.ErrorCode {
	if e, ok := err.(*Error); ok {
		return e.Body.Code
	}
	return ""
}

// JournalCapacity reports a temporary journal admission refusal. Producers
// retain every record and shrink the next batch so a batch larger than the
// whole producer budget cannot prevent recovery after consumers catch up.
func JournalCapacity(err error) bool {
	e, ok := err.(*Error)
	return ok && e.Status == http.StatusServiceUnavailable && e.Body.Code == contract.ErrUnavailable && e.Body.Details["reason"] == "journal_capacity"
}

// Retryable reports whether a request may succeed if repeated unchanged.
// capability_unavailable (501) is permanent for this platform build:
// repeating the request cannot succeed until the platform is upgraded.
func Retryable(err error) bool {
	e, ok := err.(*Error)
	if !ok {
		return true // transport errors
	}
	if e.Body.Code == contract.ErrCapabilityUnavailable {
		return false
	}
	return e.Status >= 500 || e.Status == http.StatusTooManyRequests
}

// Capabilities reads the platform's capability discovery document.
func (c *Client) Capabilities(ctx context.Context) (contract.Capabilities, error) {
	var out contract.Capabilities
	err := c.Do(ctx, "GET", "/v1/capabilities", nil, &out)
	return out, err
}

// Do sends a JSON request and decodes a JSON response into out (if non-nil).
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.send(req, out)
}

func (c *Client) send(req *http.Request, out any) error {
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e contract.ErrorBody
		json.Unmarshal(data, &e)
		return &Error{Status: resp.StatusCode, Body: e.Error}
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// RegisterEpoch registers a producer epoch.
func (c *Client) RegisterEpoch(ctx context.Context, epoch string) (contract.ProducerEpoch, error) {
	var out contract.ProducerEpoch
	return out, c.Do(ctx, "POST", "/v1/producer/epochs", contract.ProducerEpochRequest{Epoch: epoch}, &out)
}

// ProducerState reads committed sequences.
func (c *Client) ProducerState(ctx context.Context) (contract.ProducerState, error) {
	var out contract.ProducerState
	return out, c.Do(ctx, "GET", "/v1/producer/state", nil, &out)
}

// UploadBlob streams one body part.
func (c *Client) UploadBlob(ctx context.Context, epoch string, seq uint64, part, sha256 string, size int64, body io.Reader) (contract.BlobReceipt, error) {
	path := fmt.Sprintf("/v1/producer/blobs/%s/%d/%s", url.PathEscape(epoch), seq, url.PathEscape(part))
	req, err := http.NewRequestWithContext(ctx, "PUT", c.base+path, body)
	if err != nil {
		return contract.BlobReceipt{}, err
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Sentry-Content-SHA256", sha256)
	var out contract.BlobReceipt
	return out, c.send(req, &out)
}

// CommitRecord commits a sealed record.
func (c *Client) CommitRecord(ctx context.Context, rec *contract.ProducerRecord) (contract.RecordReceipt, error) {
	var out contract.RecordReceipt
	return out, c.Do(ctx, "POST", "/v1/producer/records", rec, &out)
}

// CommitRecordBatch commits records with one result per record (E03). The
// body is sent as already-encoded JSON (contract.ProducerBatch).
func (c *Client) CommitRecordBatch(ctx context.Context, batch json.RawMessage) (contract.ProducerBatchReceipt, error) {
	var out contract.ProducerBatchReceipt
	return out, c.Do(ctx, "POST", "/v1/producer/record-batches", batch, &out)
}

// PolicySet long-polls the executor's desired policy set.
func (c *Client) PolicySet(ctx context.Context, after uint64, incarnation string, wait time.Duration) (contract.PolicySet, error) {
	var out contract.PolicySet
	path := "/v1/executor/policy-set?after=" + strconv.FormatUint(after, 10) + "&incarnation=" + url.QueryEscape(incarnation) + "&wait=" + strconv.Itoa(int(wait.Seconds()))
	return out, c.Do(ctx, "GET", path, nil, &out)
}

// Ack reports the installed policy set.
func (c *Client) Ack(ctx context.Context, ack contract.ExecutorAck) error {
	return c.Do(ctx, "POST", "/v1/executor/acks", ack, nil)
}

// ReportRouteShapes uploads bounded sanitized in-memory route metadata shapes.
func (c *Client) ReportRouteShapes(ctx context.Context, snap contract.RouteShapeSnapshot) error {
	return c.Do(ctx, "POST", "/v1/targets/"+url.PathEscape(snap.Target)+"/route-shapes", snap, nil)
}
