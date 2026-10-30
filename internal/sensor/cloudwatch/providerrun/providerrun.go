// Package providerrun is the KS-18 EKS audit provider run: it reads one
// cluster's CloudWatch Logs audit group with the production reader under
// the owner's written authorization record, and enforces that record at
// the request boundary. Every HTTP request (CloudWatch Logs, STS, the
// credentials endpoint) passes a meter before it is sent: only the
// authorized hosts, actions and log groups, within the request cap, the
// spend ceiling and the run's deadline (retries and pagination included).
// The run reads only. It is qualification tooling, imported by tests, not
// by the agent.
package providerrun

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/drost-ai/sentry/internal/sensor/cloudwatch"
)

// AuthorizationFormat identifies an authorization record.
const AuthorizationFormat = "drost.sentry.e05-eks-authorization.v1"

// Hard bounds no authorization record may exceed.
const (
	MaxMinutesBound         = 120
	MaxRequestsBound        = 10000
	MaxRequestsPerSecBound  = 5
	MaxSpendCeilingUSDBound = 20
)

// Authorization is the owner's written authorization of one provider run:
// the account, region, cluster and log groups it may read, its window and
// its request, time and spend bounds.
type Authorization struct {
	Format    string `json:"format"`
	AccountID string `json:"account_id"`
	Region    string `json:"region"`
	Cluster   string `json:"cluster_name"`
	// LogGroup is the cluster's audit group, /aws/eks/<cluster>/cluster.
	LogGroup string `json:"log_group"`
	// NegativeLogGroup is a group of the same account the reader role must
	// not read; the run asks for it once and expects a denial.
	NegativeLogGroup string    `json:"negative_log_group"`
	ReaderRoleARN    string    `json:"reader_role_arn"`
	WindowStart      time.Time `json:"window_start"`
	WindowEnd        time.Time `json:"window_end"`
	// PollMinutes of polling with the production reader; OverlapMinutes is
	// its overlap. The settled rescan covers the polled time minus the
	// overlap, so PollMinutes must exceed it.
	PollMinutes          int     `json:"poll_minutes"`
	OverlapMinutes       int     `json:"overlap_minutes"`
	MaxMinutes           int     `json:"max_minutes"`
	MaxRequests          int     `json:"max_requests"`
	MaxRequestsPerSecond float64 `json:"max_requests_per_second"`
	SpendCeilingUSD      float64 `json:"spend_ceiling_usd"`
	// PricePerRequestUSD is the owner's cost estimate per AWS request.
	PricePerRequestUSD float64 `json:"price_per_request_usd"`
	ApprovedBy         string  `json:"approved_by"`
}

var (
	accountRE = regexp.MustCompile(`^[0-9]{12}$`)
	regionRE  = regexp.MustCompile(`^[a-z]{2}(-gov)?-[a-z]+-[0-9]$`)
	clusterRE = regexp.MustCompile(`^[0-9A-Za-z][A-Za-z0-9\-_]{0,99}$`)
	groupRE   = regexp.MustCompile(`^[\.\-_/#A-Za-z0-9]{1,512}$`)
	roleRE    = regexp.MustCompile(`^arn:aws[a-z\-]*:iam::([0-9]{12}):role/(?:[\w+=,.@-]+/)*([\w+=,.@-]{1,64})$`)
)

// LoadAuthorization reads and validates an authorization record at now.
func LoadAuthorization(path string, now time.Time) (*Authorization, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseAuthorization(data, now)
}

// ParseAuthorization decodes and validates an authorization record at now.
func ParseAuthorization(data []byte, now time.Time) (*Authorization, error) {
	var a Authorization
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("authorization record: %w", err)
	}
	return &a, a.Validate(now)
}

// Validate checks the record's scope and bounds, and that now lies in its
// window with room for the run.
func (a *Authorization) Validate(now time.Time) error {
	role := roleRE.FindStringSubmatch(a.ReaderRoleARN)
	switch {
	case a.Format != AuthorizationFormat:
		return fmt.Errorf("format must be %s", AuthorizationFormat)
	case !accountRE.MatchString(a.AccountID):
		return errors.New("account_id must be 12 digits")
	case !regionRE.MatchString(a.Region):
		return fmt.Errorf("region %q is not a region", a.Region)
	case !clusterRE.MatchString(a.Cluster):
		return fmt.Errorf("cluster_name %q is not a cluster name", a.Cluster)
	case a.LogGroup != "/aws/eks/"+a.Cluster+"/cluster":
		return fmt.Errorf("log_group must be the cluster's audit group /aws/eks/%s/cluster", a.Cluster)
	case !groupRE.MatchString(a.NegativeLogGroup) || a.NegativeLogGroup == a.LogGroup:
		return errors.New("negative_log_group must be another log group of the account")
	case role == nil || role[1] != a.AccountID:
		return errors.New("reader_role_arn must be an IAM role of the authorized account")
	case strings.TrimSpace(a.ApprovedBy) == "" || strings.Contains(a.ApprovedBy, "TO AUTHORIZE"):
		return errors.New("approved_by must name the account owner who authorized the run")
	case a.MaxMinutes <= 0 || a.MaxMinutes > MaxMinutesBound:
		return fmt.Errorf("max_minutes must be 1 to %d", MaxMinutesBound)
	case a.OverlapMinutes <= 0 || a.OverlapMinutes > 30:
		return errors.New("overlap_minutes must be 1 to 30")
	case a.PollMinutes < a.OverlapMinutes+2:
		return errors.New("poll_minutes must exceed overlap_minutes by at least 2 (the settled rescan needs a window)")
	case a.PollMinutes+5 > a.MaxMinutes:
		return errors.New("max_minutes must leave 5 minutes after polling for the identity check, the marker and the rescan")
	case a.MaxRequests <= 0 || a.MaxRequests > MaxRequestsBound:
		return fmt.Errorf("max_requests must be 1 to %d", MaxRequestsBound)
	case a.MaxRequestsPerSecond <= 0 || a.MaxRequestsPerSecond > MaxRequestsPerSecBound:
		return fmt.Errorf("max_requests_per_second must be above 0 and at most %d", MaxRequestsPerSecBound)
	case a.SpendCeilingUSD <= 0 || a.SpendCeilingUSD > MaxSpendCeilingUSDBound:
		return fmt.Errorf("spend_ceiling_usd must be above 0 and at most %d", MaxSpendCeilingUSDBound)
	case a.PricePerRequestUSD < 0:
		return errors.New("price_per_request_usd must not be negative")
	case !a.WindowEnd.After(a.WindowStart) || a.WindowEnd.Sub(a.WindowStart) > 24*time.Hour:
		return errors.New("the window must end after it starts and last at most 24 hours")
	case now.Before(a.WindowStart) || now.After(a.WindowEnd):
		return fmt.Errorf("now (%s) is outside the authorized window %s to %s", now.Format(time.RFC3339), a.WindowStart.Format(time.RFC3339), a.WindowEnd.Format(time.RFC3339))
	case a.WindowEnd.Sub(now) < time.Duration(a.PollMinutes+5)*time.Minute:
		return errors.New("the window does not leave room for the run")
	}
	return nil
}

// RoleName is the reader role's name.
func (a *Authorization) RoleName() string {
	if m := roleRE.FindStringSubmatch(a.ReaderRoleARN); m != nil {
		return m[2]
	}
	return ""
}

// ErrBudget refuses a request outside the authorization: another host,
// action or log group, or beyond the request cap, the spend ceiling or the
// deadline. The request is never sent.
var ErrBudget = fmt.Errorf("%w: refused by the run's authorization", cloudwatch.ErrNotAdmitted)

// Meter admits every HTTP request of a run.
type Meter struct {
	a        *Authorization
	deadline time.Time
	hosts    map[string]bool
	clock    func() time.Time

	mu       sync.Mutex
	requests int
	refused  []string
}

// NewMeter meters a run that ends at deadline and may reach hosts.
func NewMeter(a *Authorization, deadline time.Time, hosts []string, clock func() time.Time) *Meter {
	m := &Meter{a: a, deadline: deadline, hosts: map[string]bool{}, clock: clock}
	for _, h := range hosts {
		m.hosts[h] = true
	}
	return m
}

// Usage is what a run consumed.
type Usage struct {
	Requests int      `json:"requests"`
	SpendUSD float64  `json:"estimated_spend_usd"`
	Refused  []string `json:"refused"`
}

// Usage returns the meter's account.
func (m *Meter) Usage() Usage {
	m.mu.Lock()
	defer m.mu.Unlock()
	return Usage{Requests: m.requests, SpendUSD: float64(m.requests) * m.a.PricePerRequestUSD, Refused: append([]string(nil), m.refused...)}
}

func (m *Meter) refuse(why string) error {
	m.refused = append(m.refused, why)
	return fmt.Errorf("%w: %s", ErrBudget, why)
}

// admit checks one request before it is sent.
func (m *Meter) admit(r *http.Request) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case !m.hosts[r.URL.Host]:
		return m.refuse("host " + r.URL.Host + " is not an authorized endpoint")
	case !m.clock().Before(m.deadline):
		return m.refuse("past the run's deadline")
	case m.requests >= m.a.MaxRequests:
		return m.refuse(fmt.Sprintf("request cap %d reached", m.a.MaxRequests))
	case float64(m.requests+1)*m.a.PricePerRequestUSD > m.a.SpendCeilingUSD:
		return m.refuse(fmt.Sprintf("spend ceiling %.2f USD reached", m.a.SpendCeilingUSD))
	}
	if err := m.action(r); err != nil {
		return m.refuse(err.Error())
	}
	m.requests++
	return nil
}

// action allows reads only: FilterLogEvents on the authorized groups,
// STS GetCallerIdentity and AssumeRoleWithWebIdentity, and the container
// credentials endpoint's GET.
func (m *Meter) action(r *http.Request) error {
	var body []byte
	if r.Body != nil && r.GetBody != nil {
		rc, err := r.GetBody()
		if err != nil {
			return err
		}
		body, _ = io.ReadAll(io.LimitReader(rc, 1<<20))
		rc.Close()
	}
	switch {
	case strings.HasPrefix(r.URL.Host, "logs."), r.Header.Get("X-Amz-Target") != "":
		if r.Header.Get("X-Amz-Target") != cloudwatch.APIVersion+".FilterLogEvents" {
			return fmt.Errorf("action %q is not authorized", r.Header.Get("X-Amz-Target"))
		}
		var in cloudwatch.FilterInput
		if json.Unmarshal(body, &in) != nil || (in.LogGroupName != m.a.LogGroup && in.LogGroupName != m.a.NegativeLogGroup) {
			return fmt.Errorf("log group %q is not authorized", in.LogGroupName)
		}
	case r.Method == http.MethodPost:
		form, err := url.ParseQuery(string(body))
		if err != nil {
			return err
		}
		if a := form.Get("Action"); a != "GetCallerIdentity" && a != "AssumeRoleWithWebIdentity" {
			return fmt.Errorf("STS action %q is not authorized", a)
		}
	case r.Method != http.MethodGet:
		return fmt.Errorf("method %s is not authorized", r.Method)
	}
	return nil
}

// Transport wraps base with the meter.
func (m *Meter) Transport(base http.RoundTripper) http.RoundTripper {
	return roundTripper(func(r *http.Request) (*http.Response, error) {
		if err := m.admit(r); err != nil {
			return nil, err
		}
		return base.RoundTrip(r)
	})
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Deps are a run's connections; tests replace them.
type Deps struct {
	// Base is the transport the meter wraps.
	Base http.RoundTripper
	// Credentials builds the credential provider on the metered client.
	Credentials func(hc *http.Client) (cloudwatch.Provider, error)
	// LogsEndpoint and STSEndpoint override the region's endpoints.
	LogsEndpoint, STSEndpoint string
	// ExtraHosts are further hosts the credentials provider may reach
	// (the container credentials endpoint).
	ExtraHosts []string
	// Marker causes one known audit event naming name (a read of an
	// absent ConfigMap through the cluster's API server).
	Marker func(ctx context.Context, name string) error
	Clock  func() time.Time
	Sleep  func(ctx context.Context, d time.Duration) error
	// PollInterval is the gap between polls (default 10 s).
	PollInterval time.Duration
}

// Report is the run's record: no credential, message body or event
// content.
type Report struct {
	Format        string             `json:"format"`
	Authorization map[string]any     `json:"authorization"`
	StartedAt     time.Time          `json:"started_at"`
	EndedAt       time.Time          `json:"ended_at"`
	Deadline      time.Time          `json:"deadline"`
	Identity      map[string]any     `json:"identity"`
	NegativeScope map[string]any     `json:"negative_scope"`
	Marker        map[string]any     `json:"marker"`
	Polls         []map[string]any   `json:"polls"`
	Delivered     int                `json:"delivered_events"`
	ProviderDelay map[string]float64 `json:"provider_delay_s"`
	ReceiptDelay  map[string]float64 `json:"receipt_after_availability_s"`
	Rescan        map[string]any     `json:"rescan"`
	Usage         Usage              `json:"usage"`
	Client        cloudwatch.Stats   `json:"client"`
	Failures      []string           `json:"failures"`
	Passed        bool               `json:"passed"`
}

func (r *Report) fail(format string, a ...any) {
	r.Failures = append(r.Failures, fmt.Sprintf(format, a...))
}

func endpointHost(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil {
		return ""
	}
	return u.Host
}

// Run carries out an authorized run. It always returns its report; the
// run passed when the report says so: the caller is the authorized account
// and role, the other group was denied, the run's own marker event and at
// least one event were delivered, and the settled rescan found no event
// the run never delivered.
func Run(ctx context.Context, a *Authorization, d Deps) *Report {
	if d.Clock == nil {
		d.Clock = time.Now
	}
	if d.Sleep == nil {
		d.Sleep = func(ctx context.Context, dur time.Duration) error {
			t := time.NewTimer(dur)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	if d.PollInterval <= 0 {
		d.PollInterval = 10 * time.Second
	}
	if d.Base == nil {
		d.Base = http.DefaultTransport
	}
	start := d.Clock()
	deadline := start.Add(time.Duration(a.MaxMinutes) * time.Minute)
	if a.WindowEnd.Before(deadline) {
		deadline = a.WindowEnd
	}
	rep := &Report{Format: "drost.sentry.e05-eks-audit-run.v2", StartedAt: start.UTC(), Deadline: deadline.UTC(), ProviderDelay: map[string]float64{}, ReceiptDelay: map[string]float64{},
		Authorization: map[string]any{"account_id": a.AccountID, "region": a.Region, "cluster_name": a.Cluster, "log_group": a.LogGroup, "negative_log_group": a.NegativeLogGroup,
			"reader_role_arn": a.ReaderRoleARN, "window_start": a.WindowStart, "window_end": a.WindowEnd, "approved_by": a.ApprovedBy,
			"bounds": map[string]any{"max_minutes": a.MaxMinutes, "max_requests": a.MaxRequests, "max_requests_per_second": a.MaxRequestsPerSecond, "spend_ceiling_usd": a.SpendCeilingUSD}}}
	defer func() { rep.EndedAt = d.Clock().UTC(); rep.Passed = len(rep.Failures) == 0 }()
	if err := a.Validate(start); err != nil {
		rep.fail("authorization: %v", err)
		return rep
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	logs := d.LogsEndpoint
	if logs == "" {
		logs = "https://logs." + a.Region + ".amazonaws.com/"
	}
	sts := d.STSEndpoint
	if sts == "" {
		sts = "https://sts." + a.Region + ".amazonaws.com/"
	}
	meter := NewMeter(a, deadline, append([]string{endpointHost(logs), endpointHost(sts)}, d.ExtraHosts...), d.Clock)
	hc := &http.Client{Transport: meter.Transport(d.Base), Timeout: time.Minute}
	defer func() { rep.Usage = meter.Usage() }()
	creds, err := d.Credentials(hc)
	if err != nil {
		rep.fail("credentials: %v", err)
		return rep
	}
	client := &cloudwatch.Client{Region: a.Region, Endpoint: d.LogsEndpoint, Creds: creds, HTTP: hc, RequestsPerSecond: a.MaxRequestsPerSecond, Clock: d.Clock, Sleep: d.Sleep}
	defer func() { rep.Client = client.Stats() }()

	// Identity: the authorized account and reader role, before any read.
	arn, account, err := callerIdentity(ctx, hc, sts, creds, a.Region, d.Clock())
	rep.Identity = map[string]any{"arn": arn, "account": account}
	if err != nil {
		rep.fail("caller identity: %v", err)
		return rep
	}
	if account != a.AccountID || !strings.Contains(arn, ":assumed-role/"+a.RoleName()+"/") && !strings.HasSuffix(arn, ":role/"+a.RoleName()) {
		rep.fail("the credentials are %s of account %s, not the authorized reader role %s", arn, account, a.ReaderRoleARN)
		return rep
	}

	// Negative scope, inside the authorization: the other group is denied.
	_, err = client.FilterLogEvents(ctx, cloudwatch.FilterInput{LogGroupName: a.NegativeLogGroup, StartTime: start.Add(-time.Minute).UnixMilli(), EndTime: start.UnixMilli(), Limit: 1})
	var ae *cloudwatch.APIError
	denied := errors.As(err, &ae) && ae.Type == "AccessDeniedException"
	rep.NegativeScope = map[string]any{"group": a.NegativeLogGroup, "denied": denied, "error_type": typeOf(err)}
	if !denied {
		rep.fail("the reader role was not denied the other group (%s)", typeOf(err))
	}

	// Positive evidence: the run's own marker request.
	marker := "e05-ks18-" + randomHex(6)
	markerAt := d.Clock()
	err = d.Marker(ctx, marker)
	rep.Marker = map[string]any{"name": marker, "requested_at": markerAt.UTC(), "error": errString(err)}
	if err != nil {
		rep.fail("marker request: %v", err)
	}

	overlap := time.Duration(a.OverlapMinutes) * time.Minute
	cfg := cloudwatch.Config{LogGroup: a.LogGroup, Overlap: overlap, Lookback: overlap + 5*time.Minute}
	r, err := cloudwatch.NewReader(cfg, client, nil)
	if err != nil {
		rep.fail("reader: %v", err)
		return rep
	}
	pollEnd := start.Add(time.Duration(a.PollMinutes) * time.Minute)
	delivered := map[string]bool{}
	markerSeen := false
	var providerDelay, receiptDelay []float64
	var checkpoint []byte
	restarted := false
	for d.Clock().Before(pollEnd) {
		if !restarted && d.Clock().After(start.Add(time.Duration(a.PollMinutes)*time.Minute/2)) {
			// Checkpoint recovery: a fresh reader from the last commit.
			if r, err = cloudwatch.NewReader(cfg, client, checkpoint); err != nil {
				rep.fail("restart from the checkpoint: %v", err)
				return rep
			}
			restarted = true
		}
		res, err := r.Poll(ctx, d.Clock())
		received := d.Clock()
		if errors.Is(err, ErrBudget) || ctx.Err() != nil {
			rep.fail("polling stopped: %v", err)
			break
		}
		if err != nil {
			rep.Polls = append(rep.Polls, map[string]any{"at": received.UTC(), "error_type": typeOf(err)})
		} else {
			dups := 0
			for _, e := range res.Events {
				if delivered[e.ID] {
					dups++
				}
				delivered[e.ID] = true
				markerSeen = markerSeen || bytes.Contains(e.Message, []byte(marker))
				providerDelay = append(providerDelay, e.Available.Sub(e.Time).Seconds())
				receiptDelay = append(receiptDelay, received.Sub(e.Available).Seconds())
			}
			rep.Polls = append(rep.Polls, map[string]any{"at": received.UTC(), "events": len(res.Events), "pages": res.Pages, "complete": res.Complete, "overlap_rereads": res.Duplicates,
				"delivered_twice": dups, "beyond_overlap": res.BeyondOverlap, "max_delay_s": res.MaxDelay.Seconds(), "after_restart": restarted})
			r.Commit(res)
			checkpoint = res.Checkpoint
		}
		if err := d.Sleep(ctx, d.PollInterval); err != nil {
			rep.fail("polling stopped: %v", err)
			break
		}
	}
	rep.Delivered = len(delivered)
	rep.ProviderDelay, rep.ReceiptDelay = quantiles(providerDelay), quantiles(receiptDelay)
	if len(delivered) == 0 {
		rep.fail("no audit event was delivered")
	}
	if !markerSeen {
		rep.fail("the run's marker event (%s) was not delivered", marker)
	}

	// Completeness: re-scan the window that has had a full overlap to
	// settle and count events the polling run never delivered.
	settledEnd := d.Clock().Add(-overlap)
	missed, scanned, markerScanned, token := 0, 0, false, ""
	for {
		out, err := client.FilterLogEvents(ctx, cloudwatch.FilterInput{LogGroupName: a.LogGroup, LogStreamNamePrefix: cloudwatch.DefaultStreamPrefix,
			StartTime: start.Add(-time.Minute).UnixMilli(), EndTime: settledEnd.UnixMilli(), NextToken: token, Limit: 1000})
		if err != nil {
			rep.fail("settled rescan: %s", typeOf(err))
			break
		}
		for _, e := range out.Events {
			scanned++
			markerScanned = markerScanned || strings.Contains(e.Message, marker)
			if !delivered[e.EventID] {
				missed++
			}
		}
		if out.NextToken == "" || out.NextToken == token {
			break
		}
		token = out.NextToken
	}
	rep.Rescan = map[string]any{"window_start": start.Add(-time.Minute).UTC(), "window_end": settledEnd.UTC(), "scanned": scanned, "never_delivered": missed, "marker_in_window": markerScanned}
	switch {
	case !settledEnd.After(start):
		rep.fail("the settled rescan window is empty")
	case scanned == 0 || !markerScanned:
		rep.fail("the settled rescan holds no known event (scanned %d, marker %v)", scanned, markerScanned)
	}
	if missed > 0 {
		rep.fail("%d events in the settled window were never delivered", missed)
	}
	return rep
}

// callerIdentity asks STS who the credentials are.
func callerIdentity(ctx context.Context, hc *http.Client, endpoint string, p cloudwatch.Provider, region string, now time.Time) (arn, account string, err error) {
	creds, err := p.Retrieve(ctx)
	if err != nil {
		return "", "", err
	}
	body := []byte("Action=GetCallerIdentity&Version=2011-06-15")
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	cloudwatch.Sign(req, body, creds, region, "sts", now)
	resp, err := hc.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("STS answered %d", resp.StatusCode)
	}
	var out struct {
		Result struct {
			Arn     string `xml:"Arn"`
			Account string `xml:"Account"`
		} `xml:"GetCallerIdentityResult"`
	}
	if err := xml.Unmarshal(data, &out); err != nil {
		return "", "", err
	}
	return out.Result.Arn, out.Result.Account, nil
}

func typeOf(err error) string {
	var ae *cloudwatch.APIError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &ae):
		return ae.Type
	case errors.Is(err, ErrBudget):
		return "refused_by_authorization"
	}
	return "transport"
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func quantiles(xs []float64) map[string]float64 {
	if len(xs) == 0 {
		return map[string]float64{}
	}
	sort.Float64s(xs)
	at := func(p float64) float64 { return xs[min(len(xs)-1, int(p*float64(len(xs)-1)+0.5))] }
	return map[string]float64{"n": float64(len(xs)), "p50": at(0.5), "p95": at(0.95), "p99": at(0.99), "max": xs[len(xs)-1]}
}
