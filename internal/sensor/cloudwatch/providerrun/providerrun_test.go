package providerrun_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/sensor/cloudwatch"
	"github.com/drost-ai/sentry/internal/sensor/cloudwatch/cwtest"
	"github.com/drost-ai/sentry/internal/sensor/cloudwatch/providerrun"
)

const account = "111122223333"

type staticCreds struct{}

func (staticCreds) Retrieve(context.Context) (cloudwatch.Credentials, error) {
	return cwtest.Creds, nil
}

// fakeClock advances only when the run sleeps.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *fakeClock) Sleep(_ context.Context, d time.Duration) error {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
	return nil
}

func authorization(now time.Time) *providerrun.Authorization {
	return &providerrun.Authorization{Format: providerrun.AuthorizationFormat, AccountID: account, Region: cwtest.Region, Cluster: "e05-eks",
		LogGroup: "/aws/eks/e05-eks/cluster", NegativeLogGroup: "/aws/eks/other/cluster", ReaderRoleARN: "arn:aws:iam::" + account + ":role/drost-sentry-audit-reader",
		WindowStart: now.Add(-time.Hour), WindowEnd: now.Add(2 * time.Hour), PollMinutes: 14, OverlapMinutes: 10, MaxMinutes: 20,
		MaxRequests: 400, MaxRequestsPerSecond: 5, SpendCeilingUSD: 1, PricePerRequestUSD: 0.0001, ApprovedBy: "Account Owner (test)"}
}

// harness is a provider run against the signature-verifying fixture and
// a fake STS, with the marker landing in the fixture as an audit event.
type harness struct {
	clock    *fakeClock
	logs     *cwtest.Server
	sts      *httptest.Server
	stsArn   string
	marker   func(name string)
	requests int
}

// newHarness starts the fake clock at the present. Run derives its
// deadline from its clock and also bounds its requests by it in real time
// (context.WithDeadline), so a clock anchored at a fixed date fails every
// run once that date plus the run's minutes has passed (QR2-03).
func newHarness(t *testing.T) *harness {
	return newHarnessAt(t, time.Now().UTC().Truncate(time.Second))
}

func newHarnessAt(t *testing.T, now time.Time) *harness {
	h := &harness{clock: &fakeClock{now: now}, stsArn: "arn:aws:sts::" + account + ":assumed-role/drost-sentry-audit-reader/run"}
	h.logs = cwtest.New("/aws/eks/e05-eks/cluster", h.clock.Now)
	h.logs.DenyGroup("/aws/eks/other/cluster")
	t.Cleanup(h.logs.Close)
	h.sts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.Form.Get("Action") != "GetCallerIdentity" || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256") {
			w.WriteHeader(400)
			return
		}
		acct := strings.Split(h.stsArn, ":")[4]
		fmt.Fprintf(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>%s</Arn><UserId>X</UserId><Account>%s</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`, h.stsArn, acct)
	}))
	t.Cleanup(h.sts.Close)
	// The audit pipeline: the marker request becomes an event available
	// 40 s later; background traffic too.
	h.marker = func(name string) {
		at := h.clock.Now()
		h.logs.Put("kube-apiserver-audit-1", "m-"+name, at, at.Add(40*time.Second), `{"kind":"Event","requestURI":"/api/v1/namespaces/default/configmaps/`+name+`"}`)
	}
	for i := 0; i < 30; i++ {
		at := h.clock.Now().Add(time.Duration(i) * 20 * time.Second)
		h.logs.Put("kube-apiserver-audit-1", fmt.Sprintf("bg-%d", i), at, at.Add(30*time.Second), `{"kind":"Event","requestURI":"/healthz"}`)
	}
	return h
}

func (h *harness) deps() providerrun.Deps {
	return providerrun.Deps{
		Credentials:  func(*http.Client) (cloudwatch.Provider, error) { return staticCreds{}, nil },
		LogsEndpoint: h.logs.URL + "/", STSEndpoint: h.sts.URL + "/",
		Marker: func(_ context.Context, name string) error { h.marker(name); return nil },
		Clock:  h.clock.Now, Sleep: h.clock.Sleep, PollInterval: 30 * time.Second,
	}
}

// TestRunDeadlineHoldsInRealTime: the run's deadline bounds its requests
// in real time too. A run whose clock starts past its deadline sends no
// request that completes and fails (the failure the fixed fixture date
// produced once it had passed, kept as QR2-03's control).
func TestRunDeadlineHoldsInRealTime(t *testing.T) {
	h := newHarnessAt(t, time.Now().UTC().Add(-time.Hour).Truncate(time.Second))
	rep := providerrun.Run(context.Background(), authorization(h.clock.Now()), h.deps())
	if rep.Passed || !strings.Contains(strings.Join(rep.Failures, "; "), "context deadline exceeded") {
		t.Fatalf("a run past its deadline: passed %v, failures %v", rep.Passed, rep.Failures)
	}
}

func TestAuthorizedRunPasses(t *testing.T) {
	h := newHarness(t)
	rep := providerrun.Run(context.Background(), authorization(h.clock.Now()), h.deps())
	if !rep.Passed {
		t.Fatalf("failures: %v", rep.Failures)
	}
	if rep.Delivered < 31 || rep.Rescan["marker_in_window"] != true || rep.NegativeScope["denied"] != true || rep.Usage.Requests == 0 || rep.Usage.Requests > 400 {
		t.Fatalf("report: delivered %d, rescan %v, negative %v, usage %+v", rep.Delivered, rep.Rescan, rep.NegativeScope, rep.Usage)
	}
}

// Every way the record can be out of scope refuses the run before any
// request.
func TestAuthorizationValidation(t *testing.T) {
	now := time.Now()
	for name, edit := range map[string]func(a *providerrun.Authorization){
		"format":            func(a *providerrun.Authorization) { a.Format = "x" },
		"account":           func(a *providerrun.Authorization) { a.AccountID = "1234" },
		"region":            func(a *providerrun.Authorization) { a.Region = "mars" },
		"group not cluster": func(a *providerrun.Authorization) { a.LogGroup = "/aws/eks/other/cluster" },
		"negative is own":   func(a *providerrun.Authorization) { a.NegativeLogGroup = a.LogGroup },
		"role of other acct": func(a *providerrun.Authorization) {
			a.ReaderRoleARN = "arn:aws:iam::999999999999:role/r"
		},
		"unapproved":        func(a *providerrun.Authorization) { a.ApprovedBy = "TO AUTHORIZE" },
		"no settled window": func(a *providerrun.Authorization) { a.PollMinutes = a.OverlapMinutes },
		"no room after":     func(a *providerrun.Authorization) { a.MaxMinutes = a.PollMinutes + 1 },
		"too many requests": func(a *providerrun.Authorization) { a.MaxRequests = providerrun.MaxRequestsBound + 1 },
		"too fast":          func(a *providerrun.Authorization) { a.MaxRequestsPerSecond = 50 },
		"too costly":        func(a *providerrun.Authorization) { a.SpendCeilingUSD = 100 },
		"before window":     func(a *providerrun.Authorization) { a.WindowStart = now.Add(time.Minute) },
		"after window": func(a *providerrun.Authorization) {
			a.WindowStart, a.WindowEnd = now.Add(-3*time.Hour), now.Add(-time.Hour)
		},
		"window too short": func(a *providerrun.Authorization) { a.WindowEnd = now.Add(5 * time.Minute) },
	} {
		a := authorization(now)
		edit(a)
		if a.Validate(now) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := authorization(now).Validate(now); err != nil {
		t.Fatal(err)
	}
}

// The meter enforces the request cap at the request boundary: retries
// and pagination count, and the request beyond the cap is never sent.
func TestRequestCapIsEnforcedAcrossRetriesAndPages(t *testing.T) {
	h := newHarness(t)
	h.logs.EmptyPages(3) // every page preceded by three empty ones
	h.logs.Throttle(4)   // and four throttled attempts
	a := authorization(h.clock.Now())
	a.MaxRequests = 12
	rep := providerrun.Run(context.Background(), a, h.deps())
	if rep.Passed || rep.Usage.Requests != 12 || len(rep.Usage.Refused) == 0 {
		t.Fatalf("a capped run: passed %v, requests %d, refused %v", rep.Passed, rep.Usage.Requests, rep.Usage.Refused)
	}
	if served := len(h.logs.Requests()); served > 12 {
		t.Fatalf("the fixture served %d requests beyond the cap", served)
	}
}

// The meter refuses another host, another log group and the spend
// ceiling, and the deadline ends the run.
func TestMeterRefusesOutOfScopeRequests(t *testing.T) {
	now := time.Now()
	a := authorization(now)
	m := providerrun.NewMeter(a, now.Add(time.Minute), []string{"logs.us-west-2.amazonaws.com", "sts.us-west-2.amazonaws.com"}, func() time.Time { return now })
	cl := &http.Client{Transport: m.Transport(roundTripper(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: http.NoBody, Header: http.Header{}}, nil
	}))}
	send := func(host, target, body string) error {
		req, _ := http.NewRequest("POST", "https://"+host+"/", strings.NewReader(body))
		if target != "" {
			req.Header.Set("X-Amz-Target", target)
		}
		resp, err := cl.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := send("logs.us-west-2.amazonaws.com", cloudwatch.APIVersion+".FilterLogEvents", `{"logGroupName":"/aws/eks/e05-eks/cluster"}`); err != nil {
		t.Fatalf("authorized read refused: %v", err)
	}
	for name, err := range map[string]error{
		"another host":     send("logs.eu-west-1.amazonaws.com", cloudwatch.APIVersion+".FilterLogEvents", `{"logGroupName":"/aws/eks/e05-eks/cluster"}`),
		"another group":    send("logs.us-west-2.amazonaws.com", cloudwatch.APIVersion+".FilterLogEvents", `{"logGroupName":"/aws/lambda/x"}`),
		"a write":          send("logs.us-west-2.amazonaws.com", cloudwatch.APIVersion+".PutLogEvents", `{"logGroupName":"/aws/eks/e05-eks/cluster"}`),
		"another STS call": send("sts.us-west-2.amazonaws.com", "", "Action=AssumeRole&Version=2011-06-15"),
	} {
		if !errors.Is(err, providerrun.ErrBudget) {
			t.Errorf("%s: %v", name, err)
		}
	}
	a.SpendCeilingUSD = a.PricePerRequestUSD * 1.5
	if err := send("logs.us-west-2.amazonaws.com", cloudwatch.APIVersion+".FilterLogEvents", `{"logGroupName":"/aws/eks/e05-eks/cluster"}`); !errors.Is(err, providerrun.ErrBudget) {
		t.Errorf("spend ceiling: %v", err)
	}
	late := providerrun.NewMeter(authorization(now), now, []string{"logs.us-west-2.amazonaws.com"}, func() time.Time { return now })
	lc := &http.Client{Transport: late.Transport(http.DefaultTransport)}
	req, _ := http.NewRequest("POST", "https://logs.us-west-2.amazonaws.com/", strings.NewReader(`{"logGroupName":"/aws/eks/e05-eks/cluster"}`))
	req.Header.Set("X-Amz-Target", cloudwatch.APIVersion+".FilterLogEvents")
	if _, err := lc.Do(req); !errors.Is(err, providerrun.ErrBudget) {
		t.Errorf("past the deadline: %v", err)
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A run fails when it proves nothing: credentials of another account or
// role, a role that may read the other group, no marker event delivered,
// or no events at all.
func TestRunFailsWithoutPositiveEvidence(t *testing.T) {
	cases := map[string]func(h *harness){
		"another account":   func(h *harness) { h.stsArn = "arn:aws:sts::999999999999:assumed-role/drost-sentry-audit-reader/run" },
		"another role":      func(h *harness) { h.stsArn = "arn:aws:sts::" + account + ":assumed-role/admin/run" },
		"negative readable": func(h *harness) { h.logs.Close(); h.logs = cwtest.New("/aws/eks/e05-eks/cluster", h.clock.Now) },
		"marker never logged": func(h *harness) {
			h.marker = func(string) {}
		},
	}
	for name, edit := range cases {
		h := newHarness(t)
		edit(h)
		rep := providerrun.Run(context.Background(), authorization(h.clock.Now()), h.deps())
		if rep.Passed {
			t.Errorf("%s: passed", name)
		}
	}
}

// An authorization record never panics the parser, and an accepted one
// stays within the hard bounds.
func FuzzParseAuthorization(f *testing.F) {
	now := time.Date(2026, 11, 2, 18, 0, 0, 0, time.UTC)
	f.Add([]byte(`{"format":"drost.sentry.e05-eks-authorization.v1","account_id":"111122223333","region":"us-west-2","cluster_name":"e05-eks","log_group":"/aws/eks/e05-eks/cluster",
"negative_log_group":"/aws/eks/other/cluster","reader_role_arn":"arn:aws:iam::111122223333:role/drost-sentry-audit-reader","window_start":"2026-11-02T17:00:00Z",
"window_end":"2026-11-02T20:00:00Z","poll_minutes":14,"overlap_minutes":10,"max_minutes":20,"max_requests":400,"max_requests_per_second":1,"spend_ceiling_usd":1,
"price_per_request_usd":0.0001,"approved_by":"Owner"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err := providerrun.ParseAuthorization(data, now)
		if err != nil {
			return
		}
		if a.MaxRequests > providerrun.MaxRequestsBound || a.MaxMinutes > providerrun.MaxMinutesBound || a.SpendCeilingUSD > providerrun.MaxSpendCeilingUSDBound ||
			a.LogGroup != "/aws/eks/"+a.Cluster+"/cluster" || a.PollMinutes <= a.OverlapMinutes {
			t.Fatalf("accepted an out-of-bounds record: %+v", a)
		}
	})
}
