package cloudwatch_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/sensor/cloudwatch"
	"github.com/drost-ai/sentry/internal/sensor/cloudwatch/cwtest"
)

// AWS's published Signature Version 4 examples (the IAM ListUsers
// request of the signing documentation and the get-vanilla suite case).
func TestSignMatchesPublishedVectors(t *testing.T) {
	creds := cloudwatch.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}
	at := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	cases := []struct {
		name, url, service, contentType, want string
	}{
		{"iam ListUsers", "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", "iam", "application/x-www-form-urlencoded; charset=utf-8",
			"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"},
		{"get-vanilla", "https://example.amazonaws.com/", "service", "",
			"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"},
	}
	for _, c := range cases {
		req, _ := http.NewRequest("GET", c.url, nil)
		if c.contentType != "" {
			req.Header.Set("Content-Type", c.contentType)
		}
		cloudwatch.Sign(req, nil, creds, "us-east-1", c.service, at)
		if got := req.Header.Get("Authorization"); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
}

func TestSignIncludesTheSessionTokenAndBody(t *testing.T) {
	at := time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC)
	sign := func(body string) string {
		req, _ := http.NewRequest("POST", "https://logs.us-west-2.amazonaws.com/", strings.NewReader(body))
		req.Header.Set("X-Amz-Target", "Logs_20140328.FilterLogEvents")
		cloudwatch.Sign(req, []byte(body), cwtest.Creds, "us-west-2", "logs", at)
		if req.Header.Get("X-Amz-Security-Token") != cwtest.Creds.SessionToken || !strings.Contains(req.Header.Get("Authorization"), "x-amz-security-token") {
			t.Fatal("the session token is not sent and signed")
		}
		return req.Header.Get("Authorization")
	}
	if sign(`{"a":1}`) == sign(`{"a":2}`) {
		t.Fatal("the body is not part of the signature")
	}
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *fakeClock) Advance(d time.Duration) { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }

const group = "/aws/eks/e05/cluster"

type staticCreds struct{}

func (staticCreds) Retrieve(context.Context) (cloudwatch.Credentials, error) {
	return cwtest.Creds, nil
}

func fixture(t *testing.T) (*cwtest.Server, *fakeClock, *cloudwatch.Client) {
	t.Helper()
	clock := &fakeClock{now: time.Date(2026, 10, 29, 20, 0, 0, 0, time.UTC)}
	srv := cwtest.New(group, clock.Now)
	t.Cleanup(srv.Close)
	cl := &cloudwatch.Client{Region: cwtest.Region, Endpoint: srv.URL + "/", Creds: staticCreds{}, Clock: clock.Now,
		Sleep: func(ctx context.Context, d time.Duration) error { return ctx.Err() }}
	return srv, clock, cl
}

func ids(evs []cloudwatch.Event) string {
	var out []string
	for _, e := range evs {
		out = append(out, e.ID)
	}
	return strings.Join(out, ",")
}

// put adds an event at offset at (from the clock's start) that becomes
// available delay later.
func put(srv *cwtest.Server, start time.Time, id string, at, delay time.Duration) {
	srv.Put("kube-apiserver-audit-"+id[:1], id, start.Add(at), start.Add(at+delay), fmt.Sprintf(`{"id":%q}`, id))
}

func TestReaderPagesOverlapsAndDeliversLateArrivalsOnce(t *testing.T) {
	srv, clock, cl := fixture(t)
	start := clock.Now()
	srv.EmptyPages(1)
	r, err := cloudwatch.NewReader(cloudwatch.Config{LogGroup: group, Overlap: 2 * time.Minute, Lookback: time.Minute, PageEvents: 2}, cl, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"a1", "a2", "a3", "a4", "a5"} {
		put(srv, start, id, time.Duration(i)*time.Second, 2*time.Second)
	}
	// b1 happened early but the provider makes it available a minute late.
	put(srv, start, "b1", 2*time.Second, time.Minute)
	clock.Advance(10 * time.Second)
	res, err := r.Poll(context.Background(), clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if ids(res.Events) != "a1,a2,a3,a4,a5" || !res.Complete || res.Pages < 3 {
		t.Fatalf("first poll %s complete=%v pages=%d", ids(res.Events), res.Complete, res.Pages)
	}
	r.Commit(res)
	clock.Advance(time.Minute)
	put(srv, start, "a6", 65*time.Second, time.Second)
	res, _ = r.Poll(context.Background(), clock.Now())
	if ids(res.Events) != "b1,a6" || res.Duplicates != 5 {
		t.Fatalf("second poll %s duplicates %d", ids(res.Events), res.Duplicates)
	}
	if res.MaxDelay != time.Minute || res.BeyondOverlap != 0 {
		t.Fatalf("delay %s beyond %d", res.MaxDelay, res.BeyondOverlap)
	}
	r.Commit(res)
	clock.Advance(10 * time.Second)
	res, _ = r.Poll(context.Background(), clock.Now())
	if len(res.Events) != 0 {
		t.Fatalf("third poll repeated %s", ids(res.Events))
	}
}

func TestReaderStatesDelaysBeyondTheOverlap(t *testing.T) {
	srv, clock, cl := fixture(t)
	start := clock.Now()
	r, _ := cloudwatch.NewReader(cloudwatch.Config{LogGroup: group, Overlap: time.Minute, Lookback: 5 * time.Minute}, cl, nil)
	put(srv, start, "c1", 0, 3*time.Minute)
	clock.Advance(4 * time.Minute)
	res, _ := r.Poll(context.Background(), clock.Now())
	if ids(res.Events) != "c1" || res.BeyondOverlap != 1 {
		t.Fatalf("late event %s beyond %d", ids(res.Events), res.BeyondOverlap)
	}
}

func TestReaderDropsRepeatedProviderEvents(t *testing.T) {
	srv, clock, cl := fixture(t)
	start := clock.Now()
	r, _ := cloudwatch.NewReader(cloudwatch.Config{LogGroup: group}, cl, nil)
	put(srv, start, "d1", 0, time.Second)
	put(srv, start, "d2", time.Second, time.Second)
	srv.Repeat("d1", 2)
	clock.Advance(time.Minute)
	res, _ := r.Poll(context.Background(), clock.Now())
	if ids(res.Events) != "d1,d2" || res.Duplicates != 2 {
		t.Fatalf("repeats %s duplicates %d", ids(res.Events), res.Duplicates)
	}
}

// The checkpoint is adopted only with Commit: an uncommitted poll is read
// again after a restart, a committed one is not.
func TestCheckpointAdvancesOnlyAfterCommitAndSurvivesRestart(t *testing.T) {
	srv, clock, cl := fixture(t)
	start := clock.Now()
	cfg := cloudwatch.Config{LogGroup: group, Overlap: 2 * time.Minute}
	r, _ := cloudwatch.NewReader(cfg, cl, nil)
	put(srv, start, "e1", 0, time.Second)
	clock.Advance(30 * time.Second)
	first, _ := r.Poll(context.Background(), clock.Now())
	// The records were not made durable: no commit, then a restart.
	r2, _ := cloudwatch.NewReader(cfg, cl, nil)
	again, _ := r2.Poll(context.Background(), clock.Now())
	if ids(first.Events) != "e1" || ids(again.Events) != "e1" {
		t.Fatalf("uncommitted %s then %s", ids(first.Events), ids(again.Events))
	}
	r2.Commit(again)
	put(srv, start, "e2", 40*time.Second, time.Second)
	clock.Advance(30 * time.Second)
	r3, err := cloudwatch.NewReader(cfg, cl, again.Checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	res, _ := r3.Poll(context.Background(), clock.Now())
	if ids(res.Events) != "e2" || res.Duplicates != 1 {
		t.Fatalf("after restart %s duplicates %d", ids(res.Events), res.Duplicates)
	}
	if _, err := cloudwatch.NewReader(cloudwatch.Config{LogGroup: "/aws/eks/other/cluster"}, cl, again.Checkpoint); !errors.Is(err, cloudwatch.ErrCheckpointScope) {
		t.Fatalf("a checkpoint of another log group: %v", err)
	}
}

func TestUnfinishedWindowResumesAtTheNextPoll(t *testing.T) {
	srv, clock, cl := fixture(t)
	start := clock.Now()
	r, _ := cloudwatch.NewReader(cloudwatch.Config{LogGroup: group, PageEvents: 2, MaxPages: 2}, cl, nil)
	for i := 0; i < 9; i++ {
		put(srv, start, fmt.Sprintf("f%d", i), time.Duration(i)*time.Second, time.Second)
	}
	clock.Advance(time.Minute)
	var got []cloudwatch.Event
	for i := 0; i < 4; i++ {
		res, err := r.Poll(context.Background(), clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, res.Events...)
		r.Commit(res)
		if res.Complete {
			break
		}
	}
	if ids(got) != "f0,f1,f2,f3,f4,f5,f6,f7,f8" {
		t.Fatalf("resumed windows %s", ids(got))
	}
}

func TestClientRetriesThrottlingWithinItsAttemptsAndStopsOnDenial(t *testing.T) {
	srv, clock, cl := fixture(t)
	srv.Put("kube-apiserver-audit-x", "g1", clock.Now(), clock.Now(), "{}")
	clock.Advance(time.Second)
	srv.Throttle(3)
	out, err := cl.FilterLogEvents(context.Background(), cloudwatch.FilterInput{LogGroupName: group, StartTime: 1, EndTime: clock.Now().UnixMilli()})
	if err != nil || len(out.Events) != 1 {
		t.Fatalf("after throttling: %v", err)
	}
	if st := cl.Stats(); st.Throttled != 3 || st.Retried != 3 || st.Requests != 4 {
		t.Fatalf("stats %+v", st)
	}
	srv.Throttle(10)
	if _, err := cl.FilterLogEvents(context.Background(), cloudwatch.FilterInput{LogGroupName: group, StartTime: 1, EndTime: 2}); err == nil {
		t.Fatal("throttling beyond the attempts succeeded")
	}
	srv.Throttle(0)
	srv.Deny(true)
	before := cl.Stats().Requests
	_, err = cl.FilterLogEvents(context.Background(), cloudwatch.FilterInput{LogGroupName: group, StartTime: 1, EndTime: 2})
	var ae *cloudwatch.APIError
	if !errors.As(err, &ae) || ae.Type != "AccessDeniedException" || cl.Stats().Requests != before+1 {
		t.Fatalf("denial %v retried %d", err, cl.Stats().Requests-before)
	}
	srv.Deny(false)
	if _, err := cl.FilterLogEvents(context.Background(), cloudwatch.FilterInput{LogGroupName: "/aws/eks/not-designated/cluster", StartTime: 1, EndTime: 2}); !errors.As(err, &ae) || ae.Type != "ResourceNotFoundException" {
		t.Fatalf("another log group: %v", err)
	}
}

func TestClientKeepsItsRequestBudget(t *testing.T) {
	srv, clock, cl := fixture(t)
	srv.Put("kube-apiserver-audit-x", "h1", clock.Now(), clock.Now(), "{}")
	var waited time.Duration
	cl.RequestsPerSecond = 2
	cl.Sleep = func(ctx context.Context, d time.Duration) error { waited += d; clock.Advance(d); return nil }
	for i := 0; i < 5; i++ {
		if _, err := cl.FilterLogEvents(context.Background(), cloudwatch.FilterInput{LogGroupName: group, StartTime: 1, EndTime: clock.Now().UnixMilli()}); err != nil {
			t.Fatal(err)
		}
	}
	if waited != 2*time.Second {
		t.Fatalf("5 requests at 2/s waited %s", waited)
	}
}

func TestSignatureVerifiedByTheFixture(t *testing.T) {
	_, clock, cl := fixture(t)
	cl.Creds = wrongCreds{}
	_, err := cl.FilterLogEvents(context.Background(), cloudwatch.FilterInput{LogGroupName: group, StartTime: 1, EndTime: clock.Now().UnixMilli()})
	var ae *cloudwatch.APIError
	if !errors.As(err, &ae) || ae.Type != "InvalidSignatureException" {
		t.Fatalf("a request signed with other keys: %v", err)
	}
}

type wrongCreds struct{}

func (wrongCreds) Retrieve(context.Context) (cloudwatch.Credentials, error) {
	c := cwtest.Creds
	c.SecretAccessKey = "not-the-fixture-secret"
	return c, nil
}

type countingProvider struct {
	n     int
	exp   time.Time
	fail  bool
	clock *fakeClock
}

func (p *countingProvider) Retrieve(context.Context) (cloudwatch.Credentials, error) {
	if p.fail {
		return cloudwatch.Credentials{}, errors.New("sts unavailable")
	}
	p.n++
	return cloudwatch.Credentials{AccessKeyID: fmt.Sprintf("AKID%d", p.n), SecretAccessKey: "s", SessionToken: "t", Expires: p.exp}, nil
}

func TestCredentialCacheRenewsBeforeExpiry(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 10, 29, 20, 0, 0, 0, time.UTC)}
	p := &countingProvider{exp: clock.Now().Add(time.Hour)}
	c := &cloudwatch.Cache{Provider: p, Clock: clock.Now}
	a, _ := c.Retrieve(context.Background())
	clock.Advance(50 * time.Minute)
	b, _ := c.Retrieve(context.Background())
	if a.AccessKeyID != b.AccessKeyID {
		t.Fatal("renewed while still well before expiry")
	}
	clock.Advance(6 * time.Minute) // within RenewBefore of expiry
	p.exp = clock.Now().Add(time.Hour)
	b, _ = c.Retrieve(context.Background())
	if b.AccessKeyID == a.AccessKeyID {
		t.Fatal("not renewed within RenewBefore of expiry")
	}
	// A failed renewal keeps credentials that are still valid ...
	clock.Advance(56 * time.Minute)
	p.fail = true
	if got, err := c.Retrieve(context.Background()); err != nil || got.AccessKeyID != b.AccessKeyID || c.LastError() == nil {
		t.Fatalf("renewal failure with valid credentials: %v", err)
	}
	// ... and never uses expired ones.
	clock.Advance(5 * time.Minute)
	if _, err := c.Retrieve(context.Background()); err == nil {
		t.Fatal("expired credentials were used")
	}
}

func TestParseProviderResponses(t *testing.T) {
	ok := `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult>
<Credentials><AccessKeyId>ASIAEXAMPLE</AccessKeyId><SecretAccessKey>secret</SecretAccessKey><SessionToken>token</SessionToken><Expiration>2026-10-29T21:00:00Z</Expiration></Credentials>
</AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`
	c, err := cloudwatch.ParseSTS(200, []byte(ok))
	if err != nil || c.AccessKeyID != "ASIAEXAMPLE" || c.SessionToken != "token" || !c.Expires.Equal(time.Date(2026, 10, 29, 21, 0, 0, 0, time.UTC)) {
		t.Fatalf("sts %+v %v", c, err)
	}
	denied := `<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>Not authorized to perform sts:AssumeRoleWithWebIdentity</Message></Error></ErrorResponse>`
	if _, err := cloudwatch.ParseSTS(403, []byte(denied)); err == nil || !strings.Contains(err.Error(), "AccessDenied") || strings.Contains(err.Error(), "secret") {
		t.Fatalf("sts denial %v", err)
	}
	if _, err := cloudwatch.ParseSTS(200, []byte(`<AssumeRoleWithWebIdentityResponse/>`)); err == nil {
		t.Fatal("an empty STS response gave credentials")
	}
	c, err = cloudwatch.ParseContainer(200, []byte(`{"AccessKeyId":"ASIA2","SecretAccessKey":"s","Token":"t","Expiration":"2026-10-29T21:00:00Z"}`))
	if err != nil || c.AccessKeyID != "ASIA2" || c.SessionToken != "t" {
		t.Fatalf("container %+v %v", c, err)
	}
	if _, err := cloudwatch.ParseContainer(200, []byte(`{"AccessKeyId":""}`)); err == nil {
		t.Fatal("a container response without keys gave credentials")
	}
}

func TestContainerCredentialsEndpointScope(t *testing.T) {
	for uri, ok := range map[string]bool{
		"http://169.254.170.23/v1/credentials": true, "http://169.254.170.2/v2/credentials/x": true, "http://127.0.0.1:9911/creds": true,
		"https://creds.example.internal/": true, "http://10.0.0.5/creds": false, "file:///etc/creds": false, "http://[fd00:ec2::23]/v1/credentials": true,
	} {
		t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", uri)
		_, err := cloudwatch.NewProvider(cloudwatch.CredsContainer, "us-west-2", nil)
		if (err == nil) != ok {
			t.Errorf("%s: accepted=%v", uri, err == nil)
		}
	}
}

func TestWebIdentityExchangesTheProjectedToken(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	os.WriteFile(tok, []byte("eyJ.projected.token\n"), 0o600)
	var form string
	srv := httpServer(t, func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		form = r.PostForm.Encode()
		if r.Header.Get("Authorization") != "" {
			t.Error("the STS web identity call must be unsigned")
		}
		w.Write([]byte(`<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIA3</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2026-10-29T21:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`))
	})
	w := &cloudwatch.WebIdentity{RoleARN: "arn:aws:iam::111122223333:role/drost-sentry-audit-reader", TokenFile: tok, SessionName: "drost-sentry-audit", Endpoint: srv}
	c, err := w.Retrieve(context.Background())
	if err != nil || c.AccessKeyID != "ASIA3" {
		t.Fatalf("web identity %+v %v", c, err)
	}
	for _, want := range []string{"Action=AssumeRoleWithWebIdentity", "RoleArn=arn%3Aaws%3Aiam%3A%3A111122223333%3Arole%2Fdrost-sentry-audit-reader", "WebIdentityToken=eyJ.projected.token&"} {
		if !strings.Contains(form+"&", want) {
			t.Errorf("form %s lacks %s", form, want)
		}
	}
}

func httpServer(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL + "/"
}
