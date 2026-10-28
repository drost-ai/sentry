// Package awsqual holds the E03 SC-17 provider qualification. The tests
// against Amazon S3 and AWS KMS compile only with the awsqual build tag
// (awsqual_test.go); this file is the request meter they run behind, which
// ordinary builds compile and test.
package awsqual

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Prices are the run's unit prices in USD, supplied by the operator at run
// time (prices vary by region and change over time).
type Prices struct {
	PutPer1000   float64 `json:"put_copy_post_list_per_1000"`
	GetPer1000   float64 `json:"get_and_other_per_1000"`
	GBMonth      float64 `json:"storage_gb_month"`
	KMSPer10000  float64 `json:"kms_per_10000"`
	HoursInMonth float64 `json:"hours_in_month"`
}

// Valid reports whether every price is set and non-negative.
func (p Prices) Valid() error {
	if p.PutPer1000 <= 0 || p.GetPer1000 <= 0 || p.GBMonth <= 0 || p.KMSPer10000 <= 0 {
		return errors.New("every unit price must be supplied and positive")
	}
	return nil
}

// Request classes, as S3 and KMS bill them.
const (
	ClassPut    = "s3_put_copy_post_list"
	ClassGet    = "s3_get_head_other"
	ClassDelete = "s3_delete"
	ClassKMS    = "kms_request"
	ClassSTS    = "sts_request"
)

// ErrCeiling refuses a request that the spend ceiling, the run window or
// the request cap does not allow.
var ErrCeiling = errors.New("awsqual: request refused by the run's bounds")

// cleanupReserve is kept below the ceiling for cleanup's billed requests
// (listings and aborts; deletions are free), in PUT-class requests, so a
// run stopped at the ceiling still ends within it.
const cleanupReserve = 16

// Meter counts a run's provider requests and stored bytes and refuses
// requests beyond its bounds. Cleanup requests (after Cleanup) are always
// allowed and counted: deleting the run's objects is what ends their
// storage cost.
type Meter struct {
	Prices      Prices
	CeilingUSD  float64
	WindowEnd   time.Time
	MaxRequests int
	Now         func() time.Time

	mu        sync.Mutex
	counts    map[string]int
	byRole    map[string]map[string]int
	putBytes  int64
	stored    int64 // bytes written and not yet removed by cleanup (an upper bound)
	byteHours float64
	since     time.Time
	cleanup   bool
	refused   []string
}

func (m *Meter) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// accrue adds stored-byte time up to now (m.mu held).
func (m *Meter) accrue(now time.Time) {
	if !m.since.IsZero() {
		m.byteHours += float64(m.stored) * now.Sub(m.since).Hours()
	}
	m.since = now
}

// Classify names a request's billing class.
func Classify(r *http.Request) string {
	host := r.URL.Host
	if strings.Contains(r.Header.Get("X-Amz-Target"), "TrentService") || strings.HasPrefix(host, "kms.") {
		return ClassKMS
	}
	if strings.HasPrefix(host, "sts.") || r.URL.Query().Get("Action") == "AssumeRole" {
		return ClassSTS
	}
	switch r.Method {
	case http.MethodPut, http.MethodPost:
		return ClassPut
	case http.MethodDelete:
		return ClassDelete
	}
	q := r.URL.Query()
	for _, list := range []string{"versions", "uploads", "list-type"} {
		if _, ok := q[list]; ok {
			return ClassPut // LIST requests are billed with PUT
		}
	}
	return ClassGet
}

func (m *Meter) cost(counts map[string]int, byteHours float64) float64 {
	p := m.Prices
	hours := p.HoursInMonth
	if hours <= 0 {
		hours = 730
	}
	return float64(counts[ClassPut])/1000*p.PutPer1000 + float64(counts[ClassGet])/1000*p.GetPer1000 +
		float64(counts[ClassKMS])/10000*p.KMSPer10000 + byteHours/(1<<30)/hours*p.GBMonth
}

// estimate is the run's cost so far plus the storage of what is stored now
// until the end of the window, with a request of class extra added (m.mu
// held).
func (m *Meter) estimate(now time.Time, extra string) float64 { return m.estimateWith(now, extra, 0) }

// estimateWith is estimate with a candidate request that stores extraBytes
// (m.mu held).
func (m *Meter) estimateWith(now time.Time, extra string, extraBytes int64) float64 {
	counts := map[string]int{}
	for k, v := range m.counts {
		counts[k] = v
	}
	if extra != "" {
		counts[extra]++
	}
	projected := m.byteHours
	if rest := m.WindowEnd.Sub(now); rest > 0 {
		projected += float64(m.stored+extraBytes) * rest.Hours()
	}
	return m.cost(counts, projected)
}

// stores is how many bytes a request adds to the run's storage: the body
// of a PUT (an object or a multipart part), -1 when its length is unknown.
func stores(r *http.Request, class string) int64 {
	if class != ClassPut || r.Method != http.MethodPut {
		return 0
	}
	return r.ContentLength
}

// admit records a request of role, or refuses it. The check and the
// reservation are one critical section: a request is admitted only if the
// estimate including it (its price, the storage it adds until the end of
// the window, and the cleanup reserve) stays within the ceiling, and it is
// then counted and its bytes reserved before it is sent. A request that
// fails afterwards stays counted, and a retry is a new request: the
// accounting errs high.
func (m *Meter) admit(role string, r *http.Request) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.accrue(now)
	class := Classify(r)
	bytes := stores(r, class)
	total := 0
	for _, n := range m.counts {
		total += n
	}
	if !m.cleanup {
		var why string
		switch {
		case !m.WindowEnd.IsZero() && now.After(m.WindowEnd):
			why = "the authorized run window has ended"
		case m.MaxRequests > 0 && total >= m.MaxRequests:
			why = fmt.Sprintf("the run's request cap (%d) is reached", m.MaxRequests)
		case bytes < 0:
			why = "a write of unknown length cannot be reserved against the ceiling"
		case m.estimateWith(now, class, bytes)+cleanupReserve*m.Prices.PutPer1000/1000 > m.CeilingUSD:
			why = fmt.Sprintf("the estimated cost would exceed the spend ceiling of USD %g", m.CeilingUSD)
		}
		if why != "" {
			if len(m.refused) < 32 {
				m.refused = append(m.refused, fmt.Sprintf("%s %s %s: %s", role, r.Method, class, why))
			}
			return fmt.Errorf("%w: %s", ErrCeiling, why)
		}
	}
	if m.counts == nil {
		m.counts, m.byRole = map[string]int{}, map[string]map[string]int{}
	}
	m.counts[class]++
	if m.byRole[role] == nil {
		m.byRole[role] = map[string]int{}
	}
	m.byRole[role][class]++
	if bytes > 0 {
		m.putBytes += bytes
		m.stored += bytes
	}
	return nil
}

// Cleanup marks the start of cleanup: from here requests are not refused.
func (m *Meter) Cleanup() {
	m.mu.Lock()
	m.cleanup = true
	m.mu.Unlock()
}

// Emptied records that cleanup removed everything the run stored.
func (m *Meter) Emptied() {
	m.mu.Lock()
	m.accrue(m.now())
	m.stored = 0
	m.mu.Unlock()
}

// Transport wraps base so every request of role is metered.
func (m *Meter) Transport(role string, base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return roundTripper(func(r *http.Request) (*http.Response, error) {
		if err := m.admit(role, r); err != nil {
			return nil, err
		}
		return base.RoundTrip(r)
	})
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Report is the run's metering summary.
type Report struct {
	Requests       map[string]int            `json:"requests"`
	RequestsByRole map[string]map[string]int `json:"requests_by_role"`
	BytesPut       int64                     `json:"bytes_put"`
	StoredGBHours  float64                   `json:"stored_gb_hours"`
	EstimatedUSD   float64                   `json:"estimated_usd"`
	CeilingUSD     float64                   `json:"ceiling_usd"`
	Prices         Prices                    `json:"prices"`
	Refused        []string                  `json:"refused"`
	Note           string                    `json:"note"`
}

// Report summarizes the run so far.
func (m *Meter) Report() Report {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.accrue(m.now())
	out := Report{Requests: map[string]int{}, RequestsByRole: map[string]map[string]int{}, BytesPut: m.putBytes, StoredGBHours: m.byteHours / (1 << 30),
		EstimatedUSD: m.cost(m.counts, m.byteHours), CeilingUSD: m.CeilingUSD, Prices: m.Prices, Refused: append([]string{}, m.refused...),
		Note: "storage is an upper bound: every byte put counts until cleanup ends, including versions deleted earlier; request counts are what the client sent, including retries; AWS billing is authoritative"}
	for k, v := range m.counts {
		out.Requests[k] = v
	}
	for role, c := range m.byRole {
		out.RequestsByRole[role] = map[string]int{}
		for k, v := range c {
			out.RequestsByRole[role][k] = v
		}
	}
	return out
}
