package sizing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"math/bits"
	"slices"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
)

const (
	gatewayV1       = "drost.sentry.gateway-observation-minute.v1"
	gatewayV2       = "drost.sentry.gateway-observation-minute.v2"
	sensorV1        = "drost.sentry.sensor-observation-minute.v1"
	sensorV2        = "drost.sentry.sensor-observation-minute.v2"
	sensorTimeBasis = "counted_at_utc"
	maxInputBytes   = 1 << 20
)

type snapshot struct {
	Gateway  *gatewayMinute `json:"gateway,omitempty"`
	Sensor   *sensorMinute  `json:"sensor,omitempty"`
	Conflict bool           `json:"conflict,omitempty"`
}

type minuteHeader struct {
	Format              string `json:"format"`
	Activation          string `json:"activation"`
	Minute              int64  `json:"minute_start_unix"`
	Sessions            uint64 `json:"sessions"`
	Partial             *bool  `json:"partial"`
	PriorMissingMinutes uint64 `json:"prior_missing_minutes"`
	PriorDroppedReports uint64 `json:"prior_dropped_reports"`
}

func (h minuteHeader) partial() bool { return h.Partial == nil || *h.Partial }

type gatewayMinute struct {
	minuteHeader
	Scope struct {
		Installation string `json:"installation"`
		GatewayScope
		ConfigSHA256 string `json:"config_sha256"`
	} `json:"scope"`
	RequestsBySecond        []uint64          `json:"requests_by_second"`
	Buckets                 [][]gatewayBucket `json:"buckets"`
	PeakOpenExchanges       uint64            `json:"peak_open_exchanges"`
	PeakOpenHTTPConnections uint64            `json:"peak_open_http_connections"`
	HeartbeatGapNS          uint64            `json:"heartbeat_gap_ns"`
	ClockRegressions        uint64            `json:"clock_regressions"`
}

type gatewayBucket struct {
	Exchanges          uint64   `json:"exchanges"`
	RequestBytes       uint64   `json:"request_bytes"`
	ResponseBytes      uint64   `json:"response_bytes"`
	RequestHistogram   []uint64 `json:"request_bytes_histogram"`
	ResponseHistogram  []uint64 `json:"response_bytes_histogram"`
	IncompleteRequests uint64   `json:"incomplete_requests"`
	FailedResponses    uint64   `json:"failed_responses"`
	Streaming          uint64   `json:"streaming_exchanges"`
	Large              uint64   `json:"large_exchanges"`
}

type sensorMinute struct {
	minuteHeader
	Scope struct {
		Installation string `json:"installation"`
		Cluster      string `json:"cluster"`
		NodeUID      string `json:"node_uid,omitempty"`
		ConfigSHA256 string `json:"config_sha256"`
	} `json:"scope"`
	TimeBasis     string         `json:"time_basis,omitempty"`
	TimingUnknown *bool          `json:"timing_unknown,omitempty"`
	Sources       []sensorSource `json:"sources"`
}

type sensorSource struct {
	SensorBinding
	Coverage      string        `json:"coverage"`
	Indeterminate *bool         `json:"indeterminate"`
	Counts        []sensorCount `json:"counts"`
}

func (s *sensorMinute) unknownTiming() bool {
	return s.Format == sensorV1 || s.TimingUnknown == nil || *s.TimingUnknown
}

type sensorCount struct {
	Kind             string   `json:"kind"`
	Events           uint64   `json:"events"`
	LogBytes         uint64   `json:"log_bytes"`
	EventsBySecond   []uint64 `json:"events_by_second,omitempty"`
	LogBytesBySecond []uint64 `json:"log_bytes_by_second,omitempty"`
}

func decodeBounded(r io.Reader, limit int64, out any) error {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return errors.New("input is unreadable or exceeds the file bound")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(out) != nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
		// Decoder errors can contain input values. Only a safe category
		// is reported to an operator.
		return errors.New("input does not match the expected JSON structure")
	}
	return nil
}

func jsonDigest(v any) string {
	raw, _ := json.Marshal(v)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func readSnapshot(r io.Reader, src Input, installation string) (snapshot, error) {
	var item snapshot
	if src.Gateway != nil {
		item.Gateway = new(gatewayMinute)
		if err := decodeBounded(r, 128<<10, item.Gateway); err != nil {
			return snapshot{}, err
		}
		if err := item.Gateway.validate(src, installation); err != nil {
			return snapshot{}, err
		}
	} else {
		item.Sensor = new(sensorMinute)
		if err := decodeBounded(r, maxInputBytes, item.Sensor); err != nil {
			return snapshot{}, err
		}
		if err := item.Sensor.validate(src, installation); err != nil {
			return snapshot{}, err
		}
	}
	h := item.header()
	if h.Activation != "observing" || h.Sessions == 0 || h.Minute < 0 || h.Minute%60 != 0 || h.Partial == nil ||
		h.Sessions > 1 && !h.partial() {
		return snapshot{}, errors.New("invalid observation minute or session coverage")
	}
	return item, nil
}

func (s snapshot) header() minuteHeader {
	if s.Gateway != nil {
		return s.Gateway.minuteHeader
	}
	return s.Sensor.minuteHeader
}

func (g *gatewayMinute) validate(src Input, installation string) error {
	if (g.Format != gatewayV1 && g.Format != gatewayV2) || g.Scope.Installation != installation ||
		g.Scope.GatewayScope != *src.Gateway || g.Scope.ConfigSHA256 != src.ConfigSHA256 {
		return errors.New("gateway observation scope does not match the collection input")
	}
	if len(g.RequestsBySecond) != 60 || len(g.Buckets) != 3 {
		return errors.New("invalid gateway timing or bucket dimensions")
	}
	if _, ok := sumValues(g.RequestsBySecond); !ok {
		return errors.New("gateway arrival total exceeds the counter range")
	}
	for _, methods := range g.Buckets {
		if len(methods) != 3 {
			return errors.New("invalid gateway method dimensions")
		}
		for _, bucket := range methods {
			if !validBody(bucket.RequestHistogram, bucket.Exchanges, bucket.RequestBytes) ||
				!validBody(bucket.ResponseHistogram, bucket.Exchanges, bucket.ResponseBytes) ||
				bucket.IncompleteRequests > bucket.Exchanges || bucket.FailedResponses > bucket.Exchanges ||
				bucket.Streaming > bucket.Exchanges || bucket.Large > bucket.Exchanges {
				return errors.New("inconsistent gateway histogram or count")
			}
		}
	}
	return nil
}

func validBody(hist []uint64, events, totalBytes uint64) bool {
	if len(hist) != 64 {
		return false
	}
	n, ok := sumValues(hist)
	lower, upper, _, okBounds := bodyBounds(hist)
	return ok && okBounds && n == events && totalBytes >= lower && totalBytes <= upper
}

// bodyBounds computes the sum of the lowest possible sizes, a saturated
// upper total, and the highest occupied bucket, given the producer's
// logarithmic histogram.
func bodyBounds(hist []uint64) (lower, upper uint64, highest int, valid bool) {
	for i, count := range hist {
		if i == 0 || count == 0 {
			continue
		}
		highest = i
		low, high := uint64(1)<<uint(i-1), uint64(1)<<uint(i)-1
		if i == 63 {
			high = math.MaxUint64
		}
		carry, product := bits.Mul64(low, count)
		if carry != 0 || lower > math.MaxUint64-product {
			return 0, 0, 0, false
		}
		lower += product
		carry, product = bits.Mul64(high, count)
		if carry != 0 || upper > math.MaxUint64-product {
			upper = math.MaxUint64
		} else {
			upper += product
		}
	}
	return lower, upper, highest, true
}

func (s *sensorMinute) validate(src Input, installation string) error {
	if (s.Format != sensorV1 && s.Format != sensorV2) || s.Scope.Installation != installation ||
		s.Scope.Cluster != src.Sensor.Cluster || s.Scope.NodeUID != src.Sensor.NodeUID || s.Scope.ConfigSHA256 != src.ConfigSHA256 {
		return errors.New("sensor observation scope does not match the collection input")
	}
	if s.Format == sensorV2 && (s.TimeBasis != sensorTimeBasis || s.TimingUnknown == nil) ||
		s.Format == sensorV1 && (s.TimeBasis != "" || s.TimingUnknown != nil) {
		return errors.New("sensor observation has no supported counting-time basis")
	}
	if len(s.Sources) != len(src.Sensor.Sources) {
		return errors.New("sensor source rows differ from the declared source set")
	}
	slices.SortFunc(s.Sources, func(a, b sensorSource) int { return compareBinding(a.SensorBinding, b.SensorBinding) })
	for i, row := range s.Sources {
		if row.SensorBinding != src.Sensor.Sources[i] || row.Indeterminate == nil ||
			(row.Coverage != "observed" && row.Coverage != "missing" && row.Coverage != "unavailable") {
			return errors.New("sensor source row or coverage differs from the declared binding")
		}
		want := []string{}
		for _, kind := range contract.SensorKinds {
			if (&contract.SensorRecord{Kind: kind}).Plane() == row.Plane {
				want = append(want, kind)
			}
		}
		slices.Sort(want)
		slices.SortFunc(row.Counts, func(a, b sensorCount) int { return strings.Compare(a.Kind, b.Kind) })
		if len(want) != len(row.Counts) {
			return errors.New("sensor kind rows differ from the source plane")
		}
		for j, count := range row.Counts {
			if count.Kind != want[j] || count.LogBytes != 0 && (count.Kind != contract.SensorLogFragment || count.Events == 0) {
				return errors.New("invalid sensor kind or log byte total")
			}
			if s.Format == sensorV1 {
				if len(count.EventsBySecond) != 0 || len(count.LogBytesBySecond) != 0 {
					return errors.New("legacy sensor minute carries incompatible timing")
				}
				continue
			}
			if !validBins(count.EventsBySecond, count.Events, s.unknownTiming()) ||
				!validBins(count.LogBytesBySecond, count.LogBytes, s.unknownTiming()) {
				return errors.New("sensor second bins disagree with the minute totals")
			}
		}
	}
	return nil
}

func validBins(bins []uint64, total uint64, unknown bool) bool {
	if len(bins) != 60 {
		return false
	}
	n, ok := sumValues(bins)
	return ok && (n == total || unknown && n < total)
}

func sumValues(values []uint64) (uint64, bool) {
	var total uint64
	for _, v := range values {
		next, carry := bits.Add64(total, v, 0)
		if carry != 0 {
			return 0, false
		}
		total = next
	}
	return total, true
}

func dominates(next, old []uint64) bool {
	if len(next) < len(old) {
		return false
	}
	for i, v := range old {
		if next[i] < v {
			return false
		}
	}
	return true
}

// extends compares cumulative counters, including known bins retained when
// a v1 snapshot was merged into a v2 observation.
func (s snapshot) extends(old snapshot) bool {
	if s.Gateway != nil {
		a, b := s.Gateway, old.Gateway
		if a.Format == gatewayV1 && b.Format == gatewayV2 ||
			a.PeakOpenExchanges < b.PeakOpenExchanges || a.PeakOpenHTTPConnections < b.PeakOpenHTTPConnections ||
			!dominates(a.RequestsBySecond, b.RequestsBySecond) {
			return false
		}
		for i, methods := range a.Buckets {
			for j, x := range methods {
				y := b.Buckets[i][j]
				if x.Exchanges < y.Exchanges || x.RequestBytes < y.RequestBytes || x.ResponseBytes < y.ResponseBytes ||
					x.IncompleteRequests < y.IncompleteRequests || x.FailedResponses < y.FailedResponses ||
					x.Streaming < y.Streaming || x.Large < y.Large || !dominates(x.RequestHistogram, y.RequestHistogram) ||
					!dominates(x.ResponseHistogram, y.ResponseHistogram) {
					return false
				}
			}
		}
		return true
	}
	a, b := s.Sensor, old.Sensor
	if (a.Format == sensorV1 && b.Format == sensorV2) || (b.unknownTiming() && !a.unknownTiming()) {
		return false
	}
	for i, row := range a.Sources {
		for j, x := range row.Counts {
			y := b.Sources[i].Counts[j]
			if x.Events < y.Events || x.LogBytes < y.LogBytes ||
				!dominates(x.EventsBySecond, y.EventsBySecond) || !dominates(x.LogBytesBySecond, y.LogBytesBySecond) {
				return false
			}
		}
	}
	return true
}
