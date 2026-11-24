package sizing

import (
	"context"
	"errors"
	"maps"
	"math/bits"
	"slices"
	"time"

	"github.com/drost-ai/sentry/internal/platform/sizing/contract"
	"go.etcd.io/bbolt"

	"github.com/drost-ai/sentry/internal/contract"
)

const (
	sensorNotDeployed = "not_deployed"
	sensorExpected    = "expected"
)

type Report = sizingcontract.Report
type TimeBasis = sizingcontract.TimeBasis
type DayCoverage = sizingcontract.DayCoverage
type SourceCoverage = sizingcontract.SourceCoverage
type Totals = sizingcontract.Totals
type SensorTotals = sizingcontract.SensorTotals
type Envelope = sizingcontract.Envelope
type Rate = sizingcontract.Rate

type arithmetic struct{ overflow bool }

func (a *arithmetic) add(dest *uint64, v uint64) {
	n, carry := bits.Add64(*dest, v, 0)
	*dest = n
	a.overflow = a.overflow || carry != 0
}

type minuteTraffic struct {
	http, sensor, logBytes                    [60]uint64
	exchanges, connections                    uint64
	requestBytes, responseBytes, bodyBytesSum uint64
}

type representative struct {
	envelope           Envelope
	http, sensor, logs rateAccumulator
	classes            map[string]bool
}

type calculator struct {
	plan         Plan
	review       Review
	math         arithmetic
	report       Report
	rep          representative
	sensorTotals SensorTotals
	hasSensor    bool
}

func BuildReport(ctx context.Context, dir string, p Plan, review Review, now time.Time, inventory *contract.StorageInventory) (Report, error) {
	store, err := openStore(ctx, dir, p, true)
	if err != nil {
		return Report{}, err
	}
	defer store.db.Close()
	c := calculator{plan: p, review: review, rep: representative{classes: map[string]bool{}},
		report: Report{GeneratedAt: now.UTC(), Format: ReportFormat, Installation: p.Installation, PlanSHA256: planIdentity(p), ReviewSHA256: jsonDigest(review),
			StartUnix: p.StartUnix, EndUnix: planEnd(p), Review: review, Calibration: referenceCalibration(),
			TimeBasis: TimeBasis{Alignment: "minute_start_unix + zero-based UTC second",
				HTTPArrivals: "request_start_utc", HTTPBodies: "exchange_completion_minute_utc"},
			SensorDeployment: sensorNotDeployed, Storage: StorageEstimate{Reason: "deployment_estimates_unavailable_see_conditional_reference_provisioning"}}}
	c.hasSensor = slices.ContainsFunc(p.Sources, func(src Input) bool { return src.Sensor != nil })
	if c.hasSensor {
		c.report.SensorDeployment = sensorExpected
		c.report.TimeBasis.Sensor = sensorTimeBasis
		c.sensorTotals.SensorKinds = map[string]uint64{}
		c.rep.envelope.SensorKinds = map[string]uint64{}
	}
	if err := store.db.View(func(tx *bbolt.Tx) error {
		for start := p.StartUnix; start < planEnd(p); start += daySeconds {
			if err := c.day(ctx, tx, start, now); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return Report{}, err
	}
	if c.math.overflow {
		return Report{}, errors.New("sizing report counters exceed the integer range")
	}
	if err := c.finish(); err != nil {
		return Report{}, err
	}
	c.report.ReferenceProvisioning = planReferenceProvisioning(&c.report, inventory)
	return c.report, nil
}

func (c *calculator) day(ctx context.Context, tx *bbolt.Tx, start int64, now time.Time) error {
	date := time.Unix(start, 0).UTC().Format(time.DateOnly)
	day := DayCoverage{Date: date, Representative: slices.Contains(c.review.RepresentativeDays, date),
		Complete: start+daySeconds <= now.Unix()}
	firstRow := make([]int, 0, len(c.plan.Sources))
	buckets := make([]*bbolt.Bucket, 0, len(c.plan.Sources))
	for _, src := range c.plan.Sources {
		bucket := tx.Bucket(sourceBucket(src.ID))
		if bucket == nil {
			return errors.New("missing sizing source storage")
		}
		buckets = append(buckets, bucket)
		firstRow = append(firstRow, len(day.Sources))
		if g := src.Gateway; g != nil {
			day.Sources = append(day.Sources, SourceCoverage{InputID: src.ID, Source: "gateway",
				Target: g.Target, Route: g.Route, ExpectedMinutes: dayMinutes})
		} else {
			for _, row := range src.Sensor.Sources {
				day.Sources = append(day.Sources, SourceCoverage{InputID: src.ID, Source: row.Source,
					Target: row.Target, Plane: row.Plane, ExpectedMinutes: dayMinutes})
			}
		}
	}
	for minute := start; minute < start+daySeconds; minute += 60 {
		if err := ctx.Err(); err != nil {
			return err
		}
		key := minuteKey(minute)
		var traffic minuteTraffic
		for i, source := range c.plan.Sources {
			last := firstRow[i] + 1
			if source.Sensor != nil {
				last = firstRow[i] + len(source.Sensor.Sources)
			}
			rows := day.Sources[firstRow[i]:last]
			data := buckets[i].Get(key[:])
			if data == nil {
				for j := range rows {
					rows[j].MissingMinutes++
				}
				day.Complete = false
				continue
			}
			item, err := storedSnapshot(data)
			if err != nil {
				return err
			}
			if item.header().Minute != minute {
				return errors.New("stored observation timestamp differs from its storage key")
			}
			c.report.LatestSnapshotUnix = max(c.report.LatestSnapshotUnix, minute)

			if source.Gateway != nil {
				if item.Gateway == nil {
					return errors.New("stored observation does not match gateway input")
				}
				c.gateway(item.Gateway, item.Conflict, &rows[0], &traffic, day.Representative)
			} else {
				if item.Sensor == nil || len(item.Sensor.Sources) != len(rows) {
					return errors.New("stored observation does not match sensor inputs")
				}
				c.sensor(item.Sensor, item.Conflict, rows, &traffic, day.Representative)
			}
		}
		observed := &c.report.Observed
		observed.OpenExchangesUpperBound = max(observed.OpenExchangesUpperBound, traffic.exchanges)
		observed.OpenConnectionsUpperBound = max(observed.OpenConnectionsUpperBound, traffic.connections)
		if day.Representative {
			c.rep.http.addMinute(traffic.http, &c.math)
			if c.hasSensor {
				c.rep.sensor.addMinute(traffic.sensor, &c.math)
				c.rep.logs.addMinute(traffic.logBytes, &c.math)
			}
			e := &c.rep.envelope
			e.OpenExchangesUpperBound = max(e.OpenExchangesUpperBound, traffic.exchanges)
			e.OpenConnectionsUpperBound = max(e.OpenConnectionsUpperBound, traffic.connections)
			e.PeakHTTPRequestBytesPerMinute = max(e.PeakHTTPRequestBytesPerMinute, traffic.requestBytes)
			e.PeakHTTPResponseBytesPerMinute = max(e.PeakHTTPResponseBytesPerMinute, traffic.responseBytes)
			e.PeakHTTPBodyBytesPerMinute = max(e.PeakHTTPBodyBytesPerMinute, traffic.bodyBytesSum)
		}
	}
	for _, row := range day.Sources {
		if row.CompleteMinutes != dayMinutes {
			day.Complete = false
		}
	}
	if day.Representative && day.Complete {
		c.report.CompleteRepresentativeDays++
	}
	c.report.Days = append(c.report.Days, day)
	return nil
}

type coverage struct {
	missing, unavailable, provider, legacy, partial, indeterminate, conflict, quiet bool
}

func observeCoverage(r *SourceCoverage, c coverage) {
	if c.missing {
		r.MissingMinutes++
	}
	if c.unavailable {
		r.UnavailableMinutes++
	}
	if c.provider {
		r.ProviderUncertainMinutes++
	}
	if c.legacy {
		r.LegacyMinutes++
	}
	if c.partial {
		r.PartialMinutes++
	}
	if c.indeterminate {
		r.IndeterminateMinutes++
	}
	if c.conflict {
		r.ConflictMinutes++
	}
	if !c.missing && !c.unavailable && !c.provider && !c.legacy && !c.partial && !c.indeterminate && !c.conflict {
		r.CompleteMinutes++
		if c.quiet {
			r.QuietMinutes++
		}
	}
}

func protocolName(protocol int) string {
	switch protocol {
	case 0:
		return "h1"
	case 1:
		return "h2"
	default:
		return "upgrade"
	}
}

func methodName(method int) string {
	switch method {
	case 0:
		return "read"
	case 1:
		return "write"
	default:
		return "other"
	}
}

func (c *calculator) gateway(g *gatewayMinute, conflict bool, row *SourceCoverage, t *minuteTraffic, representative bool) {
	var started, completed uint64
	for second, n := range g.RequestsBySecond {
		c.math.add(&started, n)
		c.math.add(&t.http[second], n)
	}
	c.math.add(&c.report.Observed.HTTPArrivals, started)
	c.math.add(&t.exchanges, g.PeakOpenExchanges)
	c.math.add(&t.connections, g.PeakOpenHTTPConnections)
	bodyUnresolved := false
	for protocol, methods := range g.Buckets {
		for method, b := range methods {
			c.math.add(&completed, b.Exchanges)
			bodyUnresolved = bodyUnresolved || b.IncompleteRequests != 0 || b.FailedResponses != 0 ||
				b.Streaming != 0 || protocol == 2 && b.Exchanges != 0
			c.math.add(&c.report.Observed.HTTPRequestBytes, b.RequestBytes)
			c.math.add(&c.report.Observed.HTTPResponseBytes, b.ResponseBytes)
			c.math.add(&t.requestBytes, b.RequestBytes)
			c.math.add(&t.responseBytes, b.ResponseBytes)
			c.math.add(&t.bodyBytesSum, b.RequestBytes)
			c.math.add(&t.bodyBytesSum, b.ResponseBytes)
			if !representative {
				continue
			}
			e := &c.rep.envelope
			c.math.add(&e.HTTPCompleted, b.Exchanges)
			c.math.add(&e.HTTPRequestBytes, b.RequestBytes)
			c.math.add(&e.HTTPResponseBytes, b.ResponseBytes)
			c.math.add(&e.HTTPIncompleteRequests, b.IncompleteRequests)
			c.math.add(&e.HTTPFailedResponses, b.FailedResponses)
			c.math.add(&e.HTTPStreamingExchanges, b.Streaming)
			c.math.add(&e.HTTPLargeExchanges, b.Large)
			if b.Exchanges != 0 {
				if e.HTTPProtocols == nil {
					e.HTTPProtocols = map[string]uint64{}
				}
				protoKey := protocolName(protocol)
				protoTotal := e.HTTPProtocols[protoKey]
				c.math.add(&protoTotal, b.Exchanges)
				e.HTTPProtocols[protoKey] = protoTotal

				if e.HTTPMethods == nil {
					e.HTTPMethods = map[string]uint64{}
				}
				methodKey := methodName(method)
				methodTotal := e.HTTPMethods[methodKey]
				c.math.add(&methodTotal, b.Exchanges)
				e.HTTPMethods[methodKey] = methodTotal
			}
			for i := range b.RequestHistogram {
				c.math.add(&e.RequestBodyHistogram[i], b.RequestHistogram[i])
				c.math.add(&e.ResponseBodyHistogram[i], b.ResponseHistogram[i])
			}
			c.rep.classifyHTTP(protocol, method, b)
		}
	}
	c.math.add(&c.report.Observed.HTTPCompleted, completed)
	noStartsOrCompletions := started == 0 && completed == 0
	if noStartsOrCompletions && g.PeakOpenExchanges != 0 {
		row.InFlightOnlyMinutes++
	}
	if bodyUnresolved || started != completed || g.PeakOpenExchanges > started {
		row.HTTPBodyUnresolvedMinutes++
	}
	observeCoverage(row, coverage{legacy: g.Format == gatewayV1, partial: g.partial() || g.HeartbeatGapNS != 0 || g.ClockRegressions != 0,
		conflict: conflict, quiet: noStartsOrCompletions && g.PeakOpenExchanges == 0})
}

func (c *calculator) sensor(s *sensorMinute, conflict bool, rows []SourceCoverage, t *minuteTraffic, representative bool) {
	for i, source := range s.Sources {
		quiet := true
		for _, count := range source.Counts {
			quiet = quiet && count.Events == 0 && count.LogBytes == 0
			c.math.add(&c.sensorTotals.SensorEvents, count.Events)
			c.math.add(&c.sensorTotals.SensorLogBytes, count.LogBytes)
			kindTotal := c.sensorTotals.SensorKinds[count.Kind]
			c.math.add(&kindTotal, count.Events)
			c.sensorTotals.SensorKinds[count.Kind] = kindTotal
			for second, n := range count.EventsBySecond {
				c.math.add(&t.sensor[second], n)
				c.math.add(&t.logBytes[second], count.LogBytesBySecond[second])
			}
			if representative && count.Events != 0 {
				c.rep.classifySensor(count.Kind)
				total := c.rep.envelope.SensorKinds[count.Kind]
				c.math.add(&total, count.Events)
				c.rep.envelope.SensorKinds[count.Kind] = total
			}
		}
		if source.Coverage == "observed" || !quiet {
			c.report.Observed.SensorTotals = &c.sensorTotals
		}
		observeCoverage(&rows[i], coverage{missing: source.Coverage == "missing", unavailable: source.Coverage == "unavailable",
			provider: source.Source == "sentry-cloudwatch", legacy: s.unknownTiming(),
			partial: s.partial(), indeterminate: source.Indeterminate == nil || *source.Indeterminate, conflict: conflict, quiet: quiet})
	}
}

// rateAccumulator retains exact percentiles by counting how often each
// aggregate second value appeared. It only grows with distinct rates.
type rateAccumulator struct {
	rate        Rate
	seconds     int
	frequencies map[uint64]uint64
}

func (a *rateAccumulator) addMinute(bins [60]uint64, checked *arithmetic) {
	if a.frequencies == nil {
		a.frequencies = make(map[uint64]uint64)
	}
	var total uint64
	for _, n := range bins {
		checked.add(&total, n)
		a.rate.PeakPerSecond = max(a.rate.PeakPerSecond, n)
		a.frequencies[n]++
	}
	a.seconds += len(bins)
	checked.add(&a.rate.Total, total)
	a.rate.PeakPerMinute = max(a.rate.PeakPerMinute, total)
}

func (a *rateAccumulator) result() Rate {
	r := a.rate
	r.MeanPerSecond = float64(r.Total) / float64(a.seconds)
	rank := uint64((a.seconds*99 + 99) / 100)
	for _, value := range slices.Sorted(maps.Keys(a.frequencies)) {
		n := a.frequencies[value]
		if rank <= n {
			r.P99PerSecond = value
			break
		}
		rank -= n
	}
	return r
}
