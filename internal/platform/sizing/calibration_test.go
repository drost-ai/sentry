package sizing

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestReferenceCalibrationBindsAcceptedReview(t *testing.T) {
	calibration := referenceCalibration()
	path := filepath.Join("..", "..", "..", calibration.Evidence)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(data)
	if hex.EncodeToString(hash[:]) != calibration.EvidenceSHA256 {
		t.Fatal("reviewed calibration digest differs from its documented evidence")
	}
	var review struct {
		Decision      string `json:"decision"`
		Configuration string `json:"configuration"`
		Candidate     string `json:"product_candidate"`
	}
	if err := json.Unmarshal(data, &review); err != nil {
		t.Fatal(err)
	}
	if review.Decision != "ACCEPT" || review.Configuration != calibration.ReferenceProfile || review.Candidate != calibration.ReviewedCandidate {
		t.Fatal("calibration claims an unreviewed reference candidate")
	}
}

func TestSizingReferenceDoesNotInferUnreviewedWorkloadCost(t *testing.T) {
	c := calculator{
		review: Review{RepresentativeDays: []string{"1", "2", "3", "4", "5", "6", "7"},
			GrowthPercent: new(uint64(0)), UnmeasuredPeaks: new(false)},
		report:    Report{Calibration: referenceCalibration(), CompleteRepresentativeDays: 7, SensorDeployment: sensorExpected},
		rep:       representative{classes: map[string]bool{}},
		hasSensor: true,
	}
	c.rep.http.addMinute([60]uint64{}, &c.math)
	c.rep.sensor.addMinute([60]uint64{}, &c.math)
	c.rep.logs.addMinute([60]uint64{}, &c.math)
	c.rep.classifyHTTP(2, 1, gatewayBucket{Exchanges: 1, Streaming: 1, RequestHistogram: make([]uint64, 64), ResponseHistogram: make([]uint64, 64)})
	c.rep.classifySensor("k8s_audit")
	if err := c.finish(); err != nil {
		t.Fatal(err)
	}
	if c.report.Verdict != "unsupported_workload" || c.report.RetentionAssessment != "unknown_assumptions" ||
		len(c.report.UncalibratedWorkloadClasses) != 4 || c.report.Storage.WALBytes != nil {
		t.Fatalf("unsupported workloads or assumptions were converted to capacity: %+v", c.report)
	}
}

func TestSizingRateFrequenciesPreserveExactNearestRank(t *testing.T) {
	var accumulator rateAccumulator
	var checked arithmetic
	accumulator.addMinute([60]uint64{0: 9, 1: 99}, &checked)
	accumulator.addMinute([60]uint64{0: 8, 1: 9}, &checked)
	r := accumulator.result()
	if checked.overflow || accumulator.seconds != 120 || len(accumulator.frequencies) != 4 ||
		r.Total != 125 || r.PeakPerSecond != 99 || r.PeakPerMinute != 108 || r.P99PerSecond != 9 || r.MeanPerSecond != 125.0/120 {
		t.Fatalf("unexpected bounded rate rollup: %+v", r)
	}
}

func TestGatewayRepresentativeEnvelopeRollsUpWebProtocolsMethodsAndMinuteBytePeaks(t *testing.T) {
	c := calculator{
		plan:   Plan{Sources: []Input{{ID: "gw", Gateway: &GatewayScope{Target: "web", Route: "homepage"}}}},
		review: Review{RepresentativeDays: []string{"1", "2", "3", "4", "5", "6", "7"}, GrowthPercent: new(uint64(0)), UnmeasuredPeaks: new(false)},
		report: Report{Calibration: referenceCalibration(), CompleteRepresentativeDays: 7, SensorDeployment: sensorNotDeployed},
		rep:    representative{classes: map[string]bool{}},
	}
	makeBucket := func(exchanges, reqBytes, respBytes uint64, reqBucket, respBucket int, failed, streaming uint64) gatewayBucket {
		b := gatewayBucket{
			Exchanges: exchanges, RequestBytes: reqBytes, ResponseBytes: respBytes,
			FailedResponses: failed, Streaming: streaming,
			RequestHistogram: make([]uint64, 64), ResponseHistogram: make([]uint64, 64),
		}
		b.RequestHistogram[reqBucket] = exchanges
		b.ResponseHistogram[respBucket] = exchanges
		return b
	}
	// Minute 1: 2 HTTP/2 homepage GETs (0 B req, 37,898 B resp -> bucket 16) + 1 HTTP/1.1 CSS GET (85,885 B -> bucket 17).
	m1 := &gatewayMinute{
		RequestsBySecond: make([]uint64, 60),
		Buckets: [][]gatewayBucket{
			{makeBucket(1, 0, 85885, 0, 17, 0, 0), {RequestHistogram: make([]uint64, 64), ResponseHistogram: make([]uint64, 64)}, {RequestHistogram: make([]uint64, 64), ResponseHistogram: make([]uint64, 64)}},
			{makeBucket(2, 0, 2*37898, 0, 16, 1, 1), {RequestHistogram: make([]uint64, 64), ResponseHistogram: make([]uint64, 64)}, {RequestHistogram: make([]uint64, 64), ResponseHistogram: make([]uint64, 64)}},
			{{RequestHistogram: make([]uint64, 64), ResponseHistogram: make([]uint64, 64)}, {RequestHistogram: make([]uint64, 64), ResponseHistogram: make([]uint64, 64)}, {RequestHistogram: make([]uint64, 64), ResponseHistogram: make([]uint64, 64)}},
		},
	}
	m1.RequestsBySecond[0] = 3
	// Minute 2: 1 HTTP/2 API POST (1,024 B req -> bucket 11, 512 B resp -> bucket 10).
	m2 := &gatewayMinute{
		RequestsBySecond: make([]uint64, 60),
		Buckets: [][]gatewayBucket{
			{{RequestHistogram: make([]uint64, 64), ResponseHistogram: make([]uint64, 64)}, {RequestHistogram: make([]uint64, 64), ResponseHistogram: make([]uint64, 64)}, {RequestHistogram: make([]uint64, 64), ResponseHistogram: make([]uint64, 64)}},
			{{RequestHistogram: make([]uint64, 64), ResponseHistogram: make([]uint64, 64)}, makeBucket(1, 1024, 512, 11, 10, 0, 0), {RequestHistogram: make([]uint64, 64), ResponseHistogram: make([]uint64, 64)}},
			{{RequestHistogram: make([]uint64, 64), ResponseHistogram: make([]uint64, 64)}, {RequestHistogram: make([]uint64, 64), ResponseHistogram: make([]uint64, 64)}, {RequestHistogram: make([]uint64, 64), ResponseHistogram: make([]uint64, 64)}},
		},
	}
	m2.RequestsBySecond[5] = 1
	var row SourceCoverage
	for _, g := range []*gatewayMinute{m1, m2} {
		var t minuteTraffic
		c.gateway(g, false, &row, &t, true)
		c.rep.http.addMinute(t.http, &c.math)
		c.rep.envelope.PeakHTTPRequestBytesPerMinute = max(c.rep.envelope.PeakHTTPRequestBytesPerMinute, t.requestBytes)
		c.rep.envelope.PeakHTTPResponseBytesPerMinute = max(c.rep.envelope.PeakHTTPResponseBytesPerMinute, t.responseBytes)
		c.rep.envelope.PeakHTTPBodyBytesPerMinute = max(c.rep.envelope.PeakHTTPBodyBytesPerMinute, t.bodyBytesSum)
	}
	if err := c.finish(); err != nil {
		t.Fatal(err)
	}
	e := c.report.Envelope
	wantPeakResp := uint64(85885 + 2*37898)
	if e == nil || e.HTTPCompleted != 4 || e.HTTPRequestBytes != 1024 || e.HTTPResponseBytes != wantPeakResp+512 ||
		e.PeakHTTPRequestBytesPerMinute != 1024 || e.PeakHTTPResponseBytesPerMinute != wantPeakResp ||
		e.PeakHTTPBodyBytesPerMinute != wantPeakResp ||
		e.HTTPProtocols["h1"] != 1 || e.HTTPProtocols["h2"] != 3 ||
		e.HTTPMethods["read"] != 3 || e.HTTPMethods["write"] != 1 ||
		e.HTTPFailedResponses != 1 || e.HTTPStreamingExchanges != 1 || e.HTTPLargeExchanges != 0 {
		t.Fatalf("unexpected web envelope rollup: %+v", e)
	}
	if c.report.Verdict != "unsupported_workload" {
		t.Fatalf("static G-11 screen must still report unsupported_workload without an accepted fit: %s", c.report.Verdict)
	}
}
