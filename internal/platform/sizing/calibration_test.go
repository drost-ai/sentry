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
