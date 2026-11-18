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
	c := calculator{review: Review{RepresentativeDays: []string{"1", "2", "3", "4", "5", "6", "7"}},
		report: Report{Calibration: referenceCalibration(), CompleteRepresentativeDays: 7},
		rep:    representative{classes: map[string]bool{}, http: make([]uint64, 60), sensor: make([]uint64, 60), logs: make([]uint64, 60)}}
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
