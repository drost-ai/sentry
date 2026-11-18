// Package sizing collects private, aggregate-only observation windows and
// compares representative workloads with the accepted G-11 reference.
package sizing

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

const (
	PlanFormat   = "drost.sentry.sizing-collection-plan.v1"
	ReviewFormat = "drost.sentry.sizing-review.v1"
	ReportFormat = "drost.sentry.sizing-report.v1"

	daySeconds  = 86400
	dayMinutes  = daySeconds / 60
	minimumDays = 7
	maximumDays = 14
	maxInputs   = 32
)

type Plan struct {
	Format       string  `json:"format"`
	Installation string  `json:"installation"`
	StartUnix    int64   `json:"start_unix"`
	Days         int     `json:"days"`
	Sources      []Input `json:"sources"`
}

type Input struct {
	ID           string        `json:"id"`
	Directory    string        `json:"directory,omitempty"`
	ConfigSHA256 string        `json:"config_sha256"`
	Gateway      *GatewayScope `json:"gateway,omitempty"`
	Sensor       *SensorScope  `json:"sensor,omitempty"`
}

type GatewayScope struct {
	Target string `json:"target"`
	Route  string `json:"route_id"`
}

type SensorScope struct {
	Cluster string          `json:"cluster"`
	NodeUID string          `json:"node_uid,omitempty"`
	Sources []SensorBinding `json:"sources"`
}

type SensorBinding struct {
	Target string `json:"target"`
	Plane  string `json:"plane"`
	Source string `json:"source"`
}

type Review struct {
	Format             string              `json:"format"`
	RepresentativeDays []string            `json:"representative_days"`
	GrowthPercent      *uint64             `json:"growth_percent"`
	UnmeasuredPeaks    *bool               `json:"unmeasured_peaks"`
	Retention          Retention           `json:"retention"`
	Provisioning       *ProvisioningReview `json:"reference_provisioning,omitempty"`
}

type Retention struct {
	RawSeconds                *uint64 `json:"raw_seconds"`
	DerivedSeconds            *uint64 `json:"derived_seconds"`
	ArchiveSeconds            *uint64 `json:"archive_seconds"`
	IncidentProtectionSeconds *uint64 `json:"incident_protection_seconds"`
}

func LoadPlan(path string) (Plan, error) {
	p, err := loadDocument[Plan](path)
	if err != nil {
		return p, fmt.Errorf("read sizing collection plan: %w", err)
	}
	if err := p.validate(); err != nil {
		return p, err
	}
	for i := range p.Sources {
		src := &p.Sources[i]
		if !filepath.IsAbs(src.Directory) {
			src.Directory = filepath.Join(filepath.Dir(path), src.Directory)
		}
		if src.Sensor != nil {
			slices.SortFunc(src.Sensor.Sources, compareBinding)
		}
	}
	slices.SortFunc(p.Sources, func(a, b Input) int { return strings.Compare(a.ID, b.ID) })
	return p, nil
}

func LoadReview(path string, p Plan) (Review, error) {
	r, err := loadDocument[Review](path)
	if err != nil {
		return r, fmt.Errorf("read sizing review: %w", err)
	}
	if r.Format != ReviewFormat || (r.GrowthPercent != nil && *r.GrowthPercent > 1000) || len(r.RepresentativeDays) > p.Days {
		return r, errors.New("invalid sizing review format, growth or day count")
	}
	seen := make(map[string]bool, len(r.RepresentativeDays))
	for _, day := range r.RepresentativeDays {
		at, err := time.Parse(time.DateOnly, day)
		if err != nil || at.Unix() < p.StartUnix || at.Unix() >= p.end() || seen[day] {
			return r, errors.New("representative days must be distinct UTC dates in the observation window")
		}
		seen[day] = true
	}
	slices.Sort(r.RepresentativeDays)
	return r, r.Provisioning.validate()
}

func loadDocument[T any](path string) (T, error) {
	var out T
	f, err := os.Open(path)
	if err != nil {
		return out, err
	}
	defer f.Close()
	if err := decodeBounded(f, maxInputBytes, &out); err != nil {
		return out, err
	}
	return out, nil
}

func (p Plan) end() int64 { return p.StartUnix + int64(p.Days)*daySeconds }

func (p Plan) identity() string {
	// The mount or staging location can change without changing which
	// observations the store represents.
	stable := p
	stable.Sources = slices.Clone(p.Sources)
	for i := range stable.Sources {
		stable.Sources[i].Directory = ""
	}
	return jsonDigest(stable)
}

func (p Plan) validate() error {
	if p.Format != PlanFormat || !contract.ValidName(p.Installation) ||
		p.StartUnix < 0 || p.StartUnix%daySeconds != 0 || p.StartUnix > 253400000000 ||
		p.Days < minimumDays || p.Days > maximumDays || len(p.Sources) == 0 || len(p.Sources) > maxInputs {
		return errors.New("invalid collection plan: UTC window of 7–14 days, installation and 1–32 inputs required")
	}
	ids, gateways, sensors := map[string]bool{}, map[GatewayScope]bool{}, map[[4]string]bool{}
	for _, src := range p.Sources {
		if !contract.ValidName(src.ID) || ids[src.ID] || src.Directory == "" || !isDigest(src.ConfigSHA256) ||
			(src.Gateway == nil) == (src.Sensor == nil) {
			return errors.New("invalid or duplicate collection input")
		}
		ids[src.ID] = true
		if g := src.Gateway; g != nil {
			if !contract.ValidName(g.Target) || !contract.ValidName(g.Route) || gateways[*g] {
				return errors.New("invalid or overlapping gateway target and route")
			}
			gateways[*g] = true
			continue
		}
		s := src.Sensor
		if !contract.ValidClusterID(s.Cluster) || s.NodeUID != "" && !contract.ValidKubeUID(s.NodeUID) ||
			len(s.Sources) == 0 || len(s.Sources) > 32*5 {
			return errors.New("invalid sensor scope or source count")
		}
		targets := map[string]bool{}
		for _, row := range s.Sources {
			key := [4]string{s.Cluster, s.NodeUID, row.Target, row.Plane}
			if !contract.ValidName(row.Target) || sensors[key] || !validSensorBinding(row, s.NodeUID) {
				return errors.New("invalid or overlapping sensor binding")
			}
			sensors[key] = true
			targets[row.Target] = true
		}
		if len(targets) > 32 {
			return errors.New("sensor binding exceeds its target bound")
		}
	}
	if len(gateways) == 0 {
		return errors.New("collection requires at least one gateway input")
	}
	return nil
}

func validSensorBinding(row SensorBinding, node string) bool {
	if node == "" {
		return row.Plane == contract.PlaneAudit && (row.Source == "sentry-audit" || row.Source == "sentry-cloudwatch")
	}
	switch row.Plane {
	case contract.PlaneProcess, contract.PlaneFile, contract.PlaneFlow:
		return row.Source == "tetragon"
	case contract.PlaneLog:
		return row.Source == "sentry-cri"
	case contract.PlaneInventory:
		return row.Source == "sentry-inventory"
	}
	return false
}

func compareBinding(a, b SensorBinding) int {
	if n := strings.Compare(a.Target, b.Target); n != 0 {
		return n
	}
	return strings.Compare(a.Plane, b.Plane)
}

func isDigest(value string) bool {
	if len(value) != sha256.Size*2 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
