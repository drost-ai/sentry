package api

import (
	"errors"
	"os"
	"strconv"
	"strings"

	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/sensors"
	"github.com/drost-ai/sentry/internal/store"
)

// sensorScanLimit bounds the index entries one sensor query visits.
const sensorScanLimit = 5000

// RegisterSensor installs the public sensor evidence routes (E05) and the
// admin sensor source registration.
func (s *Server) RegisterSensor() {
	s.Handle("querySensorObservations", s.querySensor)
	s.Handle("getSensorObservation", s.getSensorObservation)
	s.Handle("accessSensorEvidence", s.accessSensor)
	s.Handle("getSensorCoverage", s.getSensorCoverage)
	s.Handle("registerSensorSource", s.registerSensorSource)
	s.Handle("listSensorSources", s.listSensorSources)
	s.Handle("retireSensorSource", s.retireSensorSource)
	s.Handle("putSensorEnrollment", s.putSensorEnrollment)
	s.Handle("listSensorEnrollments", s.listSensorEnrollments)
	s.Handle("deleteSensorEnrollment", s.deleteSensorEnrollment)
	s.Handle("enrollSensor", s.enrollSensor)
}

// scopedSensorObservation loads a sensor observation and hides it unless
// its target is in the caller's scope.
func (s *Server) scopedSensorObservation(tx *store.Tx, scope auth.Scope, evidenceID string) (contract.SensorObservation, error) {
	if !contract.ValidEvidenceID(evidenceID) {
		return contract.SensorObservation{}, contract.Errorf(contract.ErrInvalidRequest, "malformed evidence id")
	}
	obs, found, err := tx.SensorObservation(evidenceID)
	if err != nil {
		return obs, err
	}
	if !found {
		if tomb, err := tx.RecordTombstone(evidenceID); err != nil {
			return obs, err
		} else if tomb != nil && tomb.DerivedExpiredAt != nil && scope.CoversTarget(tomb.Target) {
			return obs, contract.Errorf(contract.ErrEvidenceExpired, "the evidence expired under retention")
		}
		return obs, s.evidenceNotFound()
	}
	if !scope.CoversTarget(obs.Target) {
		return obs, s.evidenceNotFound()
	}
	return obs, nil
}

// sensorEvidenceError explains, to a principal in the record's target
// scope, that an HTTP-record route was asked about a sensor record.
func sensorEvidenceError(tx *store.Tx, scope auth.Scope, evidenceID string) error {
	sensor, err := tx.IsSensorRecord(evidenceID)
	if err != nil || !sensor {
		return err
	}
	obs, found, err := tx.SensorObservation(evidenceID)
	if err != nil || !found || !scope.CoversTarget(obs.Target) {
		return err
	}
	return contract.Errorf(contract.ErrSensorEvidence, "the evidence is a sensor record; read it through /v1/sensor/observations/%s", evidenceID)
}

func (s *Server) querySensor(c *Call) (any, error) {
	var q contract.SensorQuery
	if err := c.DecodeJSON(&q); err != nil {
		return nil, err
	}
	scope, err := c.Scope()
	if err != nil {
		return nil, err
	}
	if err := scope.RequireTarget(q.Target); err != nil {
		return nil, err
	}
	limit := q.Limit
	if limit == 0 {
		limit = contract.DefaultQueryLimit
	}
	// The most specific identity filter picks the index walked; the rest
	// narrow.
	scan := store.SensorScan{Target: q.Target, Planes: q.Planes, Kinds: q.Kinds, Since: q.Since, Until: q.Until, After: q.After, Limit: limit, ScanLimit: sensorScanLimit}
	switch {
	case q.ExecID != "":
		scan.Dim, scan.Value = store.SensorDimExec, q.ExecID
	case q.AuditID != "":
		scan.Dim, scan.Value = store.SensorDimAudit, q.AuditID
	case q.ContainerID != "":
		scan.Dim, scan.Value = store.SensorDimContainer, q.ContainerID
	case q.PodUID != "":
		scan.Dim, scan.Value = store.SensorDimPod, q.PodUID
	case q.NodeUID != "":
		scan.Dim, scan.Value = store.SensorDimNode, q.NodeUID
	}
	scan.Keep = func(o *contract.SensorObservation) bool {
		if q.NodeUID != "" && o.Scope.NodeUID != q.NodeUID {
			return false
		}
		w := o.Workload
		if q.PodUID != "" && (w == nil || w.PodUID != q.PodUID) && !(o.Inventory != nil && o.Inventory.UID == q.PodUID) {
			return false
		}
		if q.ContainerID != "" && (w == nil || w.ContainerID != q.ContainerID) {
			return false
		}
		return true
	}
	obs, next, scanned, err := s.opts.Store.QuerySensorObservations(scan)
	if errors.Is(err, store.ErrBadPageToken) || (q.After != "" && !strings.HasPrefix(q.After, "s1_")) {
		return nil, contract.Errorf(contract.ErrCursorInvalid, "invalid page token")
	}
	if err != nil {
		return nil, err
	}
	return contract.SensorObservationPage{Observations: obs, Next: next, Scanned: scanned}, nil
}

func (s *Server) getSensorObservation(c *Call) (any, error) {
	var out contract.SensorObservation
	err := s.view(c, func(tx *store.Tx, scope auth.Scope) error {
		var err error
		out, err = s.scopedSensorObservation(tx, scope, c.Param("evidence_id"))
		return err
	})
	return out, err
}

// accessSensor serves the audited raw sensor record. Raw reads need the
// evidence.raw_read capability on the record's target; allowed, denied and
// failed reads are all audited.
func (s *Server) accessSensor(c *Call) (any, error) {
	var req contract.RawAccessRequest
	if err := c.DecodeJSON(&req); err != nil {
		return nil, err
	}
	evidenceID := c.Param("evidence_id")
	var obs contract.SensorObservation
	var auditSeq uint64
	var source string
	var denial error
	finishAudit := s.rawReadStage(c, "authorization_and_audit")
	err := s.opts.Store.UpdateLane(catalog.LaneInteractive, func(tx *store.Tx) error {
		denial, auditSeq, source = nil, 0, ""
		scope, err := auth.LoadScope(tx, c.Principal, s.opts.Store.Now())
		if err != nil {
			return err
		}
		obs, err = s.scopedSensorObservation(tx, scope, evidenceID)
		if err != nil {
			return err
		}
		if _, err := scope.RequireCapability(obs.Target, contract.CapRawRead); err != nil {
			denial = err
			return nil
		}
		if source, err = s.rawSource(tx, evidenceID); err != nil {
			return err
		}
		auditSeq, err = tx.AuditSeq(contract.AuditEntry{Principal: c.Principal.PrincipalID, Operation: "evidence.raw_read", Target: obs.Target, Subject: evidenceID, Outcome: "allowed", Source: source, Reason: req.Reason})
		return err
	})
	finishAudit(err)
	if err != nil {
		return nil, err
	}
	if denial != nil {
		s.opts.Store.UpdateLane(catalog.LaneInteractive, func(tx *store.Tx) error {
			return tx.Audit(contract.AuditEntry{Principal: c.Principal.PrincipalID, Operation: "evidence.raw_read", Target: obs.Target, Subject: evidenceID, Outcome: "denied", Code: string(contract.ErrRawReadNotGranted), Reason: req.Reason})
		})
		return nil, denial
	}
	finishRead := s.rawReadStage(c, "sensor_resolution")
	rec, _, err := s.opts.Store.RawSensorRecord(evidenceID)
	finishRead(err)
	if errors.Is(err, os.ErrNotExist) {
		return nil, notFound()
	}
	if err != nil {
		s.auditFailure(c, obs.Target, evidenceID, source, err, req.Reason)
		return nil, retrievalError(err)
	}
	return contract.SensorRawEvidence{Format: contract.FormatSensorRawEvidence, EvidenceID: evidenceID, Record: *rec, Durability: obs.Durability,
		Verified: true, AccessAudit: "audit_" + strconv.FormatUint(auditSeq, 10)}, nil
}

func (s *Server) getSensorCoverage(c *Call) (any, error) {
	target := c.Request.URL.Query().Get("target")
	if !contract.ValidName(target) {
		return nil, contract.Errorf(contract.ErrInvalidRequest, "target is required")
	}
	var out contract.SensorCoverage
	err := s.view(c, func(tx *store.Tx, scope auth.Scope) error {
		if len(scope.Grants) == 0 {
			return contract.Errorf(contract.ErrNoGrant, "no active grant")
		}
		if err := scope.RequireTarget(target); err != nil {
			return err
		}
		var err error
		out, err = sensors.Coverage(tx, target, s.opts.Store.Now())
		return err
	})
	return out, err
}

// registerSensorSource registers the scope a sensor producer may submit
// in. Producer and sensor producers share one evidence identity space per
// target, so a name already used by a producer is refused; re-registering
// a source with different bounds is refused too (register a new producer
// name instead), so committed records always fall within their source.
func (s *Server) registerSensorSource(c *Call) (any, error) {
	var req contract.SensorSourceRequest
	if err := c.DecodeJSON(&req); err != nil {
		return nil, err
	}
	src := contract.SensorSource{Format: contract.FormatSensorSource, Target: req.Target, Producer: req.Producer, Cluster: req.Cluster,
		NodeUID: req.NodeUID, NodeName: req.NodeName, Kinds: req.Kinds, Planes: req.Planes(), Enrollment: req.Enrollment, CreatedAt: s.opts.Store.Now()}
	err := s.opts.Store.Update(func(tx *store.Tx) error {
		if req.Enrollment != "" {
			b, err := tx.SensorEnrollment(req.Enrollment)
			if err != nil {
				return err
			}
			if b == nil || b.Cluster != req.Cluster {
				return contract.Errorf(contract.ErrConflict, "enrollment %s is not registered for cluster %s", req.Enrollment, req.Cluster)
			}
		}
		existing, err := tx.SensorSource(req.Target, req.Producer)
		if err != nil {
			return err
		}
		if existing != nil {
			if existing.RetiredAt != nil {
				return contract.Errorf(contract.ErrConflict, "sensor source %s was retired; register a new producer name", req.Producer)
			}
			if existing.Cluster != src.Cluster || existing.NodeUID != src.NodeUID || existing.Enrollment != src.Enrollment || !sameSet(existing.Kinds, src.Kinds) {
				return contract.Errorf(contract.ErrConflict, "sensor source %s is registered with different bounds; register a new producer name", req.Producer)
			}
			src = *existing
			return nil
		}
		if tx.ProducerNameInUse(req.Target, req.Producer) {
			return contract.Errorf(contract.ErrConflict, "producer name %s already has records for target %s", req.Producer, req.Target)
		}
		inUse, err := s.opts.Auth.ProducerPrincipalExists(tx, req.Target, req.Producer)
		if err != nil {
			return err
		}
		if inUse {
			return contract.Errorf(contract.ErrConflict, "producer name %s belongs to a producer principal of target %s", req.Producer, req.Target)
		}
		if err := tx.PutSensorSource(src); err != nil {
			return err
		}
		return tx.Audit(contract.AuditEntry{Principal: c.Principal.PrincipalID, Operation: "sensor_source.register", Target: req.Target, Subject: req.Producer, Outcome: "allowed"})
	})
	return src, err
}

// retireSensorSource retires a source (idempotently): its producer's
// records stay in custody; later records are refused and coverage no
// longer lists it. The producer's credential is revoked separately.
func (s *Server) retireSensorSource(c *Call) (any, error) {
	var req contract.SensorSourceRetireRequest
	if err := c.DecodeJSON(&req); err != nil {
		return nil, err
	}
	var out contract.SensorSource
	err := s.opts.Store.Update(func(tx *store.Tx) error {
		src, err := tx.SensorSource(req.Target, req.Producer)
		if err != nil {
			return err
		}
		if src == nil {
			return notFound()
		}
		if src.RetiredAt == nil {
			now := s.opts.Store.Now()
			src.RetiredAt, src.RetiredReason = &now, req.Reason
			if err := tx.PutSensorSource(*src); err != nil {
				return err
			}
			if err := tx.Audit(contract.AuditEntry{Principal: c.Principal.PrincipalID, Operation: "sensor_source.retire", Target: req.Target, Subject: req.Producer, Outcome: "allowed"}); err != nil {
				return err
			}
		}
		out = *src
		return nil
	})
	return out, err
}

func (s *Server) listSensorSources(c *Call) (any, error) {
	target := c.Request.URL.Query().Get("target")
	if !contract.ValidName(target) {
		return nil, contract.Errorf(contract.ErrInvalidRequest, "target is required")
	}
	out := contract.SensorSourceList{}
	err := s.opts.Store.View(func(tx *store.Tx) error {
		var err error
		out.Sources, err = tx.SensorSources(target)
		return err
	})
	return out, err
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]bool{}
	for _, v := range a {
		seen[v] = true
	}
	for _, v := range b {
		if !seen[v] {
			return false
		}
	}
	return true
}
