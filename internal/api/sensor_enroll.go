package api

import (
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/satoken"
	"github.com/drost-ai/sentry/internal/store"
)

// putSensorEnrollment registers (or replaces) an enrollment binding: the
// cluster, its service-account issuer and public keys, and the node
// agents' service account.
func (s *Server) putSensorEnrollment(c *Call) (any, error) {
	binding := c.Param("binding")
	if !contract.ValidName(binding) {
		return nil, contract.Errorf(contract.ErrInvalidRequest, "binding is not a name")
	}
	var req contract.SensorEnrollmentRequest
	if err := c.DecodeJSON(&req); err != nil {
		return nil, err
	}
	if err := satoken.ValidKeys(req.Keys); err != nil {
		return nil, contract.Errorf(contract.ErrInvalidRequest, "issuer keys: %v", err)
	}
	var out contract.SensorEnrollment
	err := s.opts.Store.Update(func(tx *store.Tx) error {
		prev, err := tx.SensorEnrollment(binding)
		if err != nil {
			return err
		}
		out = contract.SensorEnrollment{Format: contract.FormatSensorEnrollment, Binding: binding, SensorEnrollmentRequest: req,
			Audience: contract.SensorEnrollmentAudience, Revision: 1, UpdatedAt: s.opts.Store.Now()}
		if prev != nil {
			if prev.Cluster != req.Cluster {
				return contract.Errorf(contract.ErrConflict, "enrollment %s belongs to cluster %s; remove it before binding another cluster", binding, prev.Cluster)
			}
			out.Revision = prev.Revision + 1
		}
		if err := tx.PutSensorEnrollment(out); err != nil {
			return err
		}
		return tx.Audit(contract.AuditEntry{Principal: c.Principal.PrincipalID, Operation: "sensor_enrollment.put", Subject: binding, Outcome: "allowed"})
	})
	return out, err
}

func (s *Server) listSensorEnrollments(c *Call) (any, error) {
	out := contract.SensorEnrollmentList{}
	err := s.opts.Store.View(func(tx *store.Tx) error {
		var err error
		out.Enrollments, err = tx.SensorEnrollments()
		return err
	})
	return out, err
}

func (s *Server) deleteSensorEnrollment(c *Call) (any, error) {
	binding := c.Param("binding")
	err := s.opts.Store.Update(func(tx *store.Tx) error {
		prev, err := tx.SensorEnrollment(binding)
		if err != nil {
			return err
		}
		if prev == nil {
			return notFound()
		}
		if err := tx.DeleteSensorEnrollment(binding); err != nil {
			return err
		}
		return tx.Audit(contract.AuditEntry{Principal: c.Principal.PrincipalID, Operation: "sensor_enrollment.delete", Subject: binding, Outcome: "allowed"})
	})
	return nil, err
}

// enrollSensor exchanges a node agent pod's projected service-account
// token for the credentials of its own node's sources registered through
// the binding. The token must be signed by the binding's issuer keys, name
// the drost-sentry audience and the binding's service account, be
// short-lived and be bound to a pod and its node. Each enrollment rotates
// the node's credentials; a pod whose token predates the last enrolled
// pod's is refused, so a replaced pod cannot take its node's credentials
// back.
func (s *Server) enrollSensor(c *Call) (any, error) {
	var req contract.SensorEnrollRequest
	if err := c.DecodeJSON(&req); err != nil {
		return nil, err
	}
	refuse := func(code contract.ErrorCode, format string, a ...any) error {
		s.audit(contract.Principal{}, "sensor.enroll", "", "denied", code)
		return contract.Errorf(code, format, a...)
	}
	var b *contract.SensorEnrollment
	if err := s.opts.Store.View(func(tx *store.Tx) error {
		var err error
		b, err = tx.SensorEnrollment(req.Binding)
		return err
	}); err != nil {
		return nil, err
	}
	if b == nil {
		return nil, refuse(contract.ErrUnauthenticated, "enrollment %s is not registered", req.Binding)
	}
	now := s.opts.Store.Now()
	claims, err := satoken.Verify(req.Token, b.Keys, satoken.Expect{Issuer: b.Issuer, Audience: contract.SensorEnrollmentAudience,
		Namespace: b.Namespace, ServiceAccount: b.ServiceAccount, MaxLifetime: contract.MaxEnrollmentTokenSeconds * time.Second}, now)
	if err != nil {
		return nil, refuse(contract.ErrUnauthenticated, "%v", err)
	}
	out := contract.SensorEnrollResult{Format: contract.FormatSensorEnrollResult, Binding: b.Binding, Cluster: b.Cluster, NodeUID: claims.NodeUID,
		NodeName: claims.NodeName, PodUID: claims.PodUID, Notice: "each enrollment rotates these credentials; keep them in memory only"}
	var conflict error
	err = s.opts.Store.Update(func(tx *store.Tx) error {
		cur, err := tx.SensorEnrollment(req.Binding)
		if err != nil {
			return err
		}
		if cur == nil || cur.Revision != b.Revision {
			conflict = contract.Errorf(contract.ErrConflict, "enrollment %s changed meanwhile; enroll again", req.Binding)
			return conflict
		}
		prev, err := tx.EnrolledPod(b.Binding, claims.NodeUID)
		if err != nil {
			return err
		}
		if prev != nil && prev.PodUID != claims.PodUID && claims.IssuedAt.Before(prev.IssuedAt) {
			conflict = contract.Errorf(contract.ErrConflict, "pod %s enrolled node %s with a newer token; this pod's token predates it", prev.PodName, claims.NodeName)
			return conflict
		}
		sources, err := tx.EnrollableSources(b.Binding, b.Cluster, claims.NodeUID)
		if err != nil {
			return err
		}
		if len(sources) == 0 {
			conflict = contract.Errorf(contract.ErrConflict, "no active sensor source of node %s is registered for enrollment %s", claims.NodeName, b.Binding)
			return conflict
		}
		creds, missing, err := s.opts.Auth.RotateSensorCredentials(tx, sources)
		if err != nil {
			return err
		}
		if len(creds) == 0 {
			conflict = contract.Errorf(contract.ErrConflict, "the sources of node %s have no active sensor credential (%v): apply the installation again", claims.NodeName, missing)
			return conflict
		}
		out.Credentials = creds
		if err := tx.PutEnrolledPod(b.Binding, claims.NodeUID, store.EnrolledPod{PodUID: claims.PodUID, PodName: claims.PodName, IssuedAt: claims.IssuedAt, EnrolledAt: now}); err != nil {
			return err
		}
		return tx.Audit(contract.AuditEntry{Operation: "sensor.enroll", Subject: claims.NodeUID, Outcome: "allowed",
			Reason: truncate("pod "+claims.PodName+" ("+claims.PodUID+") of node "+claims.NodeName+" through "+b.Binding, 256)})
	})
	if conflict != nil {
		s.audit(contract.Principal{}, "sensor.enroll", "", "denied", contract.ErrConflict)
		return nil, conflict
	}
	return out, err
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
