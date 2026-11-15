package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/emergency"
	"github.com/drost-ai/sentry/internal/store"
)

const (
	bucketOperatorRestorations = "operator_restorations"
	bucketFrontDoorHeads       = "frontdoor_audit_heads"
)

// FrontDoorTrust is what the platform configuration records about a
// target's independent front door: its installation and the public half of
// its receipt key. Reconciliation verifies against this key only, never
// against one an import or a front door reports.
type FrontDoorTrust struct {
	Installation string
	Key          emergency.PublicKey
	verifier     *emergency.Verifier
}

// registerOperatorRestorations serves the reconciliation of the front
// door's audit log (E04 CP-11, contract/operator_restoration.go).
func (s *Server) registerOperatorRestorations() {
	s.Handle("importFrontDoorAudit", func(c *Call) (any, error) {
		target := c.Param("target")
		fd, err := s.frontDoor(target)
		if err != nil {
			return nil, err
		}
		var req contract.FrontDoorAuditImport
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		lines := make([][]byte, len(req.Lines))
		for i, l := range req.Lines {
			lines[i] = []byte(l)
		}
		var first emergency.AuditEntry
		if err := json.Unmarshal(lines[0], &first); err != nil {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "front door audit line 0 is malformed")
		}
		entries, err := fd.verifier.VerifyChain(lines, first.PrevSHA256)
		if err != nil {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "front door audit does not verify against the configured receipt key: %s", err.Error())
		}
		if entries[0].Seq == 1 && emergency.LineSHA256(lines[0]) != req.LogID {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "log_id is not the hash of this log's first line")
		}
		for _, e := range entries {
			if e.Installation != fd.Installation || e.Target != target {
				return nil, contract.Errorf(contract.ErrInvalidRequest, "front door audit entry %d is for installation %s target %s, not %s target %s", e.Seq, e.Installation, e.Target, fd.Installation, target)
			}
		}
		var out contract.FrontDoorReconciliation
		err = s.opts.Store.Update(func(tx *store.Tx) error {
			now := time.Now().UTC()
			head, err := loadFrontDoorHead(tx, target, fd, req.LogID)
			if err != nil {
				return err
			}
			// Lines the platform already holds are skipped, recognized by
			// the chain hash of the head line; a gap or a different
			// history is refused.
			start := 0
			switch {
			case entries[0].Seq <= head.HeadSeq:
				idx := int(head.HeadSeq - entries[0].Seq)
				if idx >= len(entries) {
					return contract.Errorf(contract.ErrConflict, "the platform has reconciled this front door audit log through entry %d; send entries from %d or %d", head.HeadSeq, head.HeadSeq, head.HeadSeq+1)
				}
				if emergency.LineSHA256(lines[idx]) != head.HeadSHA256 {
					return contract.Errorf(contract.ErrConflict, "the front door audit log differs from the one reconciled through entry %d", head.HeadSeq)
				}
				start = idx + 1
			case entries[0].Seq != head.HeadSeq+1 || entries[0].PrevSHA256 != head.HeadSHA256:
				return contract.Errorf(contract.ErrConflict, "the platform has reconciled the front door audit log through entry %d; continue from entry %d", head.HeadSeq, head.HeadSeq+1)
			}
			if start == len(entries) {
				out = head
				return nil
			}
			rec := &reconciler{tx: tx, target: target, fd: fd, head: &head, now: now, by: c.Principal.PrincipalID, touched: map[string]*contract.OperatorRestoration{}, before: map[string]string{}}
			for i, e := range entries[start:] {
				if err := rec.apply(e); err != nil {
					return err
				}
				head.HeadSeq, head.HeadSHA256 = e.Seq, emergency.LineSHA256(lines[start+i])
			}
			head.Imported, head.UpdatedAt = len(entries)-start, &now
			if err := tx.Put(bucketFrontDoorHeads, headKey(target, fd, req.LogID), head); err != nil {
				return err
			}
			ids := make([]string, 0, len(rec.touched))
			for id := range rec.touched {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				r := rec.touched[id]
				if err := tx.Put(bucketOperatorRestorations, target+"\x00"+id, r); err != nil {
					return err
				}
				if rec.before[id] != r.Coverage {
					if err := operatorCoverageEvent(tx, *r); err != nil {
						return err
					}
				}
				if len(head.Restorations) < 100 {
					head.Restorations = append(head.Restorations, *r)
				}
			}
			out = head
			return tx.Audit(contract.AuditEntry{Principal: c.Principal.PrincipalID, Operation: "frontdoor_audit.import", Target: target, Subject: fd.Key.KeyID, Outcome: "allowed",
				Reason: fmt.Sprintf("entries %d-%d", entries[start].Seq, head.HeadSeq)})
		})
		return out, err
	})
	s.Handle("getFrontDoorReconciliation", func(c *Call) (any, error) {
		target := c.Param("target")
		fd, err := s.frontDoor(target)
		if err != nil {
			return nil, err
		}
		logID := c.Request.URL.Query().Get("log_id")
		if logID != "" && !logIDPattern.MatchString(logID) {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "log_id must be 64 lowercase hex digits")
		}
		var out contract.FrontDoorReconciliation
		requestedLogID := logID
		err = s.opts.Store.View(func(tx *store.Tx) error {
			// A read is run again on a fresh snapshot if a group slot it had
			// not read yet was retired under it (Store.View): start over.
			logID, out = requestedLogID, contract.FrontDoorReconciliation{}
			if logID == "" {
				// The most recently imported log of this key.
				var latest time.Time
				if err := tx.ForEach(bucketFrontDoorHeads, target+"\x00"+fd.Key.KeyID+"\x00", "", func(_ string, raw []byte) error {
					var h contract.FrontDoorReconciliation
					if err := json.Unmarshal(raw, &h); err != nil {
						return err
					}
					if h.UpdatedAt != nil && h.UpdatedAt.After(latest) {
						latest, logID = *h.UpdatedAt, h.LogID
					}
					return nil
				}); err != nil {
					return err
				}
			}
			if out, err = loadFrontDoorHead(tx, target, fd, logID); err != nil {
				return err
			}
			all, err := listOperatorRestorations(tx, target)
			for _, r := range all {
				if r.Coverage != "restored" && len(out.Restorations) < 100 {
					out.Restorations = append(out.Restorations, r)
				}
			}
			return err
		})
		return out, err
	})
	s.Handle("listOperatorRestorations", func(c *Call) (any, error) {
		out := contract.OperatorRestorationList{Restorations: []contract.OperatorRestoration{}}
		err := s.opts.Store.View(func(tx *store.Tx) error {
			// A read is run again on a fresh snapshot if a group slot it had
			// not read yet was retired under it (Store.View): start over.
			out.Restorations = out.Restorations[:0]
			all, err := listOperatorRestorations(tx, c.Param("target"))
			if len(all) > 100 {
				all = all[:100]
			}
			out.Restorations = append(out.Restorations, all...)
			return err
		})
		return out, err
	})
}

// frontDoor returns the configured front door of target.
func (s *Server) frontDoor(target string) (*FrontDoorTrust, error) {
	fd, ok := s.opts.FrontDoors[target]
	if !ok || fd.verifier == nil {
		return nil, contract.Errorf(contract.ErrCapabilityUnavailable, "no front door receipt key is configured for target %s on this platform", target)
	}
	return fd, nil
}

// NewFrontDoorTrust checks a front door's receipt key for the platform
// configuration.
func NewFrontDoorTrust(installation string, key emergency.PublicKey) (*FrontDoorTrust, error) {
	v, err := emergency.NewVerifier(emergency.RoleFrontDoor, key)
	if err != nil {
		return nil, err
	}
	return &FrontDoorTrust{Installation: installation, Key: key, verifier: v}, nil
}

var logIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func headKey(target string, fd *FrontDoorTrust, logID string) string {
	return target + "\x00" + fd.Key.KeyID + "\x00" + logID
}

// loadFrontDoorHead returns the platform's head in one log ("" and an
// unknown log: nothing reconciled yet).
func loadFrontDoorHead(tx *store.Tx, target string, fd *FrontDoorTrust, logID string) (contract.FrontDoorReconciliation, error) {
	var head contract.FrontDoorReconciliation
	found := false
	if logID != "" {
		var err error
		if found, err = tx.Get(bucketFrontDoorHeads, headKey(target, fd, logID), &head); err != nil {
			return head, err
		}
	}
	if !found {
		head = contract.FrontDoorReconciliation{Format: contract.FormatFrontDoorReconciliation, Target: target, Installation: fd.Installation, FrontDoorKeyID: fd.Key.KeyID, LogID: logID}
	}
	head.Imported = 0
	head.Restorations = []contract.OperatorRestoration{}
	return head, nil
}

// listOperatorRestorations returns a target's operator restorations,
// newest activation first.
func listOperatorRestorations(tx *store.Tx, target string) ([]contract.OperatorRestoration, error) {
	var out []contract.OperatorRestoration
	err := tx.ForEach(bucketOperatorRestorations, target+"\x00", "", func(_ string, raw []byte) error {
		var r contract.OperatorRestoration
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		out = append(out, r)
		return nil
	})
	sort.SliceStable(out, func(i, j int) bool { return out[i].ActivatedAt.After(out[j].ActivatedAt) })
	return out, err
}

// reconciler applies verified audit entries to the platform's records.
type reconciler struct {
	tx      *store.Tx
	target  string
	fd      *FrontDoorTrust
	head    *contract.FrontDoorReconciliation
	now     time.Time
	by      string
	touched map[string]*contract.OperatorRestoration
	before  map[string]string // coverage before this import ("" for new)
	latest  string            // the most recently activated restoration seen
}

func (r *reconciler) restoration(id string) (*contract.OperatorRestoration, error) {
	if o, ok := r.touched[id]; ok {
		return o, nil
	}
	var o contract.OperatorRestoration
	found, err := r.tx.Get(bucketOperatorRestorations, r.target+"\x00"+id, &o)
	if err != nil || !found {
		return nil, err
	}
	r.touched[id], r.before[id] = &o, o.Coverage
	return &o, nil
}

func decodeDetail(e emergency.AuditEntry, v any) error {
	dec := json.NewDecoder(bytes.NewReader(e.Detail))
	if err := dec.Decode(v); err != nil {
		return contract.Errorf(contract.ErrInvalidRequest, "front door audit entry %d (%s) has a malformed detail", e.Seq, e.Kind)
	}
	return nil
}

func (r *reconciler) apply(e emergency.AuditEntry) error {
	switch e.Kind {
	case emergency.AuditStarted:
		r.head.FrontDoorStarts++
	case emergency.AuditActivationRefused:
		r.head.RefusedActivations++
	case emergency.AuditRetirementRefused:
		r.head.RefusedRetirements++
	case emergency.AuditRouteUnavailable:
		var d struct {
			Closed int64 `json:"connections_closed"`
		}
		if err := decodeDetail(e, &d); err != nil {
			return err
		}
		r.head.UnroutedConnections += max(d.Closed, 0)
	case emergency.AuditActivationAccepted:
		var d struct {
			Destination   string    `json:"destination"`
			ClientAuth    string    `json:"client_auth"`
			CertSHA256    string    `json:"cert_sha256"`
			Reason        string    `json:"reason"`
			IssuedAt      time.Time `json:"issued_at"`
			ExpiresAt     time.Time `json:"expires_at"`
			OperatorKeyID string    `json:"operator_key_id"`
		}
		if err := decodeDetail(e, &d); err != nil {
			return err
		}
		if prior, err := r.restoration(e.RestorationID); err != nil {
			return err
		} else if prior != nil {
			return contract.Errorf(contract.ErrConflict, "front door audit entry %d opens restoration %s a second time", e.Seq, e.RestorationID)
		}
		o := &contract.OperatorRestoration{Format: contract.FormatOperatorRestoration, RestorationID: e.RestorationID, Target: r.target, Installation: e.Installation,
			Generation: e.Generation, Destination: d.Destination, ClientAuth: d.ClientAuth, CertSHA256: d.CertSHA256, Reason: d.Reason, OperatorKeyID: d.OperatorKeyID,
			FrontDoorKeyID: e.KeyID, IssuedAt: d.IssuedAt.UTC(), ActivatedAt: e.At.UTC(), ExpiresAt: d.ExpiresAt.UTC(), Coverage: "lost", AuditFirstSeq: e.Seq}
		r.touched[e.RestorationID], r.before[e.RestorationID] = o, ""
		r.latest = e.RestorationID
		return r.touch(o, e)
	case emergency.AuditRetirementAccepted:
		o, err := r.restoration(e.RestorationID)
		if err != nil || o == nil {
			return err // a retirement of a restoration never opened here
		}
		var d struct {
			RetiredAt time.Time `json:"retired_at"`
		}
		if err := decodeDetail(e, &d); err != nil {
			return err
		}
		t := d.RetiredAt.UTC()
		o.RetiredAt = &t
		if o.Closure == nil {
			o.Coverage = "closure_pending"
		}
		return r.touch(o, e)
	case emergency.AuditClosure:
		var d struct {
			Cause               string `json:"cause"`
			ConnectionsClosed   int    `json:"connections_closed"`
			Receipt             string `json:"receipt"`
			ExpiredWhileStopped bool   `json:"expired_while_stopped"`
		}
		if err := decodeDetail(e, &d); err != nil {
			return err
		}
		var claims emergency.Closure
		if err := r.fd.verifier.Open(emergency.ClosurePrefix, d.Receipt, &claims); err != nil {
			return contract.Errorf(contract.ErrInvalidRequest, "front door audit entry %d: closure receipt: %s", e.Seq, err.Error())
		}
		if claims.Installation != e.Installation || claims.Target != r.target || claims.RestorationID != e.RestorationID || claims.Generation != e.Generation ||
			claims.Cause != d.Cause || claims.ConnectionsClosed != d.ConnectionsClosed || (claims.Cause != emergency.CauseRetired && claims.Cause != emergency.CauseExpired) {
			return contract.Errorf(contract.ErrInvalidRequest, "front door audit entry %d: the closure receipt does not match the entry", e.Seq)
		}
		o, err := r.restoration(e.RestorationID)
		if err != nil || o == nil {
			return err // closed without ever opening here: no coverage was lost
		}
		if o.Closure != nil {
			return contract.Errorf(contract.ErrConflict, "front door audit entry %d closes restoration %s a second time", e.Seq, e.RestorationID)
		}
		o.Closure = &contract.OperatorRestorationClosure{Cause: claims.Cause, ClosedAt: claims.ClosedAt.UTC(), ConnectionsClosed: claims.ConnectionsClosed, ExpiredWhileStopped: d.ExpiredWhileStopped, Receipt: d.Receipt}
		o.Coverage = "restored"
		return r.touch(o, e)
	case emergency.AuditConnection:
		o, err := r.restoration(e.RestorationID)
		if err != nil {
			return err
		}
		if o == nil {
			return contract.Errorf(contract.ErrConflict, "front door audit entry %d records a connection of restoration %s, which this log never opened", e.Seq, e.RestorationID)
		}
		var d struct {
			StartedAt time.Time `json:"started_at"`
			EndedAt   time.Time `json:"ended_at"`
			In        int64     `json:"bytes_from_client"`
			Out       int64     `json:"bytes_to_client"`
		}
		if err := decodeDetail(e, &d); err != nil {
			return err
		}
		t := &o.Traffic
		t.RecordedConnections++
		t.BytesFromClients += max(d.In, 0)
		t.BytesToClients += max(d.Out, 0)
		if start := d.StartedAt.UTC(); t.FirstConnectionAt == nil || start.Before(*t.FirstConnectionAt) {
			t.FirstConnectionAt = &start
		}
		if end := d.EndedAt.UTC(); t.LastConnectionEndedAt == nil || end.After(*t.LastConnectionEndedAt) {
			t.LastConnectionEndedAt = &end
		}
		return r.touch(o, e)
	case emergency.AuditConnectionsSummary:
		var d struct {
			N int64 `json:"unrecorded_connections"`
		}
		if err := decodeDetail(e, &d); err != nil {
			return err
		}
		// Earlier front doors summarized at shutdown without naming the
		// restoration; only restoration connections are ever counted, so
		// they belong to the latest one opened.
		id := e.RestorationID
		if id == "" {
			id = r.latest
			if id == "" {
				all, err := listOperatorRestorations(r.tx, r.target)
				if err != nil {
					return err
				}
				if len(all) > 0 {
					id = all[0].RestorationID
				}
			}
		}
		o, err := r.restoration(id)
		if err != nil || o == nil {
			return err
		}
		o.Traffic.UnrecordedConnections += max(d.N, 0)
		return r.touch(o, e)
	}
	// Entry kinds this platform does not know are verified and skipped.
	return nil
}

func (r *reconciler) touch(o *contract.OperatorRestoration, e emergency.AuditEntry) error {
	o.AuditLastSeq = e.Seq
	o.ReconciledAt, o.ReconciledBy = r.now, r.by
	o.Traffic.CapturedBySentry = false
	return nil
}

// operatorCoverageEvent journals a coverage change learned from the front
// door.
func operatorCoverageEvent(tx *store.Tx, r contract.OperatorRestoration) error {
	data, _ := json.Marshal(map[string]any{"restoration_id": r.RestorationID, "origin": "operator_frontdoor", "generation": r.Generation, "coverage": r.Coverage,
		"reason": r.Reason, "activated_at": r.ActivatedAt, "expires_at": r.ExpiresAt, "retired_at": r.RetiredAt, "closure": r.Closure, "traffic": r.Traffic})
	_, err := tx.AppendEvent(contract.Event{Type: contract.EventCoverageChanged, Target: r.Target, Subject: contract.Subject{Kind: "coverage", ID: r.RestorationID}, Data: data})
	return err
}
