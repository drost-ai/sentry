package store

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/drost-ai/sentry/internal/catalog"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

// Sensor records (E05, docs/e05-sensor-contract.md) share the record
// catalog, envelope sealing, epochs, journal, archive custody and retention
// with producer records. Their projections, time index and lookup indexes
// are their own, so HTTP observation queries, impact baselines and E04
// clients never meet a sensor record.
const (
	// bucketSensorObs: evidence ID -> contract.SensorObservation.
	bucketSensorObs = "sensor_observations"
	// bucketSensorTime: target \0 time key \0 evidence ID -> plane \0 kind.
	bucketSensorTime = "sensor_by_time"
	// bucketSensorIndex: target \0 dimension \0 value \0 time key \0
	// evidence ID -> nil, for the node, pod, container, exec and audit
	// lookups of the sensor query.
	bucketSensorIndex = "sensor_index"
	// bucketSensorSources: target \0 producer -> contract.SensorSource.
	bucketSensorSources = "sensor_sources"
	// bucketSensorEnrollments: binding -> contract.SensorEnrollment.
	bucketSensorEnrollments = "sensor_enrollments"
	// bucketSensorEnrolled: binding \0 node UID -> EnrolledPod (the last
	// pod that enrolled the node).
	bucketSensorEnrolled = "sensor_enrolled_pods"
	// bucketSensorSuperseded: binding \x00 node UID \x00 pod UID ->
	// SupersededPod (a pod another replaced on its node; it never enrolls
	// that node again through the binding).
	bucketSensorSuperseded = "sensor_superseded_pods"
)

// Sensor lookup dimensions.
const (
	SensorDimNode      = "node"
	SensorDimPod       = "pod"
	SensorDimContainer = "ctr"
	SensorDimExec      = "exec"
	SensorDimAudit     = "audit"
)

// ErrSensorRecord is returned by producer-record reads of a sensor record.
var ErrSensorRecord = errors.New("the evidence is a sensor record")

// IndexObservations and IndexSensor name the two record time indexes
// retention walks (RecordIndex).
const (
	IndexObservations = bucketObsTime
	IndexSensor       = bucketSensorTime
)

// RecordIndex scans one of the record time indexes of a target in
// ascending order after the key after (exclusive) up to and including
// until; fn receives each index key and evidence ID.
func (t *Tx) RecordIndex(index, target, after string, until time.Time, fn func(key, evidenceID string) error) error {
	if index != IndexObservations && index != IndexSensor {
		return fmt.Errorf("unknown record index %q", index)
	}
	prefix := target + "\x00"
	limit := prefix + TimeKey(until) + "\x01"
	// The per-record planner handles ordinary rows only. Grouped members,
	// sensor records and (in a catalog that may hold HTTP groups) HTTP
	// exchanges alike, are retired with their groups and never visited
	// here; a copied-out exception is an ordinary row and is.
	iterate := t.ForEach
	if t.s.groupRetention != nil && (index == IndexSensor || t.s.httpGroups) {
		iterate = t.ForEachLegacy
	}
	return iterate(index, prefix, after, func(k string, _ []byte) error {
		if k > limit {
			return ErrStop
		}
		return fn(k, k[strings.LastIndexByte(k, 0)+1:])
	})
}

// SensorSource returns a registered sensor source.
func (t *Tx) SensorSource(target, producer string) (*contract.SensorSource, error) {
	var src contract.SensorSource
	found, err := t.Get(bucketSensorSources, target+"\x00"+producer, &src)
	if err != nil || !found {
		return nil, err
	}
	return &src, nil
}

// SensorSources lists a target's registered sensor sources.
func (t *Tx) SensorSources(target string) ([]contract.SensorSource, error) {
	out := []contract.SensorSource{}
	err := t.ForEach(bucketSensorSources, target+"\x00", "", func(_ string, raw []byte) error {
		var src contract.SensorSource
		if err := json.Unmarshal(raw, &src); err != nil {
			return err
		}
		out = append(out, src)
		return nil
	})
	return out, err
}

// ProducerNameInUse reports whether a producer name already has epochs
// (records) for the target. Producer and sensor producers share one
// identity space per target, so a name belongs to one of them only.
func (t *Tx) ProducerNameInUse(target, producer string) bool {
	used := false
	_ = t.ForEach(bucketEpochs, target+"\x00"+producer+"\x00", "", func(string, []byte) error {
		used = true
		return ErrStop
	})
	return used
}

// PutSensorSource registers (or re-registers, unchanged) a sensor source.
func (t *Tx) PutSensorSource(src contract.SensorSource) error {
	return t.Put(bucketSensorSources, src.Target+"\x00"+src.Producer, src)
}

// SensorEnrollment returns an enrollment binding.
func (t *Tx) SensorEnrollment(binding string) (*contract.SensorEnrollment, error) {
	var e contract.SensorEnrollment
	found, err := t.Get(bucketSensorEnrollments, binding, &e)
	if err != nil || !found {
		return nil, err
	}
	return &e, nil
}

// SensorEnrollments lists the enrollment bindings.
func (t *Tx) SensorEnrollments() ([]contract.SensorEnrollment, error) {
	out := []contract.SensorEnrollment{}
	err := t.ForEach(bucketSensorEnrollments, "", "", func(_ string, raw []byte) error {
		var e contract.SensorEnrollment
		if err := json.Unmarshal(raw, &e); err != nil {
			return err
		}
		out = append(out, e)
		return nil
	})
	return out, err
}

// PutSensorEnrollment registers or replaces an enrollment binding.
func (t *Tx) PutSensorEnrollment(e contract.SensorEnrollment) error {
	return t.Put(bucketSensorEnrollments, e.Binding, e)
}

// DeleteSensorEnrollment removes an enrollment binding and its nodes'
// enrollment records.
func (t *Tx) DeleteSensorEnrollment(binding string) error {
	var keys []string
	if err := t.ForEach(bucketSensorEnrolled, binding+"\x00", "", func(k string, _ []byte) error {
		keys = append(keys, k)
		return nil
	}); err != nil {
		return err
	}
	for _, k := range keys {
		if err := t.Delete(bucketSensorEnrolled, k); err != nil {
			return err
		}
	}
	// The binding's fences end with it: a binding registered again under
	// the name starts without enrollments.
	keys = keys[:0]
	if err := t.ForEach(bucketSensorSuperseded, binding+"\x00", "", func(k string, _ []byte) error {
		keys = append(keys, k)
		return nil
	}); err != nil {
		return err
	}
	for _, k := range keys {
		if err := t.Delete(bucketSensorSuperseded, k); err != nil {
			return err
		}
	}
	return t.Delete(bucketSensorEnrollments, binding)
}

// EnrolledPod is the last pod that enrolled a node through a binding.
type EnrolledPod struct {
	PodUID     string    `json:"pod_uid"`
	PodName    string    `json:"pod_name"`
	IssuedAt   time.Time `json:"issued_at"` // its token's iat
	EnrolledAt time.Time `json:"enrolled_at"`
}

// EnrolledPod returns the last pod that enrolled nodeUID through binding.
func (t *Tx) EnrolledPod(binding, nodeUID string) (*EnrolledPod, error) {
	var p EnrolledPod
	found, err := t.Get(bucketSensorEnrolled, binding+"\x00"+nodeUID, &p)
	if err != nil || !found {
		return nil, err
	}
	return &p, nil
}

// PutEnrolledPod records the pod that enrolled nodeUID through binding.
func (t *Tx) PutEnrolledPod(binding, nodeUID string, p EnrolledPod) error {
	return t.Put(bucketSensorEnrolled, binding+"\x00"+nodeUID, p)
}

// SupersededPod is a pod another pod replaced on its node.
type SupersededPod struct {
	PodName      string    `json:"pod_name"`
	SupersededAt time.Time `json:"superseded_at"`
	By           string    `json:"by"` // the replacing pod's UID
}

// SupersededPod returns the fence of podUID on nodeUID through binding,
// nil when the pod was never replaced there.
func (t *Tx) SupersededPod(binding, nodeUID, podUID string) (*SupersededPod, error) {
	var p SupersededPod
	found, err := t.Get(bucketSensorSuperseded, binding+"\x00"+nodeUID+"\x00"+podUID, &p)
	if err != nil || !found {
		return nil, err
	}
	return &p, nil
}

// PutSupersededPod fences podUID on nodeUID through binding for good.
func (t *Tx) PutSupersededPod(binding, nodeUID, podUID string, p SupersededPod) error {
	return t.Put(bucketSensorSuperseded, binding+"\x00"+nodeUID+"\x00"+podUID, p)
}

// EnrollableSources lists the active node sources of nodeUID in cluster
// registered for enrollment through binding, across targets.
func (t *Tx) EnrollableSources(binding, cluster, nodeUID string) ([]contract.SensorSource, error) {
	var out []contract.SensorSource
	err := t.ForEach(bucketSensorSources, "", "", func(_ string, raw []byte) error {
		var src contract.SensorSource
		if err := json.Unmarshal(raw, &src); err != nil {
			return err
		}
		if src.Enrollment == binding && src.Cluster == cluster && src.NodeUID == nodeUID && src.RetiredAt == nil {
			out = append(out, src)
		}
		return nil
	})
	return out, err
}

// SensorHook runs in the commit transaction of each new sensor record
// (archive queueing, retention lateness, coverage); it may set the
// projection's archive state.
type SensorHook func(tx *Tx, rec *contract.SensorRecord, evidenceID string, obs *contract.SensorObservation) error

// CommitSensorRecords commits sensor records in order within one catalog
// transaction (group-committed), each under its own savepoint, exactly as
// CommitRecords does for producer records: a record outside its producer's
// registered sensor source, of an unregistered epoch, or conflicting with a
// committed record of the same identity is rejected alone; a repeated
// identical record returns its original receipt with duplicate=true.
func (s *Store) CommitSensorRecords(b ProducerBinding, recs []*contract.SensorRecord, hooks []SensorHook) ([]CommitResult, error) {
	finish, opErr := s.operation()
	if opErr != nil {
		return nil, opErr
	}
	defer finish()
	preps, err := s.prepareSensorRecords(b, recs)
	if err != nil {
		return nil, err
	}
	if s.sharedPayloads && s.groupRetention == nil {
		values := make([]*prepared, len(preps))
		for i := range preps {
			values[i] = &preps[i].prepared
		}
		files, err := s.attachSharedEnvelopes(b.Target, values)
		if err != nil {
			return nil, err
		}
		defer func() {
			for _, file := range files {
				file.release()
			}
		}()
	}
	results := make([]CommitResult, len(recs))
	err = s.UpdateGroupedLane(catalog.LaneIngest, func(tx *Tx) error {
		previousNativeBatch := tx.nativeSensorAdmissionBatch
		tx.nativeSensorAdmissionBatch = s.groupRetention != nil && s.groupRetention.CustodyMode == SealedGroupCustodyV1
		defer func() { tx.nativeSensorAdmissionBatch = previousNativeBatch }()
		ids := make([]string, 0, len(recs))
		for i := range recs {
			if preps[i].err == nil {
				ids = append(ids, preps[i].evidenceID)
			}
		}
		tx.Prefetch(bucketRecords, ids)
		for _, fn := range s.prefetchers {
			fn(tx, ids)
		}
		for i, rec := range recs {
			results[i] = CommitResult{}
			if preps[i].err != nil {
				results[i].Err = preps[i].err
				continue
			}
			sp := tx.Savepoint()
			receipt, err := tx.commitSensorRecord(b, rec, hooks, preps[i])
			if err != nil {
				var apiErr *contract.APIError
				if errors.As(err, &apiErr) && tx.err == nil && !retryableJournalError(err) {
					tx.RollbackTo(sp)
					results[i].Err = err
					continue
				}
				return err
			}
			results[i].Receipt = receipt
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return results, nil
}

// checkSensorScope holds a record to its producer's registered source.
func checkSensorScope(src *contract.SensorSource, rec *contract.SensorRecord) error {
	if src == nil {
		return contract.Errorf(contract.ErrSensorScope, "no sensor source is registered for this target and producer").WithDetail("reason", "source_unregistered")
	}
	if src.RetiredAt != nil {
		return contract.Errorf(contract.ErrSensorScope, "the sensor source was retired").WithDetail("reason", "source_retired")
	}
	if !slices.Contains(src.Kinds, rec.Kind) {
		return contract.Errorf(contract.ErrSensorScope, "the sensor source is not registered for %s records", rec.Kind).WithDetail("reason", "kind_not_registered")
	}
	if rec.Kind == contract.SensorGap && !slices.Contains(src.Planes, rec.Gap.Plane) {
		return contract.Errorf(contract.ErrSensorScope, "the sensor source does not report the %s plane", rec.Gap.Plane).WithDetail("reason", "plane_not_registered")
	}
	if rec.Kind == contract.SensorHeartbeat {
		for _, p := range rec.Heartbeat.Planes {
			if !slices.Contains(src.Planes, p.Plane) {
				return contract.Errorf(contract.ErrSensorScope, "the sensor source does not report the %s plane", p.Plane).WithDetail("reason", "plane_not_registered")
			}
		}
	}
	if rec.Scope.Cluster != src.Cluster {
		return contract.Errorf(contract.ErrSensorScope, "the record names a different cluster incarnation than its source").WithDetail("reason", "cluster_mismatch")
	}
	if src.NodeUID != "" && rec.Scope.NodeUID != "" && rec.Scope.NodeUID != src.NodeUID {
		return contract.Errorf(contract.ErrSensorScope, "the record names a different node than its source").WithDetail("reason", "node_mismatch")
	}
	if src.NodeUID == "" && rec.Scope.NodeUID != "" {
		return contract.Errorf(contract.ErrSensorScope, "a cluster-scoped source cannot submit node records").WithDetail("reason", "node_mismatch")
	}
	return nil
}

func (t *Tx) commitSensorRecord(b ProducerBinding, rec *contract.SensorRecord, hooks []SensorHook, p preparedSensorRecord) (contract.RecordReceipt, error) {
	s := t.s
	var receipt contract.RecordReceipt
	src, err := t.SensorSource(b.Target, b.Producer)
	if err != nil {
		return receipt, err
	}
	if err := checkSensorScope(src, rec); err != nil {
		return receipt, err
	}
	var epoch epochEntry
	if found, err := t.Get(bucketEpochs, epochKey(b, rec.Identity.Epoch), &epoch); err != nil {
		return receipt, err
	} else if !found {
		return receipt, contract.Errorf(contract.ErrConflict, "epoch is not registered for this producer").WithDetail("reason", "epoch_unregistered")
	}
	var existing recordEntry
	if found, err := t.readRecordEntry(p.evidenceID, &existing); err != nil {
		return receipt, err
	} else if !found && epoch.Replay.fences(rec.Identity.Sequence) {
		return receipt, epoch.Replay.belowFloor(s.Incarnation())
	} else if found {
		if existing.DigestMAC != p.digestMAC {
			return receipt, contract.Errorf(contract.ErrIdentityConflict, "a different record was already committed for this identity")
		}
		archive := contract.ArchiveLocalOnly
		if obs, found, err := t.SensorObservation(p.evidenceID); err == nil && found && obs.Durability.Archive != "" {
			archive = obs.Durability.Archive
		}
		return contract.RecordReceipt{EvidenceID: p.evidenceID, JournalSeq: existing.JournalSeq, LocalDurableAt: existing.LocalDurableAt, Archive: archive, Duplicate: true, Domain: s.DurabilityDomain()}, nil
	}
	if err := t.checkJournalAdmission(0); err != nil {
		return receipt, err
	}
	group, restore, err := t.beginSensorGroup(rec, p.evidenceID)
	if err != nil {
		return receipt, err
	}
	defer restore()
	envelope := p.envelope
	now := s.clock()
	obs := contract.ProjectSensor(rec, p.evidenceID)
	if rec.Exec != nil && len(rec.Exec.Argv) > 0 && obs.Process != nil {
		obs.Process.ArgvFingerprint = contract.ArgvFingerprint(s.key.Subkey(seal.PurposeFingerprint), rec.Identity.Target, rec.Exec.Argv)
	}
	// A record beyond its epoch's next sequence follows records this
	// platform does not hold: rejected ones, or ones acknowledged in a
	// history a restore rolled back. The record says so (the producer
	// may already have discarded them), and coverage marks the loss.
	if epoch.CommittedCount > 0 && rec.Identity.Sequence > epoch.LastSequence+1 && len(obs.Uncertainties) < 8 {
		obs.Uncertainties = append(obs.Uncertainties, contract.UncertainSequenceGap)
	}
	data, err := json.Marshal(contract.SensorEventData{EvidenceID: p.evidenceID, Kind: rec.Kind, Plane: obs.Plane, NodeUID: rec.Scope.NodeUID,
		ObservedAt: rec.Times.ObservedAt, LocalDurableAt: now})
	if err != nil {
		return receipt, err
	}
	event, err := t.AppendEvent(contract.Event{Type: contract.EventSensorRecorded, Target: rec.Identity.Target, Subject: contract.Subject{Kind: "observation", ID: p.evidenceID}, Data: data})
	if err != nil {
		return receipt, err
	}
	obs.Durability = contract.Durability{State: contract.DurabilityLocalDurable, Archive: contract.ArchiveLocalOnly, ProducerSealed: rec.Times.SealedAt, LocalDurable: &now}
	obs.JournalSeq = event.Sequence
	if group != nil && group.SealedCustody() {
		obs.Durability.Archive = contract.ArchivePending
	}
	for _, h := range hooks {
		if err := h(t, rec, p.evidenceID, &obs); err != nil {
			return receipt, err
		}
	}
	if err := t.putSensorObservation(obs); err != nil {
		return receipt, err
	}
	target, tk := rec.Identity.Target, TimeKey(rec.Times.ObservedAt)
	if err := t.PutRaw(bucketSensorTime, target+"\x00"+tk+"\x00"+p.evidenceID, []byte(obs.Plane+"\x00"+rec.Kind)); err != nil {
		return receipt, err
	}
	for _, k := range sensorIndexKeys(rec, tk, p.evidenceID) {
		if err := t.PutRaw(bucketSensorIndex, k, nil); err != nil {
			return receipt, err
		}
	}
	entry := recordEntry{
		EvidenceID: p.evidenceID, Format: contract.FormatSensorRecord, Identity: rec.Identity, Kind: rec.Kind, Target: target,
		ObservedAt: rec.Times.ObservedAt, CompletedAt: rec.Times.ObservedAt, SealedAt: rec.Times.SealedAt, LocalDurableAt: now,
		DigestMAC: p.digestMAC, JournalSeq: event.Sequence,
	}
	if group != nil {
		entry.Group = group.ID
		if group.SealedCustody() {
			entry.GroupOrdinal = group.Count + 1
			entry.ArchiveEnvelopeBytes = p.archiveBytes
			entry.GroupMemberMAC = t.memberAdmissionMAC(group, &entry)
		}
		entry.GroupIndexKeys = sensorIndexKeys(rec, tk, p.evidenceID)
	}
	if p.shared != nil {
		if err := t.putSharedRecord(entry, p.shared); err != nil {
			return receipt, err
		}
	} else if err := t.putRecord(entry, envelope); err != nil {
		return receipt, err
	}
	if err := t.finishSensorGroup(group, rec, event.Sequence, len(envelope)); err != nil {
		return receipt, err
	}
	epoch.markMetadata()
	if rec.Identity.Sequence > epoch.LastSequence {
		epoch.LastSequence = rec.Identity.Sequence
	}
	epoch.CommittedCount++
	epoch.LastCommitAt = &now
	if err := t.Put(bucketEpochs, epochKey(b, rec.Identity.Epoch), epoch); err != nil {
		return receipt, err
	}
	return contract.RecordReceipt{EvidenceID: p.evidenceID, JournalSeq: event.Sequence, LocalDurableAt: now, Archive: obs.Durability.Archive, Domain: s.DurabilityDomain()}, nil
}

// sensorIndexKeys are the lookup index keys of a sensor record.
func sensorIndexKeys(rec *contract.SensorRecord, tk, evidenceID string) []string {
	target := rec.Identity.Target
	var keys []string
	add := func(dim, value string) {
		if value != "" {
			keys = append(keys, target+"\x00"+dim+"\x00"+value+"\x00"+tk+"\x00"+evidenceID)
		}
	}
	add(SensorDimNode, rec.Scope.NodeUID)
	if w := rec.Workload; w != nil {
		add(SensorDimPod, w.PodUID)
		add(SensorDimContainer, w.ContainerID)
	}
	switch {
	case rec.Exec != nil:
		add(SensorDimExec, rec.Exec.Process.ExecID)
		if rec.Exec.Parent != nil {
			// A child's exec is found from its parent's lifetime too.
			add(SensorDimExec, rec.Exec.Parent.ExecID)
		}
	case rec.Exit != nil:
		add(SensorDimExec, rec.Exit.Process.ExecID)
	case rec.File != nil:
		add(SensorDimExec, rec.File.Process.ExecID)
	case rec.Socket != nil && rec.Socket.Process != nil:
		add(SensorDimExec, rec.Socket.Process.ExecID)
	case rec.Audit != nil:
		add(SensorDimAudit, rec.Audit.AuditID)
	case rec.Inventory != nil && rec.Inventory.Object == contract.InvPod:
		add(SensorDimPod, rec.Inventory.UID)
	}
	return keys
}

// SensorObservation returns a stored sensor projection.
func (t *Tx) SensorObservation(evidenceID string) (contract.SensorObservation, bool, error) {
	var stored storedSensorObservation
	// A projection lives with its record. Reading the record first places it
	// (key-filtered); without that each projection read by ID alone searched
	// every live group, about 37 ms of writer time per detector citation in
	// aged run e10-aged-diagnostic-385f8c8-a.
	if t.s.hasGroups {
		if _, placed := t.groupLocations[bucketSensorObs][evidenceID]; !placed {
			var row recordEntry
			if _, err := t.readRecordEntry(evidenceID, &row); err != nil {
				return stored.SensorObservation, false, err
			}
		}
	}
	found, err := t.Get(bucketSensorObs, evidenceID, &stored)
	if err != nil || !found {
		return stored.SensorObservation, found, err
	}
	if stored.ArchiveFromNative {
		c, handled, err := t.ResolveNativeCustody(evidenceID)
		if err != nil {
			return contract.SensorObservation{}, false, err
		}
		if !handled || c == nil || c.Target != stored.Target {
			return contract.SensorObservation{}, false, ErrIntegrity
		}
		stored.Durability.Archive = c.State
	} else if stored.ArchiveFromCustody {
		state, found, err := t.sensorArchiveState(evidenceID, stored.Target)
		if err != nil {
			return contract.SensorObservation{}, false, err
		}
		if !found {
			return contract.SensorObservation{}, false, fmt.Errorf("%w: linked sensor custody is missing", ErrIntegrity)
		}
		stored.Durability.Archive = state
	}
	return stored.SensorObservation, true, nil
}

// PrefetchDetection reads the rows detection loads for a batch of journal
// events in one backend round trip per bucket where the backend can
// (Prefetch): the sensor records' projections and the producer records'
// catalog rows.
func (t *Tx) PrefetchDetection(sensorIDs, recordIDs []string) {
	// Even a sensor kind with no rule needs its tombstone checked for the
	// existing input-gap behavior. Fetch those small metadata rows together;
	// log/flow-heavy batches otherwise issue one extra query per ignored record.
	ids := make([]string, 0, len(sensorIDs)+len(recordIDs))
	ids = append(ids, sensorIDs...)
	ids = append(ids, recordIDs...)
	t.Prefetch(bucketRecords, ids)
	t.PrefetchSensorObservations(sensorIDs)
	if _, supported := t.btx.(catalog.BatchReader); !supported {
		return
	}

	// The detector supplies at most one bounded preparation batch. Batch
	// the ordinary split envelopes and small HTTP parts in this snapshot.
	// RawRecord and RecordBodyPrefix still authenticate every read and
	// retain their existing staged, archived and file-backed fallbacks.
	var envelopes, staged, bodies []string
	for _, id := range recordIDs {
		var entry recordEntry
		found, err := t.readRecordEntry(id, &entry)
		if err != nil || !found || entry.Kind != contract.KindHTTPTransaction ||
			entry.Format != "" || entry.Group != "" || entry.Layout != layoutSplit ||
			entry.ExpiredAt != nil || entry.EvictedAt != nil {
			continue
		}
		envelopes = append(envelopes, id)
		for _, part := range entry.Blobs {
			if part.Size <= CatalogBodyMax && (part.Part == contract.PartRequestBody || part.Part == contract.PartResponseBody) {
				staged = append(staged, stagedKey(id, part.Part))
				bodies = append(bodies, part.BlobID)
			}
		}
	}
	t.Prefetch(bucketEnvelopes, envelopes)
	t.Prefetch(bucketStaged, staged)
	t.Prefetch(bucketBodies, bodies)
}

// SensorObservation is the non-transactional form of Tx.SensorObservation.
func (s *Store) SensorObservation(evidenceID string) (obs contract.SensorObservation, found bool, err error) {
	err = s.View(func(tx *Tx) error {
		obs, found, err = tx.SensorObservation(evidenceID)
		return err
	})
	return obs, found, err
}

// IsSensorRecord reports whether a committed record is a sensor record.
func (t *Tx) IsSensorRecord(evidenceID string) (bool, error) {
	var entry recordEntry
	found, err := t.readRecordEntry(evidenceID, &entry)
	return found && entry.Format == contract.FormatSensorRecord, err
}

// SetSensorArchiveState updates a sensor record's projected archive state.
func (t *Tx) SetSensorArchiveState(evidenceID, state string) error {
	obs, found, err := t.SensorObservation(evidenceID)
	if err != nil || !found {
		return err
	}
	obs.Durability.Archive = state
	return t.Put(bucketSensorObs, evidenceID, obs)
}

// RawSensorRecord returns a sensor record's verified envelope from
// wherever it remains (local, archive or preserved), decoded.
func (s *Store) RawSensorRecord(evidenceID string) (*contract.SensorRecord, string, error) {
	sensor := false
	err := s.View(func(tx *Tx) error {
		var err error
		sensor, err = tx.IsSensorRecord(evidenceID)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	if !sensor {
		return nil, "", os.ErrNotExist
	}
	plain, source, err := s.EnvelopeBytes(evidenceID)
	if err != nil {
		return nil, "", err
	}
	var rec contract.SensorRecord
	if err := json.Unmarshal(plain, &rec); err != nil || rec.Format != contract.FormatSensorRecord || rec.Identity.EvidenceID() != evidenceID {
		return nil, "", fmt.Errorf("%w: sensor envelope decode", ErrIntegrity)
	}
	return &rec, source, nil
}

// SensorScan is a bounded sensor observation query. Exactly one of the
// lookups (Dim/Value) or the time index is walked; every other filter
// narrows. Keep is applied last.
type SensorScan struct {
	Target    string
	Dim       string // "" walks the time index
	Value     string
	Planes    []string
	Kinds     []string
	Since     *time.Time
	Until     *time.Time
	After     string
	Limit     int
	ScanLimit int
	Keep      func(*contract.SensorObservation) bool
}

// QuerySensorObservations runs a sensor scan. The page token is opaque to
// clients and names the last index key visited.
func (s *Store) QuerySensorObservations(q SensorScan) (out []contract.SensorObservation, next string, scanned int, err error) {
	bucket, prefix := bucketSensorTime, q.Target+"\x00"
	if q.Dim != "" {
		bucket, prefix = bucketSensorIndex, q.Target+"\x00"+q.Dim+"\x00"+q.Value+"\x00"
	}
	start := ""
	if q.After != "" {
		raw, decodeErr := hex.DecodeString(strings.TrimPrefix(q.After, "s1_"))
		if decodeErr != nil || !strings.HasPrefix(q.After, "s1_") {
			return nil, "", 0, ErrBadPageToken
		}
		start = prefix + string(raw)
	} else if q.Since != nil {
		start = prefix + TimeKey(*q.Since)
	}
	out = []contract.SensorObservation{}
	err = s.View(func(tx *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		out, next, scanned = out[:0], "", 0
		visit := func(k string, v []byte) error {
			if q.Since != nil && k < prefix+TimeKey(*q.Since) {
				return nil
			}
			if q.Until != nil && k > prefix+TimeKey(*q.Until)+"\x01" {
				return ErrStop
			}
			scanned++
			if bucket == bucketSensorTime && (len(q.Planes) > 0 || len(q.Kinds) > 0) {
				plane, kind, _ := strings.Cut(string(v), "\x00")
				if (len(q.Planes) > 0 && !slices.Contains(q.Planes, plane)) || (len(q.Kinds) > 0 && !slices.Contains(q.Kinds, kind)) {
					return pageEnd(&next, k, prefix, scanned, q.ScanLimit)
				}
			}
			id := k[strings.LastIndexByte(k, 0)+1:]
			obs, found, err := tx.SensorObservation(id)
			if err != nil {
				return err
			}
			if found && (len(q.Planes) == 0 || slices.Contains(q.Planes, obs.Plane)) && (len(q.Kinds) == 0 || slices.Contains(q.Kinds, obs.Kind)) &&
				(q.Keep == nil || q.Keep(&obs)) {
				out = append(out, obs)
				if len(out) == q.Limit {
					next = "s1_" + hex.EncodeToString([]byte(k[len(prefix):]))
					return ErrStop
				}
			}
			return pageEnd(&next, k, prefix, scanned, q.ScanLimit)
		}
		type item struct {
			k string
			v []byte
		}
		var batch []item
		ended := false
		flush := func() error {
			if len(batch) == 0 {
				return nil
			}
			rows := batch
			batch = nil
			tx.DiscardReadCache()
			ids := make([]string, 0, len(rows))
			for _, row := range rows {
				ids = append(ids, row.k[strings.LastIndexByte(row.k, 0)+1:])
			}
			tx.PrefetchSensorObservations(ids)
			for _, row := range rows {
				if err := visit(row.k, row.v); err != nil {
					if errors.Is(err, ErrStop) {
						ended = true
					}
					return err
				}
			}
			return nil
		}
		collect := func(k string, v []byte) error {
			batch = append(batch, item{k, append([]byte(nil), v...)})
			if len(batch) == 128 {
				return flush()
			}
			return nil
		}
		var scanErr error
		if q.After != "" {
			scanErr = tx.ForEach(bucket, prefix, start, collect)
		} else if start != "" {
			scanErr = tx.forEachFrom(bucket, prefix, start, collect)
		} else {
			scanErr = tx.ForEach(bucket, prefix, "", collect)
		}
		if scanErr != nil && !errors.Is(scanErr, ErrStop) {
			return scanErr
		}
		if !ended {
			if err := flush(); err != nil && !errors.Is(err, ErrStop) {
				return err
			}
		}
		return nil
	})
	return out, next, scanned, err
}

// pageEnd stops a scan that reached its scan limit, leaving a page token.
func pageEnd(next *string, k, prefix string, scanned, limit int) error {
	if limit > 0 && scanned >= limit {
		*next = "s1_" + hex.EncodeToString([]byte(k[len(prefix):]))
		return ErrStop
	}
	return nil
}

// expireSensorDerived removes a sensor record's projection and indexes.
func (t *Tx) expireSensorDerived(entry recordEntry) error {
	var obs contract.SensorObservation
	found, err := t.Get(bucketSensorObs, entry.EvidenceID, &obs)
	if err != nil || !found {
		return err
	}
	if err := t.Delete(bucketSensorTime, entry.Target+"\x00"+TimeKey(entry.ObservedAt)+"\x00"+entry.EvidenceID); err != nil {
		return err
	}
	rec := contract.SensorRecord{Identity: obs.Identity, Kind: obs.Kind, Scope: obs.Scope, Workload: obs.Workload}
	switch {
	case obs.Process != nil && obs.Kind == contract.SensorProcessExec:
		rec.Exec = &contract.ProcessExec{Process: contract.ProcessRef{ExecID: obs.Process.ExecID}}
		if obs.Process.ParentExecID != "" {
			rec.Exec.Parent = &contract.ProcessRef{ExecID: obs.Process.ParentExecID}
		}
	case obs.Process != nil:
		rec.Exit = &contract.ProcessExit{Process: contract.ProcessRef{ExecID: obs.Process.ExecID}}
	case obs.File != nil:
		rec.File = &contract.FileAccess{Process: contract.ProcessRef{ExecID: obs.File.ExecID}}
	case obs.Socket != nil:
		rec.Socket = obs.Socket
	case obs.Audit != nil:
		rec.Audit = &contract.AuditEvent{AuditID: obs.Audit.AuditID}
	case obs.Inventory != nil:
		rec.Inventory = obs.Inventory
	}
	for _, k := range sensorIndexKeys(&rec, TimeKey(entry.ObservedAt), entry.EvidenceID) {
		if err := t.Delete(bucketSensorIndex, k); err != nil {
			return err
		}
	}
	return t.Delete(bucketSensorObs, entry.EvidenceID)
}

// validateSensorIndexes checks sensor projections against their time
// index and record rows (part of ValidateIndexes).
func (t *Tx) validateSensorIndexes(add func(Problem) error) error {
	if err := t.ForEach(bucketSensorTime, "", "", func(k string, _ []byte) error {
		parts := strings.Split(k, "\x00")
		if len(parts) != 3 {
			return add(Problem{"sensor_index", k, "malformed sensor time index key", "rebuild the sensor time index from the sensor observations"})
		}
		obs, found, err := t.SensorObservation(parts[2])
		if err != nil {
			return err
		}
		if !found {
			return add(Problem{"sensor_index", parts[2], "sensor time index entry without a sensor observation", "drop the index entry or restore the observation from its source"})
		}
		if obs.Target != parts[0] || TimeKey(obs.Times.ObservedAt) != parts[1] {
			return add(Problem{"sensor_index", parts[2], "sensor time index entry does not match the observation", "rebuild the sensor time index from the sensor observations"})
		}
		return nil
	}); err != nil {
		return err
	}
	return t.ForEach(bucketSensorObs, "", "", func(id string, raw []byte) error {
		var stored storedSensorObservation
		if err := json.Unmarshal(raw, &stored); err != nil {
			return add(Problem{"sensor_observation", id, "undecodable sensor observation", "restore it from the source catalog"})
		}
		obs := stored.SensorObservation
		if stored.ArchiveFromNative {
			c, handled, err := t.ResolveNativeCustody(id)
			if err != nil {
				return err
			}
			if !handled || c == nil || c.Target != obs.Target {
				return add(Problem{"sensor_custody", id, "native projection has missing or inconsistent custody", "restore a consistent native snapshot"})
			}
		} else if stored.ArchiveFromCustody {
			if _, found, err := t.sensorArchiveState(id, obs.Target); err != nil || !found {
				return add(Problem{"sensor_custody", id, "linked projection has missing or inconsistent custody", "restore both records from one consistent snapshot"})
			}
		}
		if t.GetRaw(bucketSensorTime, obs.Target+"\x00"+TimeKey(obs.Times.ObservedAt)+"\x00"+id) == nil {
			if err := add(Problem{"sensor_index", id, "sensor observation without a time index entry", "rebuild the sensor time index from the sensor observations"}); err != nil {
				return err
			}
		}
		var entry recordEntry
		found, err := t.readRecordEntry(id, &entry)
		if err != nil {
			return err
		}
		if !found || entry.Format != contract.FormatSensorRecord {
			return add(Problem{"record", id, "sensor observation without a sensor record row", "restore the record row from the source"})
		}
		return nil
	})
}

// CitedEvidence is what citation checks need from a committed record of
// either format: its target, custody, completeness and the time that
// counts for freshness (an HTTP record's observation time; a sensor
// record's source occurrence time, zero when the source states none or the
// event occurred long before collection, so it can never pass as fresh).
type CitedEvidence struct {
	Target       string
	Durability   contract.Durability
	Completeness contract.Completeness
	FreshAt      time.Time
	Sensor       bool
	Observation  contract.Observation // the HTTP projection when !Sensor
}

// HistoricAfter is how long before its collection a sensor event may have
// occurred and still count as fresh evidence.
const HistoricAfter = 5 * time.Minute

// CitedEvidence looks a cited evidence ID up in either projection.
func (t *Tx) CitedEvidence(evidenceID string) (CitedEvidence, bool, error) {
	obs, found, err := t.Observation(evidenceID)
	if err != nil {
		return CitedEvidence{}, false, err
	}
	if found {
		return CitedEvidence{Target: obs.Target, Durability: obs.Durability, Completeness: obs.Completeness, FreshAt: obs.ObservedAt, Observation: obs}, true, nil
	}
	sobs, found, err := t.SensorObservation(evidenceID)
	if err != nil || !found {
		return CitedEvidence{}, false, err
	}
	ce := CitedEvidence{Target: sobs.Target, Durability: sobs.Durability, Completeness: sobs.Completeness, Sensor: true}
	if o := sobs.Times.OccurredAt; o != nil && sobs.Times.ObservedAt.Sub(*o) <= HistoricAfter {
		ce.FreshAt = *o
		if o.After(sobs.Times.ObservedAt) {
			// A source clock ahead of collection never makes evidence
			// fresher than it was collected.
			ce.FreshAt = sobs.Times.ObservedAt
		}
	}
	return ce, true, nil
}
