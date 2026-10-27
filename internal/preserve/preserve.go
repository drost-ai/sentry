// Package preserve implements evidence preservation
// (docs/e03-custody-contract.md section 10.3).
//
// A job snapshots an exact selection (evidence IDs, an incident revision's
// evidence, or an action's citations) and, in the same transaction, places
// a preservation claim on every selected record through retention: a
// planned deletion is cancelled, and a record whose deletion was already
// dispatched is reported missing rather than claimed. The worker reads
// each record's verified bytes from wherever they remain (local custody,
// the archive, or an existing preserved copy), writes them into a DSA1
// segment of class "preserved" under a fresh payload key wrapped by the
// separate preservation key provider, uploads it conditionally and proves
// it (exact version, decryptable index listing every record, manifest read
// back) before one transaction records the preserved copies and releases
// the claims. Until that final state the source stays protected; a crash
// at any step resumes from the recorded segment state.
//
// The preservation key provider is separate from the routine one: keeping
// preserved data keeps no key that unwraps routine payload keys, and
// losing routine keys or copies does not affect preserved data.
package preserve

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/archive/segment"
	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/detect"
	"github.com/drost-ai/sentry/internal/durable"
	"github.com/drost-ai/sentry/internal/keys"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// Catalog buckets, queue, lease and formats.
const (
	bucketJobs      = "preservation_jobs"     // job ID -> contract.PreservationJob
	bucketJobKeys   = "preservation_job_keys" // principal \x00 key -> job ID
	bucketJobSeg    = "preservation_job_segment"
	bucketPreserved = "preserved_records"  // evidence ID -> Preserved
	bucketSegments  = "preserved_segments" // segment ID -> Segment
	Queue           = "preservation"
	LeaseName       = "preserver"
	Class           = "preserved"
	ManifestFormat  = "drost.sentry.preserved-manifest.v1"
	// MaxJobBytes bounds a job's selected bytes (one preserved segment,
	// uploaded in a single conditional create).
	MaxJobBytes = 4 << 30
)

// Segment states.
const (
	SegSealed    = "sealed"
	SegUploaded  = "uploaded"
	SegCommitted = "committed"
	SegConflict  = "conflict"
)

// Segment is a preserved segment row.
type Segment struct {
	ID          string            `json:"segment_id"`
	JobID       string            `json:"job_id"`
	Target      string            `json:"target"`
	State       string            `json:"state"`
	Entries     []string          `json:"entries"`
	Sources     map[string]string `json:"sources"`
	ObjectKey   string            `json:"object_key"`
	ManifestKey string            `json:"manifest_key"`
	Size        int64             `json:"size"`
	SHA256      string            `json:"sha256"` // base64
	Key         keys.WrappedKey   `json:"key"`
	VersionID   string            `json:"version_id,omitempty"`
	ManifestVer string            `json:"manifest_version_id,omitempty"`
}

// Preserved is a record's preserved copy.
type Preserved struct {
	EvidenceID string `json:"evidence_id"`
	Target     string `json:"target"`
	JobID      string `json:"job_id"`
	SegmentID  string `json:"segment_id"`
	DigestMAC  string `json:"record_digest_mac"`
}

// Faults are test hooks at the job's crash windows.
type Faults struct {
	AfterSeal, AfterUpload, BeforeCommit func() error
}

// Service runs preservation jobs.
type Service struct {
	st         *store.Store
	writer     objstore.Store
	reader     objstore.Store
	keys       keys.Provider
	stagingDir string
	log        *slog.Logger
	Faults     *Faults
	wake       func()
}

// New creates the service. kp is the preservation key provider (never the
// routine one).
func New(st *store.Store, writer, reader objstore.Store, kp keys.Provider, stagingDir string, log *slog.Logger) (*Service, error) {
	if log == nil {
		log = slog.Default()
	}
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		return nil, err
	}
	return &Service{st: st, writer: writer, reader: reader, keys: kp, stagingDir: stagingDir, log: log}, nil
}

// Runner runs jobs (bulk lane, its own lease).
func (s *Service) Runner() *work.Runner {
	r := &work.Runner{Store: s.st, Name: LeaseName, Owner: "preserver/" + contract.NewID("wk"), Queue: Queue, Handle: s.Handle, Log: s.log}
	s.wake = r.Wake
	return r
}

// Create snapshots the selection, claims its records and queues the job.
func (s *Service) Create(p contract.Principal, req contract.PreservationRequest) (contract.PreservationJob, error) {
	var out contract.PreservationJob
	err := s.st.Update(func(tx *store.Tx) error {
		scope, err := auth.LoadScope(tx, p, s.st.Now())
		if err != nil {
			return err
		}
		if _, err := scope.RequireCapability(req.Target, contract.CapEvidenceHold); err != nil {
			return err
		}
		keyRow := p.PrincipalID + "\x00" + req.IdempotencyKey
		if id := tx.GetRaw(bucketJobKeys, keyRow); id != nil {
			_, err := tx.Get(bucketJobs, string(id), &out)
			return err
		}
		ids, err := selection(tx, req)
		if err != nil {
			return err
		}
		now := s.st.Now()
		out = contract.PreservationJob{Format: contract.FormatPreservationJob, JobID: contract.NewID("pv"), Target: req.Target, Requester: p.PrincipalID, Reason: req.Reason,
			IncidentID: req.IncidentID, IncidentRevision: req.IncidentRevision, ActionID: req.ActionID, State: contract.PreservationRunning, CreatedAt: now,
			PolicyRevision: retention.PolicyRevision(tx, req.Target)}
		var total int64
		for _, ev := range ids {
			f, err := tx.RecordFacts(ev)
			if err != nil {
				return err
			}
			if !f.Found || f.Target != req.Target {
				return contract.Errorf(contract.ErrCitationInvalid, "not evidence of this target").WithDetail("evidence_id", ev)
			}
			total += f.Bytes
			if obs, found, err := tx.Observation(ev); err != nil {
				return err
			} else if found && openTransaction(tx, obs) {
				out.OpenTransactions++
			}
			rec := contract.PreservedRecord{EvidenceID: ev, State: contract.PreservedPending}
			preserved, err := getPreserved(tx, ev)
			if err != nil {
				return err
			}
			claimed, why, err := retention.Claim(tx, ev, out.JobID)
			if err != nil {
				return err
			}
			if !claimed && preserved == nil {
				rec.State, rec.Reason = contract.PreservedMissing, why
			}
			out.Records = append(out.Records, rec)
		}
		if total > MaxJobBytes {
			return contract.Errorf(contract.ErrQueryTooLarge, "the selection holds %d bytes; a job preserves at most %d", total, int64(MaxJobBytes))
		}
		if err := tx.Put(bucketJobs, out.JobID, out); err != nil {
			return err
		}
		if err := tx.PutRaw(bucketJobKeys, keyRow, []byte(out.JobID)); err != nil {
			return err
		}
		if err := tx.Audit(contract.AuditEntry{Principal: p.PrincipalID, Operation: "evidence.preserve", Target: req.Target, Subject: out.JobID, Outcome: "allowed", Reason: req.Reason}); err != nil {
			return err
		}
		if s.wake != nil {
			tx.OnCommit(s.wake)
		}
		return work.Enqueue(tx, Queue, work.LaneBulk, out.JobID, now, nil)
	})
	return out, err
}

// selection resolves a request to the exact evidence IDs it names.
func selection(tx *store.Tx, req contract.PreservationRequest) ([]string, error) {
	n := 0
	if len(req.EvidenceIDs) > 0 {
		n++
	}
	if req.IncidentID != "" {
		n++
	}
	if req.ActionID != "" {
		n++
	}
	if n != 1 {
		return nil, contract.Errorf(contract.ErrInvalidRequest, "name exactly one of evidence_ids, incident_id (with incident_revision) or action_id")
	}
	var ids []string
	switch {
	case req.IncidentID != "":
		rev, found, err := detect.Revision(tx, req.IncidentID, req.IncidentRevision)
		if err != nil {
			return nil, err
		}
		if !found || rev.Target != req.Target {
			return nil, contract.Errorf(contract.ErrNotFound, "incident revision not found on this target")
		}
		ids = rev.Evidence
	case req.ActionID != "":
		a, found, err := action.LookupTx(tx, req.ActionID)
		if err != nil {
			return nil, err
		}
		if !found || a.Target != req.Target || a.Request == nil {
			return nil, contract.Errorf(contract.ErrNotFound, "action not found on this target")
		}
		ids = a.Request.Citations.EvidenceIDs
	default:
		ids = req.EvidenceIDs
	}
	seen := map[string]bool{}
	var out []string
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}

func openTransaction(tx *store.Tx, obs contract.Observation) bool {
	if obs.Stage == contract.StageOpen && obs.HTTP != nil && obs.HTTP.RequestID != "" {
		e, err := tx.Transaction(obs.Target, obs.HTTP.RequestID)
		return err == nil && e != nil && e.State == store.TxOpen
	}
	return false
}

func getPreserved(tx *store.Tx, evidenceID string) (*Preserved, error) {
	var p Preserved
	found, err := tx.Get(bucketPreserved, evidenceID, &p)
	if err != nil || !found {
		return nil, err
	}
	return &p, nil
}

// IsPreserved reports whether a record has a preserved copy.
func IsPreserved(tx *store.Tx, evidenceID string) bool {
	return tx.GetRaw(bucketPreserved, evidenceID) != nil
}

// Get returns a job to a principal that may preserve on its target.
func (s *Service) Get(p contract.Principal, id string) (contract.PreservationJob, error) {
	var out contract.PreservationJob
	err := s.st.View(func(tx *store.Tx) error {
		found, err := tx.Get(bucketJobs, id, &out)
		if err != nil {
			return err
		}
		scope, err := auth.LoadScope(tx, p, s.st.Now())
		if err != nil {
			return err
		}
		if _, cerr := scope.RequireCapability(out.Target, contract.CapEvidenceHold); !found || cerr != nil {
			return contract.Errorf(contract.ErrNotFound, "preservation job not found")
		}
		return nil
	})
	return out, err
}

func (s *Service) faults() *Faults {
	if s.Faults == nil {
		return &Faults{}
	}
	return s.Faults
}

func fault(f func() error) error {
	if f != nil {
		return f()
	}
	return nil
}

// Handle advances one job (a work.Handler): seal a segment of its pending
// records, upload, prove and commit. A transient failure (store, key
// provider) is retried; the claims stay until the job's final state.
func (s *Service) Handle(ctx context.Context, lease work.Lease, it work.Item) error {
	for {
		var job contract.PreservationJob
		var seg *Segment
		if err := s.st.View(func(tx *store.Tx) error {
			if _, err := tx.Get(bucketJobs, it.Key, &job); err != nil {
				return err
			}
			if id := tx.GetRaw(bucketJobSeg, it.Key); id != nil {
				var sg Segment
				if found, err := tx.Get(bucketSegments, string(id), &sg); err != nil {
					return err
				} else if found {
					seg = &sg
				}
			}
			return nil
		}); err != nil {
			return err
		}
		if job.State != contract.PreservationRunning {
			return s.st.Update(func(tx *store.Tx) error {
				if err := lease.Check(tx); err != nil {
					return err
				}
				return complete(tx, it)
			})
		}
		var err error
		switch {
		case seg == nil:
			err = s.seal(ctx, lease, &job)
		case seg.State == SegSealed:
			err = s.upload(ctx, lease, seg)
		case seg.State == SegUploaded:
			err = s.commit(ctx, lease, &job, seg)
		default:
			err = fmt.Errorf("preserved segment %s in state %s", seg.ID, seg.State)
		}
		if err != nil {
			return err
		}
	}
}

func complete(tx *store.Tx, it work.Item) error {
	cur, err := work.Get(tx, it.Queue, it.Key)
	if err != nil || cur == nil {
		return err
	}
	return work.Complete(tx, *cur)
}

func (s *Service) stagingPath(id string) string { return filepath.Join(s.stagingDir, id+".dsa") }

// seal reads the job's pending records verified from wherever they remain
// and writes them into a new preserved segment under a fresh payload key.
// Records whose bytes are gone or fail verification get their final
// outcome now; with nothing left to copy the job is finalized.
func (s *Service) seal(ctx context.Context, lease work.Lease, job *contract.PreservationJob) error {
	id := contract.NewID("sg")
	h := segment.Header{SegmentID: id, Installation: s.st.Installation(), Target: job.Target, Class: Class, CreatedAt: s.st.Now().Truncate(3600e9)}
	dek, wrapped, err := s.keys.GenerateDataKey(ctx, h.Binding())
	if err != nil {
		return err
	}
	h.Key = wrapped
	path := s.stagingPath(id)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		clear(dek)
		return err
	}
	fail := func(err error) error { f.Close(); os.Remove(path); return err }
	w, err := segment.NewWriter(f, h, dek)
	clear(dek)
	if err != nil {
		return fail(err)
	}
	outcomes := map[string]contract.PreservedRecord{}
	sources := map[string]string{}
	var entries []string
	for _, r := range job.Records {
		if r.State != contract.PreservedPending {
			continue
		}
		src, err := s.copyRecord(w, r.EvidenceID)
		var gone *sourceGone
		switch {
		case errors.As(err, &gone):
			outcomes[r.EvidenceID] = contract.PreservedRecord{EvidenceID: r.EvidenceID, State: gone.state, Reason: gone.why}
			if gone.partial {
				// Part of the entry was written: rebuild without it.
				f.Close()
				os.Remove(path)
				return s.recordOutcomes(lease, job.JobID, outcomes)
			}
		case err != nil:
			return fail(err)
		default:
			entries = append(entries, r.EvidenceID)
			sources[r.EvidenceID] = src
		}
	}
	if len(entries) == 0 {
		f.Close()
		os.Remove(path)
		if err := s.recordOutcomes(lease, job.JobID, outcomes); err != nil {
			return err
		}
		return s.finalize(lease, job.JobID, nil)
	}
	sum, err := w.Close()
	if err != nil {
		return fail(err)
	}
	if err := durable.SyncFiles([]*os.File{f}); err != nil {
		return fail(err)
	}
	f.Close()
	raw, _ := hex.DecodeString(sum.SHA256)
	seg := Segment{ID: id, JobID: job.JobID, Target: job.Target, State: SegSealed, Entries: entries, Sources: sources, ObjectKey: "preserved/" + id + ".dsa",
		ManifestKey: "preserved-manifests/" + id + ".json", Size: sum.Size, SHA256: base64.StdEncoding.EncodeToString(raw), Key: wrapped}
	if err := s.st.Update(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		if err := applyOutcomes(tx, job.JobID, outcomes); err != nil {
			return err
		}
		if err := tx.Put(bucketSegments, id, seg); err != nil {
			return err
		}
		return tx.PutRaw(bucketJobSeg, job.JobID, []byte(id))
	}); err != nil {
		return err
	}
	return fault(s.faults().AfterSeal)
}

// sourceGone is a record whose bytes cannot be preserved.
type sourceGone struct {
	state, why string
	partial    bool
}

func (g *sourceGone) Error() string { return g.why }

// copyRecord writes one record's exact envelope and bodies, verified as
// they are read, into w and returns the source it read.
func (s *Service) copyRecord(w *segment.Writer, evidenceID string) (string, error) {
	env, src, err := s.st.EnvelopeBytes(evidenceID)
	if err != nil {
		return "", classify(err, false)
	}
	var rec contract.ProducerRecord
	if err := json.Unmarshal(env, &rec); err != nil {
		return "", &sourceGone{state: contract.PreservedCorrupt, why: "the envelope does not decode"}
	}
	if _, err := w.Add(evidenceID, "envelope", bytes.NewReader(env)); err != nil {
		return "", err
	}
	for _, b := range rec.Blobs {
		body, err := s.st.OpenBody(evidenceID, b.Part)
		if err != nil {
			return "", classify(err, true)
		}
		_, err = w.Add(evidenceID, b.Part, body)
		verified := body.Verified()
		body.Close()
		if err != nil || !verified {
			if err == nil {
				err = fmt.Errorf("%w: body did not verify", store.ErrIntegrity)
			}
			return "", classify(err, true)
		}
	}
	return src, nil
}

// classify sorts a source failure: gone or corrupt bytes are a final
// outcome; anything else (an unreachable store or key) is retried.
func classify(err error, partial bool) error {
	switch {
	case errors.Is(err, store.ErrExpired), errors.Is(err, store.ErrCopyMissing), errors.Is(err, os.ErrNotExist):
		return &sourceGone{state: contract.PreservedMissing, why: "no retained copy of the record remains: " + err.Error(), partial: partial}
	case errors.Is(err, store.ErrIntegrity):
		return &sourceGone{state: contract.PreservedCorrupt, why: "the retained copy failed verification", partial: partial}
	}
	if partial {
		// A transient failure after part of the entry was written: the
		// segment is abandoned and rebuilt on retry.
		return fmt.Errorf("preservation source unavailable: %w", err)
	}
	return err
}

func applyOutcomes(tx *store.Tx, jobID string, outcomes map[string]contract.PreservedRecord) error {
	if len(outcomes) == 0 {
		return nil
	}
	var job contract.PreservationJob
	if _, err := tx.Get(bucketJobs, jobID, &job); err != nil {
		return err
	}
	for i, r := range job.Records {
		if o, ok := outcomes[r.EvidenceID]; ok && r.State == contract.PreservedPending {
			job.Records[i] = o
		}
	}
	return tx.Put(bucketJobs, jobID, job)
}

func (s *Service) recordOutcomes(lease work.Lease, jobID string, outcomes map[string]contract.PreservedRecord) error {
	return s.st.Update(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		return applyOutcomes(tx, jobID, outcomes)
	})
}

// upload creates the sealed segment conditionally; an existing object is
// adopted only if it is exactly the sealed segment.
func (s *Service) upload(ctx context.Context, lease work.Lease, seg *Segment) error {
	f, err := os.Open(s.stagingPath(seg.ID))
	if errors.Is(err, os.ErrNotExist) {
		// The staged file is gone (a crash before it was synced is not
		// possible after sealing, but a cleaned staging directory is):
		// abandon the segment; the job seals a new one.
		return s.abandon(lease, seg, "staged segment file is missing")
	}
	if err != nil {
		return err
	}
	defer f.Close()
	v, err := s.writer.PutIfAbsent(ctx, seg.ObjectKey, f, seg.Size, seg.SHA256)
	if errors.Is(err, objstore.ErrExists) {
		v, err = s.reader.Head(ctx, seg.ObjectKey, "")
		if err == nil && (v.Size != seg.Size || v.Checksum != seg.SHA256) {
			return s.abandon(lease, seg, "a different object exists at "+seg.ObjectKey)
		}
	}
	if err != nil {
		return err
	}
	if err := s.st.Update(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		seg.State, seg.VersionID = SegUploaded, v.VersionID
		return tx.Put(bucketSegments, seg.ID, seg)
	}); err != nil {
		return err
	}
	return fault(s.faults().AfterUpload)
}

// abandon marks a segment conflicting and lets the job seal a new one.
func (s *Service) abandon(lease work.Lease, seg *Segment, why string) error {
	s.log.Warn("preserved segment abandoned", "segment", seg.ID, "reason", why)
	return s.st.Update(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		seg.State = SegConflict
		if err := tx.Put(bucketSegments, seg.ID, seg); err != nil {
			return err
		}
		return tx.Delete(bucketJobSeg, seg.JobID)
	})
}

// commit proves the uploaded segment and records the preserved copies,
// releasing the claims, in one transaction.
func (s *Service) commit(ctx context.Context, lease work.Lease, job *contract.PreservationJob, seg *Segment) error {
	v, err := s.reader.Head(ctx, seg.ObjectKey, seg.VersionID)
	if err != nil {
		return fmt.Errorf("preservation proof: %w", err)
	}
	if v.Size != seg.Size || v.Checksum != seg.SHA256 {
		return s.abandon(lease, seg, "the stored version does not match the sealed segment")
	}
	ra := objstore.ReaderAt{Ctx: ctx, Store: s.reader, Key: seg.ObjectKey, VersionID: seg.VersionID, Size: seg.Size}
	opened, err := segment.Open(ctx, ra, seg.Size, segment.Expect{SegmentID: seg.ID, Installation: s.st.Installation(), Target: seg.Target, Class: Class}, s.keys.Unwrap)
	if err != nil {
		return fmt.Errorf("preservation proof: %w", err)
	}
	for _, ev := range seg.Entries {
		if _, ok := opened.Find(ev, "envelope"); !ok {
			return s.abandon(lease, seg, "the stored index lacks "+ev)
		}
	}
	manifest, macs, err := s.manifest(seg, opened)
	if err != nil {
		return err
	}
	mv, err := s.writer.PutIfAbsent(ctx, seg.ManifestKey, bytes.NewReader(manifest), int64(len(manifest)), objstore.Checksum(manifest))
	if errors.Is(err, objstore.ErrExists) {
		mv, err = s.reader.Head(ctx, seg.ManifestKey, "")
	}
	if err != nil {
		return err
	}
	back, err := s.reader.GetRange(ctx, seg.ManifestKey, mv.VersionID, 0, int64(len(manifest))+1)
	if err != nil {
		return err
	}
	got, err := io.ReadAll(back)
	back.Close()
	if err != nil {
		return err
	}
	if !bytes.Equal(got, manifest) {
		return s.abandon(lease, seg, "the manifest at "+seg.ManifestKey+" differs")
	}
	if err := fault(s.faults().BeforeCommit); err != nil {
		return err
	}
	err = s.st.Update(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		seg.State, seg.ManifestVer = SegCommitted, mv.VersionID
		if err := tx.Put(bucketSegments, seg.ID, seg); err != nil {
			return err
		}
		if err := tx.Delete(bucketJobSeg, seg.JobID); err != nil {
			return err
		}
		var cur contract.PreservationJob
		if _, err := tx.Get(bucketJobs, seg.JobID, &cur); err != nil {
			return err
		}
		in := map[string]bool{}
		for _, ev := range seg.Entries {
			in[ev] = true
			if err := tx.Put(bucketPreserved, ev, Preserved{EvidenceID: ev, Target: seg.Target, JobID: seg.JobID, SegmentID: seg.ID, DigestMAC: macs[ev]}); err != nil {
				return err
			}
			if err := retention.MarkPreserved(tx, ev); err != nil {
				return err
			}
		}
		for i, r := range cur.Records {
			if in[r.EvidenceID] && r.State == contract.PreservedPending {
				cur.Records[i] = contract.PreservedRecord{EvidenceID: r.EvidenceID, State: contract.PreservedDone, Source: seg.Sources[r.EvidenceID], SegmentID: seg.ID}
			}
		}
		return tx.Put(bucketJobs, seg.JobID, cur)
	})
	if err != nil {
		return err
	}
	os.Remove(s.stagingPath(seg.ID))
	return s.finalize(lease, job.JobID, nil)
}

// manifest describes a preserved segment (keyed digests only) and returns
// each record's digest MAC.
func (s *Service) manifest(seg *Segment, opened *segment.Segment) ([]byte, map[string]string, error) {
	type entry struct {
		EvidenceID string `json:"evidence_id"`
		DigestMAC  string `json:"record_digest_mac"`
		Source     string `json:"source"`
	}
	m := struct {
		Format    string          `json:"format"`
		SegmentID string          `json:"segment_id"`
		JobID     string          `json:"job_id"`
		Target    string          `json:"target"`
		Class     string          `json:"class"`
		ObjectKey string          `json:"object_key"`
		VersionID string          `json:"version_id"`
		Size      int64           `json:"size"`
		SHA256    string          `json:"sha256"`
		Key       keys.WrappedKey `json:"key"`
		Records   []entry         `json:"records"`
	}{Format: ManifestFormat, SegmentID: seg.ID, JobID: seg.JobID, Target: seg.Target, Class: Class, ObjectKey: seg.ObjectKey, VersionID: seg.VersionID, Size: seg.Size, SHA256: seg.SHA256, Key: seg.Key}
	macs := map[string]string{}
	for _, ev := range seg.Entries {
		e, _ := opened.Find(ev, "envelope")
		// The envelope's keyed digest is the record's catalog digest MAC
		// (the same bytes); it is recomputed from the index's verified
		// plaintext digest to avoid reading the envelope again.
		r, err := opened.OpenEntry(e)
		if err != nil {
			return nil, nil, err
		}
		plain, err := io.ReadAll(r)
		if err != nil || !r.Verified() {
			return nil, nil, fmt.Errorf("preservation proof: envelope %s: %v", ev, err)
		}
		mac := s.st.MAC([]byte("record"), plain)
		macs[ev] = mac
		m.Records = append(m.Records, entry{EvidenceID: ev, DigestMAC: mac, Source: seg.Sources[ev]})
	}
	data, err := json.Marshal(m)
	return data, macs, err
}

// finalize ends a job with no pending records left: claims are released
// and the job is complete, or incomplete naming what could not be
// preserved.
func (s *Service) finalize(lease work.Lease, jobID string, _ error) error {
	return s.st.Update(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		var job contract.PreservationJob
		if _, err := tx.Get(bucketJobs, jobID, &job); err != nil {
			return err
		}
		state := contract.PreservationComplete
		for _, r := range job.Records {
			switch r.State {
			case contract.PreservedPending:
				return nil // another segment follows
			case contract.PreservedMissing, contract.PreservedCorrupt:
				state = contract.PreservationIncomplete
			}
		}
		for _, r := range job.Records {
			if err := retention.ReleaseClaim(tx, r.EvidenceID, jobID); err != nil {
				return err
			}
		}
		now := s.st.Now()
		job.State, job.CompletedAt = state, &now
		return tx.Put(bucketJobs, jobID, job)
	})
}

// sha256B64 is a helper for tests.
func sha256B64(b []byte) string {
	s := sha256.Sum256(b)
	return base64.StdEncoding.EncodeToString(s[:])
}

// Reader reads preserved copies (store.PreservedReader).
type Reader struct {
	st   *store.Store
	cold *archive.Cold
}

// NewReader creates the preserved-copy reader over the reader role and
// the preservation key provider.
func NewReader(st *store.Store, reader objstore.Store, kp keys.Provider) *Reader {
	r := &Reader{st: st}
	r.cold = archive.NewColdWith(st, reader, kp, r.locate, nil)
	return r
}

func (r *Reader) locate(evidenceID string) (archive.Location, error) {
	var loc archive.Location
	err := r.st.View(func(tx *store.Tx) error {
		p, err := getPreserved(tx, evidenceID)
		if err != nil {
			return err
		}
		if p == nil {
			return fmt.Errorf("%w: no preserved copy", store.ErrCopyMissing)
		}
		var seg Segment
		found, err := tx.Get(bucketSegments, p.SegmentID, &seg)
		if err != nil {
			return err
		}
		if !found || seg.State != SegCommitted {
			return fmt.Errorf("%w: the preserved segment row is missing", store.ErrCopyMissing)
		}
		loc = archive.Location{SegmentID: seg.ID, ObjectKey: seg.ObjectKey, VersionID: seg.VersionID, Size: seg.Size, Target: seg.Target, Class: Class}
		return nil
	})
	return loc, err
}

// Envelope returns a preserved envelope and the record digest MAC it must
// match.
func (r *Reader) Envelope(ctx context.Context, evidenceID string) ([]byte, string, error) {
	var mac string
	if err := r.st.View(func(tx *store.Tx) error {
		p, err := getPreserved(tx, evidenceID)
		if err != nil || p == nil {
			return err
		}
		mac = p.DigestMAC
		return nil
	}); err != nil {
		return nil, "", err
	}
	if mac == "" {
		return nil, "", fmt.Errorf("%w: no preserved copy", store.ErrCopyMissing)
	}
	plain, err := r.cold.Envelope(ctx, evidenceID)
	return plain, mac, err
}

// OpenPart streams a preserved body part.
func (r *Reader) OpenPart(ctx context.Context, evidenceID, part string) (io.ReadCloser, error) {
	return r.cold.OpenPart(ctx, evidenceID, part)
}
