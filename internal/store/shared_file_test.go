package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

func sharedFixture(t *testing.T, s *Store) ([]sharedCipherMember, [][]byte, []string) {
	t.Helper()
	epoch := contract.NewEpoch()
	var members []sharedCipherMember
	var plain [][]byte
	var digests []string
	for i := 0; i < 3; i++ {
		sequence := uint64(1)
		if i == 2 {
			sequence = 2
		}
		id := (contract.EvidenceIdentity{Installation: s.inst, Target: binding.Target, Producer: binding.Producer, Epoch: epoch, Sequence: sequence}).EvidenceID()
		raw, _ := json.Marshal(map[string]any{"evidence": id, "value": i, "data": "all original raw bytes are kept"})
		cipher, err := seal.SealBytes(s.key, envelopeContext(id), raw)
		if err != nil {
			t.Fatal(err)
		}
		members = append(members, sharedCipherMember{id, cipher})
		plain = append(plain, raw)
		digests = append(digests, s.MAC([]byte("record"), raw))
	}
	return members, plain, digests
}
func TestSharedEnvelopeFilePreservesIndependentCipherMembers(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	members, plain, digests := sharedFixture(t, s)
	prepared, err := s.prepareSharedFile(binding.Target, members)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.release()
	for i, m := range members {
		location, err := prepared.location(s, i, m.EvidenceID, digests[i])
		if err != nil {
			t.Fatal(err)
		}
		err = s.View(func(tx *Tx) error {
			cipher, err := tx.readSharedEnvelope(prepared.facts, location, binding.Target, m.EvidenceID, digests[i])
			if err != nil {
				return err
			}
			if !bytes.Equal(cipher, m.Ciphertext) {
				t.Fatal("shared file changed original SSB1 bytes")
			}
			raw, err := seal.OpenBytes(s.key, envelopeContext(m.EvidenceID), cipher, MaxEnvelopeBytes)
			if err != nil {
				return err
			}
			if !bytes.Equal(raw, plain[i]) {
				t.Fatal("shared file changed raw record")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// An unacknowledged file must remain protected through publication.
	rep, err := s.CollectOrphans(0)
	if err != nil {
		t.Fatal(err)
	}
	if rep.RemovedOrphans != 0 || rep.SkippedBusy == 0 {
		t.Fatal("prepared shared file lost upload ownership", rep)
	}
}
func TestSharedEnvelopeLocationRejectsCrossBindingAndAliasSwap(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	members, _, digests := sharedFixture(t, s)
	prepared, err := s.prepareSharedFile(binding.Target, members)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.release()
	location, err := prepared.location(s, 0, members[0].EvidenceID, digests[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, which := range []string{"target", "evidence", "digest", "alias", "checksum", "size", "count", "file"} {
		t.Run(which, func(t *testing.T) {
			ref, f := location, prepared.facts
			target, id, digest := binding.Target, members[0].EvidenceID, digests[0]
			switch which {
			case "target":
				target = "foreign-web"
			case "evidence":
				id = members[2].EvidenceID
			case "digest":
				digest = digests[1]
			case "alias":
				ref.Part = prepared.parts[1]
			case "checksum":
				f.SHA256 = "changed"
			case "size":
				f.Size++
			case "count":
				f.Members--
			case "file":
				ref.FileID = contract.NewID("bl")
			}
			err := s.View(func(tx *Tx) error { _, err := tx.readSharedEnvelope(f, ref, target, id, digest); return err })
			if !errors.Is(err, ErrIntegrity) {
				t.Fatal("invalid shared binding accepted", which, err)
			}
		})
	}
}
func TestSharedFilePartialPreparationNeverReturnsPublicationHandle(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	members, _, _ := sharedFixture(t, s)
	// Invalid members are refused before creating an immutable file.
	members[1].EvidenceID = "invalid"
	if prepared, err := s.prepareSharedFile(binding.Target, members); err == nil || prepared != nil {
		t.Fatal("invalid group returned a publication handle", err)
	}
	if err := s.View(func(tx *Tx) error {
		return tx.ForEach(bucketBlobs, "", "", func(_ string, _ []byte) error { t.Fatal("preparation published a blob row"); return nil })
	}); err != nil {
		t.Fatal(err)
	}
}
func TestReleasedUnpublishedSharedFileIsOnlyAnOrphan(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	members, _, digests := sharedFixture(t, s)
	prepared, err := s.prepareSharedFile(binding.Target, members)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := prepared.location(s, 0, members[0].EvidenceID, digests[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		_, err := tx.readSharedEnvelope(prepared.facts, ref, binding.Target, members[0].EvidenceID, digests[0])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	s.sharedIndexes.mu.Lock()
	cached := s.sharedIndexes.entries[prepared.facts.ID].file
	s.sharedIndexes.mu.Unlock()
	prepared.release()
	prepared.release()
	rep, err := s.CollectOrphans(0)
	if err != nil {
		t.Fatal(err)
	}
	if rep.RemovedOrphans != 1 {
		t.Fatal("unpublished group was not collected", rep)
	}
	s.sharedIndexes.mu.Lock()
	_, stillCached := s.sharedIndexes.entries[prepared.facts.ID]
	s.sharedIndexes.mu.Unlock()
	if stillCached {
		t.Fatal("orphan descriptor remains cached")
	}
	if _, err := cached.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatal("orphan descriptor still holds disk space", err)
	}
	if _, err := os.Stat(s.blobPath(prepared.facts.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("orphan file remains", err)
	}
}

func TestSharedSensorPublicationRestartPartialFailureAndReplay(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	oldID := commitSensor(t, s, 1) // Legacy data coexists with new file admission.
	s.sharedPayloads = true
	a, bad, c := layoutSensorRecord(2), layoutSensorRecord(3), layoutSensorRecord(4)
	bad.Scope.Cluster = "another-cluster"
	before := s.JournalHead()
	results, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{a, bad, c}, nil)
	if err != nil || len(results) != 3 || results[0].Err != nil || results[1].Err == nil || results[2].Err != nil {
		t.Fatal("shared publication changed partial results", results, err)
	}
	if s.JournalHead() != before+2 {
		t.Fatal("failed member became public")
	}
	var frameID string
	if err := s.View(func(tx *Tx) error {
		for _, r := range []*contract.SensorRecord{a, c} {
			var e recordEntry
			found, err := tx.readRecordEntry(r.Identity.EvidenceID(), &e)
			if err != nil {
				return err
			}
			if !found || e.Layout != layoutSharedEnvelope || e.SharedEnvelope == nil || tx.GetRaw(bucketEnvelopes, e.EvidenceID) != nil {
				t.Fatal("published envelope remained in catalog", e)
			}
			if frameID == "" {
				frameID = e.SharedEnvelope.FileID
			} else if frameID != e.SharedEnvelope.FileID {
				t.Fatal("batch did not share a file")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, r := range []*contract.SensorRecord{a, c} {
		got, _, err := s.RawSensorRecord(r.Identity.EvidenceID())
		if err != nil || !reflect.DeepEqual(got, r) {
			t.Fatal("published shared bytes differ", got, err)
		}
	}
	replay, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{a, c}, nil)
	if err != nil || !replay[0].Receipt.Duplicate || !replay[1].Receipt.Duplicate || replay[0].Receipt.JournalSeq != results[0].Receipt.JournalSeq {
		t.Fatal("shared replay changed receipt", replay, err)
	}
	rep, err := s.CollectOrphans(0)
	if err != nil {
		t.Fatal(err)
	}
	if rep.RemovedOrphans != 1 {
		t.Fatal("only the replay's unused preparation should be orphaned", rep)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = e.open(t, nil)
	defer s.Close() // Admission off still reads existing shared files.
	for _, id := range []string{oldID, a.Identity.EvidenceID(), c.Identity.EvidenceID()} {
		if _, _, err := s.RawSensorRecord(id); err != nil {
			t.Fatal("restart lost envelope", id, err)
		}
	}
	if err := s.Update(func(tx *Tx) error { _, err := tx.ExpireRaw(a.Identity.EvidenceID(), "one member expired"); return err }); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.RawSensorRecord(a.Identity.EvidenceID()); !errors.Is(err, ErrExpired) {
		t.Fatal("expired member still readable", err)
	}
	if got, _, err := s.RawSensorRecord(c.Identity.EvidenceID()); err != nil || !reflect.DeepEqual(got, c) {
		t.Fatal("one expiry damaged other member", got, err)
	}
	check, err := s.VerifyPayloads(context.Background(), s.db, s.BlobDir())
	if err != nil || check.Err() != nil || check.SharedEnvelopes != 1 {
		t.Fatal("shared snapshot validation", check, err)
	}
}

func TestSharedCatalogRefusesActualSchema14Writer(t *testing.T) {
	actualPredecessorRefused(t, 14, os.Getenv("SENTRY_SCHEMA14_WRITER_PROBE"))
}
func TestCatalogRefusesActualSchema15Writer(t *testing.T) {
	actualPredecessorRefused(t, 15, os.Getenv("SENTRY_SCHEMA15_WRITER_PROBE"))
}
func actualPredecessorRefused(t *testing.T, version int, probe string) {
	if probe == "" {
		t.Skip("actual predecessor writer required")
	}
	e := newEnv(t)
	s := e.open(t, nil)
	s.sharedPayloads = true
	id := commitSensor(t, s, 1)
	raw, err := json.Marshal(struct{ Dir, KeyFile, Installation, DSN, Schema string }{e.dir, e.keyFile, testInstallation, e.runtimeDSN, pgSchema})
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(t.TempDir(), "predecessor.json")
	if err := os.WriteFile(name, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(probe, name).CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 42 || !strings.Contains(string(out), fmt.Sprintf("schema=%d: unsupported catalog schema version %d", version, SchemaVersion)) {
		t.Fatal("old writer accepted shared catalog", string(out), err)
	}
	s = e.open(t, nil)
	defer s.Close()
	if _, _, err := s.RawSensorRecord(id); err != nil {
		t.Fatal("refused writer changed current data", err)
	}
}

func TestSharedSmallBodiesPublishRelocateAndRemainByteExact(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	s.sharedPayloads = true
	epoch := contract.NewEpoch()
	if _, err := s.RegisterEpoch(binding, epoch); err != nil {
		t.Fatal(err)
	}
	a, b := []byte("first full request payload"), []byte("second full request payload")
	staged, err := s.StageBlobs(binding, []InlineBlob{{Epoch: epoch, Seq: 1, Part: contract.PartRequestBody, SHA256: digest(a), Data: a}, {Epoch: epoch, Seq: 2, Part: contract.PartRequestBody, SHA256: digest(b), Data: b}})
	if err != nil || len(staged) != 2 || staged[0].Err != nil || staged[1].Err != nil {
		t.Fatal(staged, err)
	}
	records := []*contract.ProducerRecord{makeRecord(epoch, 1, "/shared-body/1", nil, a, nil), makeRecord(epoch, 2, "/shared-body/2", nil, b, nil)}
	out, err := s.CommitRecords(binding, records, project)
	if err != nil || out[0].Err != nil || out[1].Err != nil {
		t.Fatal(out, err)
	}
	var oldBodies string
	if err := s.View(func(tx *Tx) error {
		for _, r := range staged {
			var m blobMeta
			found, err := tx.Get(bucketBlobs, r.Receipt.BlobID, &m)
			if err != nil {
				return err
			}
			if !found || m.Catalog || m.Shared == nil || tx.GetRaw(bucketBodies, r.Receipt.BlobID) != nil {
				t.Fatal("small shared body still in KV", m)
			}
			oldBodies = m.Shared.FileID
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	read := func(id string, want []byte) {
		t.Helper()
		body, err := s.OpenBody(id, contract.PartRequestBody)
		if err != nil {
			t.Fatal(err)
		}
		defer body.Close()
		got, err := io.ReadAll(body)
		if err != nil || !body.Verified() || !bytes.Equal(got, want) {
			t.Fatal("shared body changed", got, err)
		}
	}
	read(out[0].Receipt.EvidenceID, a)
	read(out[1].Receipt.EvidenceID, b)
	if err := s.Update(func(tx *Tx) error {
		files, err := tx.ExpireRaw(out[0].Receipt.EvidenceID, "one shared body expired")
		if len(files) != 0 {
			t.Fatal("shared storage confused with standalone files", files)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	done, report, err := s.CollectSharedFile(context.Background(), oldBodies, func(*Tx) error { return nil })
	if err != nil || !done || report.RelocatedMembers != 1 {
		t.Fatal("body compaction", done, report, err)
	}
	read(out[1].Receipt.EvidenceID, b)
	if _, err := os.Stat(s.blobPath(oldBodies)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old body file still present", err)
	}
	check, err := s.VerifyPayloads(context.Background(), s.db, s.BlobDir())
	if err != nil || check.Err() != nil || check.SharedBodies != 1 || check.SharedEnvelopes != 1 {
		t.Fatal("shared payload validation", check, err)
	}
}
