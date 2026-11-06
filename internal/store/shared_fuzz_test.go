package store

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

func FuzzSharedReferenceMetadata(f *testing.F) {
	root := f.TempDir()
	keyFile := filepath.Join(root, "key")
	if _, err := seal.GenerateKeyFile(keyFile, "shared-fuzz"); err != nil {
		f.Fatal(err)
	}
	s, err := Open(Options{Dir: filepath.Join(root, "state"), KeyFile: keyFile, Installation: "shared-fuzz"})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { s.Close() })
	id := (contract.EvidenceIdentity{Installation: s.inst, Target: "target", Producer: "source", Epoch: contract.NewEpoch(), Sequence: 1}).EvidenceID()
	plain := []byte("original authenticated envelope bytes")
	cipher, err := seal.SealBytes(s.key, envelopeContext(id), plain)
	if err != nil {
		f.Fatal(err)
	}
	prepared, err := s.prepareSharedFile("target", []sharedCipherMember{{id, cipher}})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(prepared.release)
	digest := s.MAC([]byte("record"), plain)
	ref, err := prepared.location(s, 0, id, digest)
	if err != nil {
		f.Fatal(err)
	}
	type input struct {
		File               sharedFileFacts
		Ref                sharedEnvelopeLocation
		Target, ID, Digest string
	}
	seed, _ := json.Marshal(input{prepared.facts, ref, "target", id, digest})
	f.Add(seed)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"Ref":{"Part":"envelope--001"}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 64<<10 {
			return
		}
		var in input
		if json.Unmarshal(raw, &in) != nil {
			return
		}
		err := s.View(func(tx *Tx) error {
			got, err := tx.readSharedEnvelope(in.File, in.Ref, in.Target, in.ID, in.Digest)
			if err == nil && !bytes.Equal(got, cipher) {
				t.Fatal("metadata mutation returned different authenticated content")
			}
			if err != nil && got != nil {
				t.Fatal("failed shared read returned unverified bytes")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}
