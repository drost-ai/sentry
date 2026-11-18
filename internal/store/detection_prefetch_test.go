package store

import (
	"bytes"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

func TestDetectionPrefetchBatchesOrdinaryHTTPReads(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	epoch := contract.NewEpoch()
	if _, err := s.RegisterEpoch(binding, epoch); err != nil {
		t.Fatal(err)
	}
	request := bytes.Repeat([]byte("q"), 4096)
	response := bytes.Repeat([]byte("r"), 4096)
	var ids []string
	for seq := uint64(1); seq <= 12; seq++ {
		record := makeRecord(epoch, seq, "/exchange", nil, request, response)
		result := stageInline(t, s, record, map[string][]byte{
			contract.PartRequestBody: request, contract.PartResponseBody: response,
		})
		for _, staged := range result {
			if staged.Err != nil {
				t.Fatal(staged.Err)
			}
		}
		receipt, err := s.CommitRecord(binding, record, project)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, receipt.EvidenceID)
	}
	var reads int
	err := s.View(func(tx *Tx) error {
		tx.PrefetchDetection(nil, ids)
		for _, id := range ids {
			record, meta, err := tx.RawRecord(id)
			if err != nil {
				return err
			}
			if meta.EvidenceID != id {
				t.Fatal("envelope changed evidence identity")
			}
			for part, expected := range map[string][]byte{
				contract.PartRequestBody: request, contract.PartResponseBody: response,
			} {
				prefix, err := tx.RecordBodyPrefix(id, record, part, len(expected))
				if err != nil {
					return err
				}
				if !bytes.Equal(prefix, expected) {
					t.Fatal("authenticated prefix bytes changed")
				}
			}
		}
		reads = tx.breads
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if e.postgres() && reads > 5 {
		t.Fatalf("detector envelope and body reads took %d catalog round trips", reads)
	}
}
