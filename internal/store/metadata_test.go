package store

import (
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

func TestMetadataIdentityBackfillIsFencedAndBounded(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	ids := []string{}
	for seq := uint64(1); seq <= 4; seq++ {
		ids = append(ids, stageAndCommit(t, s, seq, []byte("body")).EvidenceID)
	}
	var epoch string
	if err := s.Update(func(tx *Tx) error {
		for _, id := range ids {
			var row recordEntry
			tx.Get(bucketRecords, id, &row)
			epoch = row.Identity.Epoch
			if _, err := tx.ExpireRaw(id, "test"); err != nil {
				return err
			}
			if err := tx.ExpireDerived(id, "test"); err != nil {
				return err
			}
			tx.Get(bucketRecords, id, &row)
			if row.Identity.Sequence == 0 {
				t.Fatal("schema5 discarded identity")
			}
			row.Identity = contract.EvidenceIdentity{}
			if err := tx.Put(bucketRecords, id, row); err != nil {
				return err
			}
		}
		var ep epochEntry
		k := epochKey(binding, epoch)
		tx.Get(bucketEpochs, k, &ep)
		ep.MetadataVersion = 0
		ep.LegacyMetadataThrough = 0
		return tx.Put(bucketEpochs, k, ep)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		_, changed, err := tx.BackfillMetadataIdentities(2)
		if changed != 0 {
			t.Fatal("unfenced history changed")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Settle(binding, contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: epoch, SettledThrough: 3, IdempotencyKey: "backfill-fence"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		if err := s.Update(func(tx *Tx) error {
			n, changed, err := tx.BackfillMetadataIdentities(2)
			if n > 2 || changed > 2 {
				t.Fatal("unbounded backfill")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.View(func(tx *Tx) error {
		for i, id := range ids {
			r, err := tx.MetadataRecord(id)
			if err != nil {
				return err
			}
			if (r.Identity.Sequence > 0) != (i < 3) {
				t.Fatalf("wrong recovered identity at %d: %+v", i, r)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
