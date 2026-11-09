package store

import (
	"errors"
	"github.com/drost-ai/sentry/internal/contract"
	"testing"
	"time"
)

func TestNativePublicationRequiresExactFramesAndJournalDependency(t *testing.T) {
	s, id, _, p := custodyPublicationFixture(t)
	auth := func(*Tx, CustodyObjectProof) error { return nil }
	before := s.JournalHead()
	if err := s.Update(func(tx *Tx) error {
		err := tx.PublishNativeCustody(p, auth, func(*Tx, time.Time, NativeCustodyFrameWriter) error { return nil })
		if !errors.Is(err, ErrIntegrity) {
			t.Fatal("missing frame accepted", err)
		}
		return nil
	}); err == nil {
		t.Fatal("ignored missing-frame failure committed")
	}
	if s.JournalHead() != before {
		t.Fatal("failed publication leaked journal")
	}
	if err := s.Update(func(tx *Tx) error {
		return tx.PublishNativeCustody(p, auth, func(tx *Tx, _ time.Time, emit NativeCustodyFrameWriter) error {
			var ids []string
			for _, m := range p.Members() {
				ids = append(ids, m.Member.EvidenceID)
			}
			return emit(id, ids)
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroup(id)
		if err != nil {
			return err
		}
		head, _ := tx.Head()
		if g.JournalThrough != head {
			t.Fatal("frame maximum not protected")
		}
		for _, m := range p.Members() {
			c, handled, err := tx.ResolveNativeCustody(m.Member.EvidenceID)
			if err != nil {
				return err
			}
			if !handled || c.State != contract.ArchiveCommitted {
				t.Fatal("frame did not atomically publish custody")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNativeFrameErrorCannotBeHiddenByCallback(t *testing.T) {
	s, id, _, p := custodyPublicationFixture(t)
	auth := func(*Tx, CustodyObjectProof) error { return nil }
	before := s.JournalHead()
	err := s.Update(func(tx *Tx) error {
		return tx.PublishNativeCustody(p, auth, func(_ *Tx, _ time.Time, emit NativeCustodyFrameWriter) error {
			all := p.Members()
			_ = emit(id, []string{all[0].Member.EvidenceID, "ev1_00000000000000000000000000000000"})
			var ids []string
			for _, m := range all {
				ids = append(ids, m.Member.EvidenceID)
			}
			_ = emit(id, ids)
			return nil
		})
	})
	if err == nil {
		t.Fatal("ignored frame error committed native coverage")
	}
	if s.JournalHead() != before {
		t.Fatal("ignored frame error leaked events")
	}
}
