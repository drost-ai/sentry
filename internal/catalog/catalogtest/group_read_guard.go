package catalogtest

import (
	"context"
	"errors"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
)

// RunGroupReadGuard verifies every native content-read family crosses the
// admission hook and cannot turn a refused read into committed absence.
func RunGroupReadGuard(t *testing.T, factory func(*testing.T) catalog.Backend) {
	b := factory(t)
	t.Cleanup(func() { _ = b.Close() })
	ctx := context.Background()
	if err := b.Update(ctx, func(raw catalog.Tx) error {
		g := raw.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(2); err != nil {
			return err
		}
		if err := g.CreateGroup("guarded"); err != nil {
			return err
		}
		return g.PutGroup("guarded", "records", []byte("key"), []byte("actual bytes"))
	}); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("deliberate native read refusal")
	type read struct {
		name string
		run  func(*testing.T, catalog.Tx) error
	}
	reads := []read{
		{"point", func(t *testing.T, tx catalog.Tx) error {
			_, err := tx.(catalog.GroupTx).GetGroup("guarded", "records", []byte("key"))
			return err
		}},
		{"global", func(t *testing.T, tx catalog.Tx) error {
			_, _, err := tx.(catalog.GroupTx).GetGrouped("records", []byte("key"))
			return err
		}},
		{"batch", func(t *testing.T, tx catalog.Tx) error {
			_, err := tx.(catalog.GroupBatchReader).GetGroupMany("guarded", "records", [][]byte{[]byte("key")})
			return err
		}},
		{"overlay", func(t *testing.T, tx catalog.Tx) error {
			reader, supported := tx.(catalog.GroupOverlayReader)
			if !supported {
				t.Skip("backend does not implement this optional interface")
			}
			_, err := reader.GetGroupOverlayMany("guarded", "records", [][]byte{[]byte("key")})
			return err
		}},
		{"global_batch", func(t *testing.T, tx catalog.Tx) error {
			_, err := tx.(catalog.GroupTx).GetGroupedMany("records", [][]byte{[]byte("key")})
			return err
		}},
		{"subset", func(t *testing.T, tx catalog.Tx) error {
			_, err := tx.(catalog.GroupMembershipTx).GetGroupedSubset("records", [][]byte{[]byte("key")}, []string{"guarded"})
			return err
		}},
		{"record_keys", func(t *testing.T, tx catalog.Tx) error {
			return tx.(catalog.GroupMembershipTx).ScanGroupRecordKeys("guarded", func([]byte) error { t.Error("read after refusal"); return nil })
		}},
		{"identity_keys", func(t *testing.T, tx catalog.Tx) error {
			return tx.(catalog.GroupMembershipTx).ScanGroupIdentityKeys("guarded", func([]byte) error { t.Error("read after refusal"); return nil })
		}},
		{"pending_keys", func(t *testing.T, tx catalog.Tx) error {
			return tx.(catalog.GroupMembershipTx).ScanGroupPendingKeys("guarded", func([]byte) error { t.Error("read after refusal"); return nil })
		}},
		{"subset_scan", func(t *testing.T, tx catalog.Tx) error {
			return tx.(catalog.GroupSubsetScanner).ScanGroupedSubset("records", catalog.ScanOptions{}, []string{"guarded"}, func(string, []byte, []byte) error { t.Error("read after refusal"); return nil })
		}},
		{"group_scan", func(t *testing.T, tx catalog.Tx) error {
			return tx.(catalog.GroupTx).ScanGroup("guarded", "records", catalog.ScanOptions{}, func([]byte, []byte) error { t.Error("read after refusal"); return nil })
		}},
		{"global_scan", func(t *testing.T, tx catalog.Tx) error {
			return tx.(catalog.GroupTx).ScanGrouped("records", catalog.ScanOptions{}, func(string, []byte, []byte) error { t.Error("read after refusal"); return nil })
		}},
		{"buckets", func(t *testing.T, tx catalog.Tx) error {
			_, err := tx.(catalog.GroupTx).GroupBuckets("guarded")
			return err
		}},
	}
	for _, test := range reads {
		t.Run(test.name, func(t *testing.T) {
			called := 0
			guarded := catalog.WithGroupReadGuard(ctx, func(state catalog.GroupState) error {
				called++
				if state.ID != "guarded" || state.Generation == 0 {
					t.Fatal("unresolved binding", state)
				}
				return refused
			})
			err := b.View(guarded, func(tx catalog.Tx) error {
				if err := test.run(t, tx); !errors.Is(err, refused) {
					t.Errorf("refusal was hidden: %v", err)
				}
				return nil // backend error remains sticky even if ignored
			})
			if called == 0 || !errors.Is(err, refused) {
				t.Fatal("native content path bypassed admission", called, err)
			}
		})
	}
	if err := b.View(ctx, func(tx catalog.Tx) error {
		v, err := tx.(catalog.GroupTx).GetGroup("guarded", "records", []byte("key"))
		if string(v) != "actual bytes" {
			t.Fatal("refused view changed evidence", string(v))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
