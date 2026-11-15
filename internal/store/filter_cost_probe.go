//go:build sentry_filter_cost_probe

package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/drost-ai/sentry/internal/catalog"
)

func init() {
	if !strings.HasSuffix(os.Args[0], ".test") {
		panic("filter pressure probe is test-only")
	}
}

// InstallConservativeFilterPressureForTest is absent from normal builds.
// Actual background membership/Keys stay truthful. Extra SYNTHETIC bits only
// create conservative false positives, never evidence rows or membership proof.
func (s *Store) InstallConservativeFilterPressureForTest(ctx context.Context, groups []string, padding []uint64, factor int) (uint64, error) {
	if len(groups) != len(padding) || factor != 8 && factor != 16 {
		return 0, errors.New("invalid filter pressure treatment")
	}
	var total uint64
	for i, id := range groups {
		p, err := s.PrepareGroupKeyFilter(ctx, id)
		if err != nil || p == nil {
			return total, fmt.Errorf("prepare stress filter: %v", err)
		}
		size := 256
		for size < keyFilterMaxBytes && uint64(size) < min(padding[i], 1000000)*uint64(factor) {
			size *= 2
		}
		bitmap := make([]byte, size)
		set := func(key []byte) {
			for _, pos := range keyFilterPositions(key) {
				bit := pos % uint64(len(bitmap)*8)
				bitmap[bit/8] |= 1 << uint(bit%8)
			}
		}
		for n := uint64(0); n < padding[i]; n++ {
			set([]byte(fmt.Sprintf("synthetic-pressure/%d/%d", i, n)))
		}
		var actual uint64
		if err := s.View(func(tx *Tx) error {
			// A read is run again on a fresh snapshot if a group slot it had
			// not read yet was retired under it (Store.View): start over.
			actual = 0
			m, ok := tx.btx.(catalog.GroupMembershipTx)
			if !ok {
				return ErrIntegrity
			}
			return m.ScanGroupIdentityKeys(p.state.ID, func(key []byte) error { set(key); actual++; return nil })
		}); err != nil {
			return total, err
		}
		if actual != p.head.Keys {
			return total, ErrIntegrity
		}
		p.bitmap = bitmap
		p.head.Bytes = size
		sum := sha256.Sum256(bitmap)
		p.head.Digest = hex.EncodeToString(sum[:])
		if err := s.PublishGroupKeyFilter(p, func(*Tx) error { return nil }); err != nil {
			return total, err
		}
		if err := s.View(func(tx *Tx) error {
			n, err := tx.nativeGroups()
			if err != nil {
				return err
			}
			g, found, err := n.GroupState(p.state.ID)
			if err != nil {
				return err
			}
			var head groupKeyHead
			if !found || json.Unmarshal(g.KeyFilterHead, &head) != nil || !head.valid(tx, g) || head.Keys != actual || head.Bytes != size {
				return ErrIntegrity
			}
			return nil
		}); err != nil {
			return total, err
		}
		total += uint64(size)
	}
	r := s.keyFilters.Load()
	if r == nil {
		return total, ErrIntegrity
	}
	r.mu.Lock()
	r.cache = nil
	r.order = nil
	r.bytes = 0
	r.mu.Unlock()
	return total, nil
}
