package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"github.com/drost-ai/sentry/internal/catalog"
)

type journalRangeHead struct {
	Format     string `json:"format"`
	Catalog    string `json:"catalog"`
	History    string `json:"history"`
	Group      string `json:"group"`
	Slot       int    `json:"slot"`
	Generation uint64 `json:"generation"`
	Revision   uint64 `json:"revision"`
	First      uint64 `json:"first"`
	Last       uint64 `json:"last"`
	Count      uint64 `json:"count"`
	MAC        string `json:"mac"`
}

func (h journalRangeHead) signing() []byte { h.MAC = ""; raw, _ := json.Marshal(h); return raw }
func (h journalRangeHead) valid(s *Store, history string, state catalog.GroupState) bool {
	return h.matches(s, history, state) && h.authentic(s)
}

func (h journalRangeHead) matches(s *Store, history string, state catalog.GroupState) bool {
	return h.Catalog == s.catalogID && h.History == history && h.Group == state.ID && h.Slot == state.Slot && h.Generation == state.Generation && h.Revision == state.KeyRevision
}

func (h journalRangeHead) authentic(s *Store) bool {
	if h.Format != "drost.sentry.native-journal-range.v1" || h.First == 0 || h.Last < h.First || h.Count != h.Last-h.First+1 || h.Count > 1000000 {
		return false
	}
	want := s.MAC([]byte("native-journal-range/v1"), h.signing())
	return subtle.ConstantTimeCompare([]byte(want), []byte(h.MAC)) == 1
}

func (t *Tx) journalRangeHead(state catalog.GroupState) (journalRangeHead, bool) {
	var head journalRangeHead
	if len(state.KeyFilterHead) == 0 || len(state.KeyFilterHead) > 4096 {
		return head, false
	}
	runtime := t.s.keyFilters.Load()
	if runtime != nil {
		digest := sha256.Sum256(state.KeyFilterHead)
		runtime.mu.Lock()
		cached, found := runtime.journalHeads[digest]
		runtime.mu.Unlock()
		if found {
			runtime.journalCacheHits.Add(1)
			return cached, cached.matches(t.s, t.ArchivePlacementHistory(), state)
		}
		runtime.journalCacheMisses.Add(1)
		if json.Unmarshal(state.KeyFilterHead, &head) != nil || !head.authentic(t.s) {
			return head, false
		}
		runtime.mu.Lock()
		if runtime.journalHeads == nil {
			runtime.journalHeads = map[[32]byte]journalRangeHead{}
		}
		if _, exists := runtime.journalHeads[digest]; !exists {
			if len(runtime.journalHeads) >= 4096 {
				old := runtime.journalHeadOrder[0]
				runtime.journalHeadOrder = runtime.journalHeadOrder[1:]
				delete(runtime.journalHeads, old)
			}
			runtime.journalHeads[digest] = head
			runtime.journalHeadOrder = append(runtime.journalHeadOrder, digest)
		}
		runtime.mu.Unlock()
		return head, head.matches(t.s, t.ArchivePlacementHistory(), state)
	}
	if json.Unmarshal(state.KeyFilterHead, &head) != nil {
		return head, false
	}
	return head, head.valid(t.s, t.ArchivePlacementHistory(), state)
}

type PreparedJournalRange struct {
	logical JournalGroup
	state   catalog.GroupState
	head    journalRangeHead
}

// Preparation reads actual physical keys only, outside the writer. Logical
// descriptor bounds are checked, not trusted as an exclusion proof by readers.
func (s *Store) PrepareJournalRange(ctx context.Context, id string) (*PreparedJournalRange, error) {
	finish, err := s.operation()
	if err != nil {
		return nil, err
	}
	defer finish()
	defer s.enterTx()()
	var prepared *PreparedJournalRange
	err = s.viewContext(ctx, func(tx *Tx) error {
		logical, err := tx.journalGroup(id)
		if err != nil {
			return err
		}
		if logical == nil || !logical.Closed || logical.SealedAt == nil || logical.Retired {
			return nil
		}
		native, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		member, ok := tx.btx.(catalog.GroupMembershipTx)
		if !ok {
			return nil
		}
		state, found, err := native.GroupState(id)
		if err != nil {
			return err
		}
		if !found || state.Retired {
			return nil
		}
		if _, valid := tx.journalRangeHead(state); valid {
			return nil
		}
		p := &PreparedJournalRange{logical: *logical, state: state, head: journalRangeHead{Format: "drost.sentry.native-journal-range.v1", Catalog: s.catalogID, History: tx.ArchivePlacementHistory(), Group: state.ID, Slot: state.Slot, Generation: state.Generation, Revision: state.KeyRevision}}
		var previous uint64
		if err := member.ScanGroupJournalKeys(id, func(key []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if len(key) != 8 || p.head.Count >= 1000000 {
				return ErrIntegrity
			}
			seq := binary.BigEndian.Uint64(key)
			if seq == 0 || previous != 0 && seq != previous+1 {
				return ErrIntegrity
			}
			if p.head.Count == 0 {
				p.head.First = seq
			}
			p.head.Last = seq
			p.head.Count++
			previous = seq
			return nil
		}); err != nil {
			return err
		}
		if p.head.Count != logical.Count || p.head.First != logical.First || p.head.Last != logical.Last {
			return ErrIntegrity
		}
		prepared = p
		return nil
	})
	if err == nil && prepared != nil {
		if r := s.keyFilters.Load(); r != nil {
			r.journalScanned.Add(prepared.head.Count)
		}
	}
	return prepared, err
}

func (s *Store) PublishJournalRange(p *PreparedJournalRange, authorize func(*Tx) error) error {
	if p == nil || authorize == nil {
		return ErrIntegrity
	}
	err := s.Update(func(tx *Tx) error {
		if err := authorize(tx); err != nil {
			return err
		}
		logical, err := tx.journalGroup(p.logical.ID)
		if err != nil {
			return err
		}
		if logical == nil || logical.Retired || !logical.Closed || logical.SealedAt == nil || logical.First != p.logical.First || logical.Last != p.logical.Last || logical.Count != p.logical.Count || p.head.History != tx.ArchivePlacementHistory() || p.head.Catalog != s.catalogID {
			return catalog.ErrGroupChanged
		}
		member, ok := tx.btx.(catalog.GroupMembershipTx)
		if !ok {
			return ErrIntegrity
		}
		head := p.head
		head.MAC = s.MAC([]byte("native-journal-range/v1"), head.signing())
		raw, err := json.Marshal(head)
		if err != nil {
			return err
		}
		if err := member.InstallGroupRangeHead(p.state, raw); err != nil {
			return err
		}
		tx.OnCommit(func() {
			if r := s.keyFilters.Load(); r != nil {
				r.journalPublished.Add(1)
			}
		})
		return nil
	})
	if errors.Is(err, catalog.ErrGroupChanged) {
		if r := s.keyFilters.Load(); r != nil {
			r.journalStale.Add(1)
		}
	}
	return err
}

// Discovery reads only bounded identities. Preparation validates each descriptor
// separately, so one damaged descriptor cannot hide later repair work.
func (t *Tx) JournalRangeCandidateIDs(after string, limit int) ([]string, error) {
	if limit < 1 || limit > 64 {
		return nil, ErrIntegrity
	}
	var ids []string
	err := t.ForEach(journalGroups, "", after, func(id string, _ []byte) error {
		ids = append(ids, id)
		if len(ids) >= limit {
			return ErrStop
		}
		return nil
	})
	return ids, err
}

func (t *Tx) JournalRangeCandidates(after string, limit int) ([]JournalGroup, error) {
	if limit < 1 || limit > 64 {
		return nil, ErrIntegrity
	}
	var groups []JournalGroup
	err := t.ForEach(journalGroups, "", after, func(id string, raw []byte) error {
		var g JournalGroup
		if err := json.Unmarshal(raw, &g); err != nil {
			return err
		}
		if g.ID != id || g.First == 0 || g.Last < g.First || g.Count != g.Last-g.First+1 {
			return ErrIntegrity
		}
		groups = append(groups, g)
		if len(groups) >= limit {
			return ErrStop
		}
		return nil
	})
	return groups, err
}

type journalScanCandidate struct {
	id   string
	head *journalRangeHead
}

func (t *Tx) journalScanPlan(bucket string) ([]journalScanCandidate, bool, error) {
	if bucket != bucketJournal || !t.s.JournalRangeRoutingEnabled() {
		return nil, false, nil
	}
	member, ok := t.btx.(catalog.GroupMembershipTx)
	if !ok {
		return nil, false, nil
	}
	if _, ok := t.btx.(catalog.GroupSubsetScanner); !ok {
		return nil, false, nil
	}
	t.s.backendReads.Add(1)
	t.breads++
	groups, err := member.MembershipGroups()
	if err != nil {
		return nil, false, err
	}
	var plan []journalScanCandidate
	for _, state := range groups {
		if state.NamespaceComplete && !containsBucket(state.Buckets, bucket) {
			continue
		}
		t.s.keyFilters.Load().journalConsidered.Add(1)
		candidate := journalScanCandidate{id: state.ID}
		if head, valid := t.journalRangeHead(state); valid {
			candidate.head = &head
		} else {
			t.s.keyFilters.Load().journalFallback.Add(1)
		}
		plan = append(plan, candidate)
	}
	return plan, true, nil
}

func containsBucket(names []string, bucket string) bool {
	for _, name := range names {
		if name == bucket {
			return true
		}
	}
	return false
}
func (h journalRangeHead) intersects(o catalog.ScanOptions) bool {
	first, last := []byte(seqKey(h.First)), []byte(seqKey(h.Last))
	if len(o.Prefix) > 0 {
		if bytes.Compare(last, o.Prefix) < 0 {
			return false
		}
		if end := catalog.PrefixEnd(o.Prefix); end != nil && bytes.Compare(first, end) >= 0 {
			return false
		}
	}
	if o.Start != nil {
		if !o.Reverse && (bytes.Compare(last, o.Start) < 0 || o.Exclusive && bytes.Equal(last, o.Start)) {
			return false
		}
		if o.Reverse && (bytes.Compare(first, o.Start) > 0 || o.Exclusive && bytes.Equal(first, o.Start)) {
			return false
		}
	}
	return true
}
func (t *Tx) journalScanIDs(plan []journalScanCandidate, o catalog.ScanOptions) []string {
	var ids []string
	for _, candidate := range plan {
		if candidate.head == nil || candidate.head.intersects(o) {
			ids = append(ids, candidate.id)
		}
	}
	if r := t.s.keyFilters.Load(); r != nil {
		r.journalCandidates.Add(uint64(len(ids)))
	}
	return ids
}
