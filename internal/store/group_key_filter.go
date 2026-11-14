package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

const keyFilterCacheBytes = 64 << 20
const keyFilterMaxBytes = 1 << 20

type groupKeyHead struct {
	Format      int    `json:"format"`
	Catalog     string `json:"catalog"`
	History     string `json:"history"`
	Group       string `json:"group"`
	Slot        int    `json:"slot"`
	Generation  uint64 `json:"generation"`
	Revision    uint64 `json:"revision"`
	Bytes       int    `json:"bytes"`
	Keys        uint64 `json:"keys"`
	PendingKeys uint64 `json:"pending_keys"`
	PendingMin  string `json:"pending_min_hex,omitempty"`
	PendingMax  string `json:"pending_max_hex,omitempty"`
	Digest      string `json:"sha256"`
	MAC         string `json:"mac"`
}

func (h groupKeyHead) signing() []byte {
	h.MAC = ""
	raw, _ := json.Marshal(h)
	return raw
}
func (h groupKeyHead) authentic(s *Store) bool {
	if h.Format != 3 || h.Bytes < 256 || h.Bytes > keyFilterMaxBytes || h.Bytes&(h.Bytes-1) != 0 || h.Keys == 0 || h.Keys > 1000000 || len(h.Digest) != 64 || h.PendingKeys > 1000000 {
		return false
	}
	if len(h.PendingMin) > 1024 || len(h.PendingMax) > 1024 || h.PendingMin > h.PendingMax || h.PendingKeys == 0 && (h.PendingMin != "" || h.PendingMax != "") {
		return false
	}
	if _, err := hex.DecodeString(h.PendingMin); err != nil {
		return false
	}
	if _, err := hex.DecodeString(h.PendingMax); err != nil {
		return false
	}
	want := s.MAC([]byte("native-identity-key-filter/v3"), h.signing())
	return subtle.ConstantTimeCompare([]byte(h.MAC), []byte(want)) == 1
}
func (h groupKeyHead) matches(catalogID, history string, state catalog.GroupState) bool {
	return h.Catalog == catalogID && h.History == history && h.Group == state.ID && h.Slot == state.Slot && h.Generation == state.Generation && h.Revision == state.KeyRevision
}
func (h groupKeyHead) valid(tx *Tx, state catalog.GroupState) bool {
	return h.matches(tx.s.catalogID, tx.ArchivePlacementHistory(), state) && h.authentic(tx.s)
}

type keyFilterRuntime struct {
	pendingWriter, pendingReader                          pendingScanCounters
	disableJournalRanges                                  bool
	journalHeads                                          map[[32]byte]journalRangeHead
	journalHeadOrder                                      [][32]byte
	journalConsidered, journalCandidates, journalFallback atomic.Uint64
	journalCacheHits, journalCacheMisses                  atomic.Uint64
	journalScanned, journalPublished, journalStale        atomic.Uint64
	heads                                                 map[[32]byte]groupKeyHead
	headOrder                                             [][32]byte
	mu                                                    sync.Mutex
	cache                                                 map[string][]byte
	order                                                 []string
	bytes                                                 int
	considered, excluded                                  atomic.Uint64
	fallback, candidates                                  atomic.Uint64
	hits, misses                                          atomic.Uint64
	scanned, published, stale                             atomic.Uint64
}

// Cache authentication of immutable head bytes, never current-scope validity.
// The caller compares every cached head with this transaction's history and
// native generation/revision. A digest cache cannot reuse an aborted version.
func (r *keyFilterRuntime) head(raw []byte, s *Store) (groupKeyHead, bool) {
	if len(raw) == 0 || len(raw) > 4096 {
		return groupKeyHead{}, false
	}
	digest := sha256.Sum256(raw)
	r.mu.Lock()
	head, found := r.heads[digest]
	r.mu.Unlock()
	if found {
		return head, true
	}
	if json.Unmarshal(raw, &head) != nil || !head.authentic(s) {
		return groupKeyHead{}, false
	}
	r.mu.Lock()
	if r.heads == nil {
		r.heads = map[[32]byte]groupKeyHead{}
	}
	if _, ok := r.heads[digest]; !ok {
		if len(r.heads) >= 4096 {
			old := r.headOrder[0]
			r.headOrder = r.headOrder[1:]
			delete(r.heads, old)
		}
		r.heads[digest] = head
		r.headOrder = append(r.headOrder, digest)
	}
	r.mu.Unlock()
	return head, true
}

func (r *keyFilterRuntime) get(digest string) []byte {
	r.mu.Lock()
	value := r.cache[digest]
	r.mu.Unlock()
	if value == nil {
		r.misses.Add(1)
	} else {
		r.hits.Add(1)
	}
	return value // immutable; never returned to a package caller
}
func (r *keyFilterRuntime) put(digest string, value []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cache == nil {
		r.cache = map[string][]byte{}
	}
	if r.cache[digest] != nil || len(value) > keyFilterCacheBytes {
		return
	}
	for r.bytes+len(value) > keyFilterCacheBytes || len(r.cache) >= 4096 {
		old := r.order[0]
		r.order = r.order[1:]
		r.bytes -= len(r.cache[old])
		delete(r.cache, old)
	}
	r.cache[digest] = bytes.Clone(value)
	r.order = append(r.order, digest)
	r.bytes += len(value)
}

// EnableGroupKeyRouting is an explicit experimental switch, before serving.
// Existing certificates never alter discovery unless this switch is enabled.
type GroupKeyRoutingOptions struct {
	// DisableJournalRanges keeps the exact exhaustive journal path for a
	// matched qualification control. Record/custody routing stays enabled.
	DisableJournalRanges bool
}

func (s *Store) EnableGroupKeyRouting() error {
	return s.EnableGroupKeyRoutingWithOptions(GroupKeyRoutingOptions{})
}

// EnableGroupKeyRoutingWithOptions is immutable once enabled, before serving.
func (s *Store) EnableGroupKeyRoutingWithOptions(opts GroupKeyRoutingOptions) error {
	if s.GroupRetention() == nil {
		return errors.New("record-key routing requires grouped retention")
	}
	if err := s.View(func(tx *Tx) error {
		if _, ok := tx.btx.(catalog.GroupMembershipTx); !ok {
			return errors.New("catalog has no fenced membership protocol")
		}
		return nil
	}); err != nil {
		return err
	}
	if !s.keyFilters.CompareAndSwap(nil, &keyFilterRuntime{disableJournalRanges: opts.DisableJournalRanges}) {
		if s.keyFilters.Load().disableJournalRanges != opts.DisableJournalRanges {
			return errors.New("group key routing options cannot change while serving")
		}
	}
	return nil
}
func (s *Store) GroupKeyRoutingEnabled() bool { return s.keyFilters.Load() != nil }
func (s *Store) JournalRangeRoutingEnabled() bool {
	r := s.keyFilters.Load()
	return r != nil && !r.disableJournalRanges
}

type GroupKeyRoutingStats struct {
	PendingWriter, PendingReader                             PendingScanStats
	Considered, Excluded, Candidates, Fallback               uint64
	CacheHits, CacheMisses, ScannedKeys                      uint64
	Published, Stale                                         uint64
	BitmapBytes, BitmapEntries, HeadEntries                  int
	JournalConsidered, JournalCandidates, JournalFallback    uint64
	JournalCacheHits, JournalCacheMisses, JournalScannedKeys uint64
	JournalPublished, JournalStale                           uint64
	JournalHeadEntries                                       int
}

func (s *Store) GroupKeyRoutingStatistics() GroupKeyRoutingStats {
	r := s.keyFilters.Load()
	if r == nil {
		return GroupKeyRoutingStats{}
	}
	r.mu.Lock()
	value := GroupKeyRoutingStats{BitmapBytes: r.bytes, BitmapEntries: len(r.cache), HeadEntries: len(r.heads), JournalHeadEntries: len(r.journalHeads)}
	r.mu.Unlock()
	value.Considered, value.Excluded, value.Candidates, value.Fallback = r.considered.Load(), r.excluded.Load(), r.candidates.Load(), r.fallback.Load()
	value.CacheHits, value.CacheMisses, value.ScannedKeys = r.hits.Load(), r.misses.Load(), r.scanned.Load()
	value.Published, value.Stale = r.published.Load(), r.stale.Load()
	value.PendingWriter, value.PendingReader = r.pendingWriter.snapshot(), r.pendingReader.snapshot()
	value.JournalConsidered, value.JournalCandidates, value.JournalFallback = r.journalConsidered.Load(), r.journalCandidates.Load(), r.journalFallback.Load()
	value.JournalCacheHits, value.JournalCacheMisses = r.journalCacheHits.Load(), r.journalCacheMisses.Load()
	value.JournalScannedKeys, value.JournalPublished, value.JournalStale = r.journalScanned.Load(), r.journalPublished.Load(), r.journalStale.Load()
	return value
}

func keyFilterPositions(key []byte) [4]uint64 {
	hash := sha256.Sum256(key)
	return [4]uint64{binary.LittleEndian.Uint64(hash[0:8]), binary.LittleEndian.Uint64(hash[8:16]), binary.LittleEndian.Uint64(hash[16:24]), binary.LittleEndian.Uint64(hash[24:32])}
}
func keyFilterContains(bitmap []byte, positions [4]uint64) bool {
	for _, n := range positions {
		bit := n % uint64(len(bitmap)*8)
		if bitmap[bit/8]&(1<<uint(bit%8)) == 0 {
			return false
		}
	}
	return true
}

func groupKeyFilterBytes(count uint64) int {
	size := 256
	// Four hashes and at least64bits/member before the existing size cap.
	// This halves the aged working set without raising the64MiB cache budget.
	// Positive matches still require exact backend lookup; no authority changes.
	for size < keyFilterMaxBytes && uint64(size) < min(count, 1000000)*8 {
		size *= 2
	}
	return size
}

type PreparedGroupKeyFilter struct {
	logical string
	state   catalog.GroupState
	head    groupKeyHead
	bitmap  []byte
}

// PrepareGroupKeyFilter scans keys only in a read snapshot. No payload is
// loaded, no writer is retained, and the prepared value grants no authority.
func (s *Store) PrepareGroupKeyFilter(ctx context.Context, logical string) (*PreparedGroupKeyFilter, error) {
	finish, err := s.operation()
	if err != nil {
		return nil, err
	}
	defer finish()
	defer s.enterTx()()
	var prepared *PreparedGroupKeyFilter
	err = s.viewContext(ctx, func(tx *Tx) error {
		g, err := tx.EvidenceGroup(logical)
		if err != nil || g == nil || !g.Closed || g.SealedAt == nil || g.DerivedRetiredAt != nil {
			return err
		}
		native, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		membership, ok := tx.btx.(catalog.GroupMembershipTx)
		if !ok {
			return nil
		}
		state, found, err := native.GroupState(g.DerivedID())
		if err != nil || !found || state.Retired {
			return err
		}
		size := groupKeyFilterBytes(g.Count)
		var old groupKeyHead
		if json.Unmarshal(state.KeyFilterHead, &old) == nil && old.valid(tx, state) && old.Bytes == size {
			return nil
		}
		p := &PreparedGroupKeyFilter{logical: logical, state: state, bitmap: make([]byte, size)}
		p.head = groupKeyHead{Format: 3, Catalog: s.catalogID, History: tx.ArchivePlacementHistory(), Group: state.ID, Slot: state.Slot, Generation: state.Generation, Revision: state.KeyRevision, Bytes: size}
		err = membership.ScanGroupIdentityKeys(state.ID, func(key []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if !contract.ValidEvidenceID(string(key)) || p.head.Keys >= 1000000 {
				return ErrIntegrity
			}
			for _, n := range keyFilterPositions(key) {
				bit := n % uint64(size*8)
				p.bitmap[bit/8] |= 1 << uint(bit%8)
			}
			p.head.Keys++
			return nil
		})
		if err != nil || p.head.Keys == 0 {
			return err
		}
		// These bounds cover actual pending keys, never an inferred source or
		// admission-time range. Deletions leave a conservative superset; a new
		// key or key move invalidates the same native revision before publication.
		if err := membership.ScanGroupPendingKeys(state.ID, func(key []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if len(key) > 512 || p.head.PendingKeys >= 1000000 {
				return ErrIntegrity
			}
			encoded := hex.EncodeToString(key)
			if p.head.PendingKeys == 0 || encoded < p.head.PendingMin {
				p.head.PendingMin = encoded
			}
			if p.head.PendingKeys == 0 || encoded > p.head.PendingMax {
				p.head.PendingMax = encoded
			}
			p.head.PendingKeys++
			return nil
		}); err != nil {
			return err
		}
		digest := sha256.Sum256(p.bitmap)
		p.head.Digest = hex.EncodeToString(digest[:])
		prepared = p
		return nil
	})
	if err == nil && prepared != nil {
		if runtime := s.keyFilters.Load(); runtime != nil {
			runtime.scanned.Add(prepared.head.Keys + prepared.head.PendingKeys)
		}
	}
	return prepared, err
}

func (s *Store) PublishGroupKeyFilter(p *PreparedGroupKeyFilter, authorize func(*Tx) error) error {
	if p == nil || authorize == nil {
		return ErrIntegrity
	}
	err := s.Update(func(tx *Tx) error {
		if err := authorize(tx); err != nil {
			return err
		}
		g, err := tx.EvidenceGroup(p.logical)
		if err != nil {
			return err
		}
		if g == nil || !g.Closed || g.SealedAt == nil || g.DerivedRetiredAt != nil || g.DerivedID() != p.state.ID || p.head.Catalog != s.catalogID || p.head.History != tx.ArchivePlacementHistory() {
			return groupChanged()
		}
		membership, ok := tx.btx.(catalog.GroupMembershipTx)
		if !ok {
			return ErrIntegrity
		}
		head := p.head
		head.MAC = s.MAC([]byte("native-identity-key-filter/v3"), head.signing())
		raw, err := json.Marshal(head)
		if err != nil {
			return err
		}
		if err := membership.InstallGroupKeyFilter(p.state, raw, p.bitmap); err != nil {
			return err
		}
		tx.OnCommit(func() {
			if runtime := s.keyFilters.Load(); runtime != nil {
				runtime.published.Add(1)
				runtime.put(head.Digest, p.bitmap)
			}
		})
		return nil
	})
	if errors.Is(err, catalog.ErrGroupChanged) {
		if runtime := s.keyFilters.Load(); runtime != nil {
			runtime.stale.Add(1)
		}
	}
	return err
}

// Narrow only with the backend's fresh namespace capability. Unknown namespace
// membership remains a candidate, and older backends keep the exhaustive path.
// This never caches a partial result as the complete group registry.
func (t *Tx) membershipGroupsForBucket(member catalog.GroupMembershipTx, bucket string) ([]catalog.GroupState, error) {
	if scoped, ok := t.btx.(catalog.GroupNamespaceMembershipTx); ok {
		return scoped.MembershipGroupsForBucket(bucket)
	}
	return member.MembershipGroups()
}

func (t *Tx) getGroupedValues(bucket string, keys [][]byte) (map[string]catalog.GroupValue, error) {
	native, err := t.nativeGroups()
	if err != nil {
		return nil, err
	}
	// Every call searches the live groups that can hold bucket for keys
	// whose placement is not known: the cost that grows with the number of
	// groups. Counted so that tests can bound it.
	t.s.groupSearches.Add(1)
	read := func() { t.s.backendReads.Add(1); t.breads++ }
	runtime := t.s.keyFilters.Load()
	membership, supported := t.btx.(catalog.GroupMembershipTx)
	if httpGroupedDomains[bucket] && supported {
		// A row of an HTTP namespace that is not keyed by evidence ID (a
		// transaction by request ID) can only be in an HTTP group: one exact
		// lookup over those groups, never over the sensor groups.
		ids, err := t.httpGroupScanIDs(bucket)
		if err != nil {
			return nil, err
		}
		if len(ids) == 0 {
			return map[string]catalog.GroupValue{}, nil
		}
		read()
		return membership.GetGroupedSubset(bucket, keys, ids)
	}
	if runtime != nil && !runtime.disableJournalRanges && bucket == bucketJournal && supported {
		read()
		groups, err := t.membershipGroupsForBucket(membership, bucket)
		if err != nil {
			return nil, err
		}
		var candidates []string
		for _, state := range groups {
			if state.NamespaceComplete && !slices.Contains(state.Buckets, bucket) {
				continue
			}
			runtime.journalConsidered.Add(1)
			head, valid := t.journalRangeHead(state)
			if !valid {
				runtime.journalFallback.Add(1)
			}
			maybe := !valid
			if valid {
				for _, key := range keys {
					if len(key) != 8 {
						maybe = true
						break
					}
					seq := binary.BigEndian.Uint64(key)
					if seq >= head.First && seq <= head.Last {
						maybe = true
						break
					}
				}
			}
			if maybe {
				runtime.journalCandidates.Add(1)
				candidates = append(candidates, state.ID)
			}
		}
		read()
		return membership.GetGroupedSubset(bucket, keys, candidates)
	}
	if runtime == nil || (bucket != bucketRecords && bucket != "custody") || !supported {
		read()
		return native.GetGroupedMany(bucket, keys)
	}
	read()
	groups, err := t.membershipGroupsForBucket(membership, bucket)
	if err != nil {
		return nil, err
	}
	positions := make([][4]uint64, len(keys))
	for i, key := range keys {
		positions[i] = keyFilterPositions(key)
	}
	history := t.ArchivePlacementHistory()
	var candidates []string
	for _, group := range groups {
		if group.NamespaceComplete && !slices.Contains(group.Buckets, bucket) {
			continue
		}
		runtime.considered.Add(1)
		head, valid := runtime.head(group.KeyFilterHead, t.s)
		valid = valid && head.matches(t.s.catalogID, history, group)
		var bitmap []byte
		if valid {
			bitmap = runtime.get(head.Digest)
			if bitmap == nil {
				read()
				bitmap, err = native.GetGroup(group.ID, catalog.RecordKeyFilterBucket, []byte("bitmap"))
				if err != nil {
					return nil, err
				}
				digest := sha256.Sum256(bitmap)
				valid = len(bitmap) == head.Bytes && hex.EncodeToString(digest[:]) == head.Digest
				if valid {
					runtime.put(head.Digest, bitmap)
				}
			}
		}
		if !valid {
			runtime.fallback.Add(1)
			candidates = append(candidates, group.ID)
			continue
		}
		maybe := false
		for _, key := range positions {
			if keyFilterContains(bitmap, key) {
				maybe = true
				break
			}
		}
		if maybe {
			candidates = append(candidates, group.ID)
		} else {
			runtime.excluded.Add(1)
		}
	}
	runtime.candidates.Add(uint64(len(candidates)))
	if len(candidates) == 0 {
		return map[string]catalog.GroupValue{}, nil
	}
	read()
	return membership.GetGroupedSubset(bucket, keys, candidates)
}
