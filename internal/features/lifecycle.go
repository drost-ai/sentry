package features

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"math"
	"slices"
	"sort"
	"time"
)

const bucketHandleOwners = "match_handle_owners"
const bucketHandleLifecycle = "match_handle_lifecycle"

type handleOwner struct {
	Target  string   `json:"target"`
	Handles []string `json:"handles"`
}
type handleLifecycle struct {
	Phase   string `json:"phase"`
	After   string `json:"after,omitempty"`
	Indexed bool   `json:"indexed"`
	Actions bool   `json:"actions_indexed"`
}

func handleState(tx *store.Tx) (handleLifecycle, error) {
	var state handleLifecycle
	found, err := tx.Get(bucketHandleLifecycle, "state", &state)
	if !found {
		state.Phase = "features"
	}
	return state, err
}

// SetHandleOwner stores one bounded exact handle set per feature/action, with
// aggregate counts on the shared literal itself. Both change in one transaction.
func SetHandleOwner(tx *store.Tx, owner, target string, handles []string) error {
	if owner == "" || len(handles) > 512 {
		return store.ErrIntegrity
	}
	handles = slices.Clone(handles)
	sort.Strings(handles)
	handles = slices.Compact(handles)
	handles = slices.DeleteFunc(handles, func(s string) bool { return s == "" })
	var old handleOwner
	exists, err := tx.Get(bucketHandleOwners, owner, &old)
	if err != nil {
		return err
	}
	if exists && target != "" && old.Target != target {
		return store.ErrIntegrity
	}
	if target == "" {
		target = old.Target
	}
	if exists && slices.Equal(old.Handles, handles) {
		return nil
	}
	if len(handles) > 0 && !contract.ValidName(target) {
		return store.ErrIntegrity
	}
	state, err := handleState(tx)
	if err != nil {
		return err
	}
	for _, h := range old.Handles {
		if slices.Contains(handles, h) {
			continue
		}
		var entry handleEntry
		found, err := tx.Get(bucketHandles, h, &entry)
		if err != nil {
			return err
		}
		if !found || entry.References == 0 {
			return store.ErrIntegrity
		}
		entry.References--
		if entry.References == 0 && state.Indexed {
			if err := tx.Delete(bucketHandles, h); err != nil {
				return err
			}
		} else if err := tx.Put(bucketHandles, h, entry); err != nil {
			return err
		}
	}
	for _, h := range handles {
		if slices.Contains(old.Handles, h) {
			continue
		}
		var entry handleEntry
		found, err := tx.Get(bucketHandles, h, &entry)
		if err != nil {
			return err
		}
		if !found {
			// Adoption: the handle exists only in the group of the exchange
			// that carried it. The owner takes a copy of the same sealed
			// entry into the dictionary in this transaction, so the owner and
			// its handle commit or roll back together and the owner no longer
			// depends on the group.
			if entry, found, err = groupHandle(tx, target, h); err != nil {
				return err
			}
		}
		if !found || entry.Target != target || entry.References == math.MaxUint64 {
			return store.ErrIntegrity
		}
		entry.References++
		if err := tx.Put(bucketHandles, h, entry); err != nil {
			return err
		}
	}
	if len(handles) == 0 {
		return tx.Delete(bucketHandleOwners, owner)
	}
	return tx.Put(bucketHandleOwners, owner, handleOwner{Target: target, Handles: handles})
}
func ReleaseHandleOwner(tx *store.Tx, owner string) error { return SetHandleOwner(tx, owner, "", nil) }

// PrefetchHandleOwners batches dependency lookups without changing ownership
// or trusting the cached data beyond this transaction's authoritative reads.
func PrefetchHandleOwners(tx *store.Tx, ids []string, release bool) {
	keys := make([]string, 0, len(ids))
	for _, id := range ids {
		keys = append(keys, "feature/"+id)
	}
	tx.Prefetch(bucketHandleOwners, keys)
	if !release {
		return
	}
	var handles []string
	for _, key := range keys {
		var owner handleOwner
		if found, err := tx.Get(bucketHandleOwners, key, &owner); err == nil && found {
			handles = append(handles, owner.Handles...)
		}
	}
	sort.Strings(handles)
	handles = slices.Compact(handles)
	tx.Prefetch(bucketHandles, handles)
	tx.Prefetch(bucketHandleLifecycle, []string{"state"})
}
func featureHandles(f contract.RequestFeatures) []string {
	out := []string{f.Path.Handle}
	for _, fields := range [][]contract.FieldFeature{f.Query, f.Headers, f.Body.FormFields} {
		for _, field := range fields {
			out = append(out, field.NameHandle, field.ValueHandle)
		}
	}
	for _, fragment := range f.Body.Fragments {
		out = append(out, fragment.Handle)
	}
	return out
}
func PredicateHandles(p *contract.RequestPredicate) []string {
	if p == nil {
		return nil
	}
	var out []string
	if p.Route != nil && p.Route.PathHandle != "" {
		out = append(out, p.Route.PathHandle)
	}
	for _, fields := range [][]contract.FieldCondition{p.Query, p.Headers} {
		for _, field := range fields {
			out = append(out, field.ValueHandle)
		}
	}
	if p.Body != nil {
		for _, literal := range p.Body.Literals {
			out = append(out, literal.Handle)
		}
	}
	return out
}

// InitializeHandleActions runs before serving. Existing active actions are
// indexed before the bounded feature migration can authorize any deletion.
func InitializeHandleActions(st *store.Store, index func(*store.Tx) error) error {
	if index == nil {
		return errors.New("active handle owner indexer required")
	}
	return st.Update(func(tx *store.Tx) error {
		state, err := handleState(tx)
		if err != nil {
			return err
		}
		if state.Actions {
			return nil
		}
		if err := index(tx); err != nil {
			return err
		}
		state.Actions = true
		return tx.Put(bucketHandleLifecycle, "state", state)
	})
}

// MaintainHandles backfills feature ownership, then removes only unowned
// legacy literals. New ownership changes maintain the invariant continuously.
func MaintainHandles(tx *store.Tx, limit int) (bool, error) {
	if limit < 1 || limit > 256 {
		return false, store.ErrIntegrity
	}
	state, err := handleState(tx)
	if err != nil {
		return false, err
	}
	if !state.Actions {
		return false, nil
	}
	if state.Phase == "ready" {
		return false, nil
	}
	bucket := bucketFeatures
	if state.Phase == "orphans" {
		bucket = bucketHandles
	} else if state.Phase != "features" {
		return false, store.ErrIntegrity
	}
	n := 0
	after := state.After
	err = tx.ForEach(bucket, "", state.After, func(id string, raw []byte) error {
		if state.Phase == "features" {
			var f contract.RequestFeatures
			if err := json.Unmarshal(raw, &f); err != nil {
				return err
			}
			if f.EvidenceID != id {
				return store.ErrIntegrity
			}
			// A grouped exchange's handles are uncounted rows of its group;
			// indexing them as dictionary references would be wrong.
			grouped, err := tx.RowNativeGroup(bucketFeatures, id)
			if err != nil {
				return err
			}
			if grouped == "" {
				if err := SetHandleOwner(tx, "feature/"+id, f.Target, featureHandles(f)); err != nil {
					return err
				}
			}
		} else {
			var h handleEntry
			if err := json.Unmarshal(raw, &h); err != nil {
				return err
			}
			if h.References == 0 {
				if err := tx.Delete(bucketHandles, id); err != nil {
					return err
				}
			}
		}
		n++
		after = id
		if n >= limit {
			return store.ErrStop
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	state.After = after
	if n < limit {
		state.After = ""
		if state.Phase == "features" {
			state.Phase = "orphans"
			state.Indexed = true
		} else {
			state.Phase = "ready"
		}
	}
	return true, tx.Put(bucketHandleLifecycle, "state", state)
}
func RunHandleLifecycle(ctx context.Context, st *store.Store, report func(error)) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	last := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		more := false
		err := st.UpdateLane(catalog.LaneRetention, func(tx *store.Tx) error { var err error; more, err = MaintainHandles(tx, 128); return err })
		if err != nil && report != nil && time.Since(last) > time.Minute {
			report(err)
			last = time.Now()
		}
		delay := time.Minute
		if more {
			delay = 100 * time.Millisecond
		}
		timer.Reset(delay)
	}
}

// RegisterGroupHooks connects the features package to the evidence-group
// lifecycle of HTTP exchanges (docs/e11-http-evidence-groups.md). A grouped
// exchange keeps its handles as uncounted rows of its group. When a
// protected exchange is copied out of a retiring group it becomes an
// ordinary record, so its handles must become counted dictionary entries
// owned by its feature row, as for any ordinary record: preserved features
// then never show a handle that can no longer create an action. The copy
// happens in the retirement transaction, while the group is still readable.
func RegisterGroupHooks(st *store.Store) {
	st.AddGroupExceptionCopied(func(tx *store.Tx, evidenceID string) error {
		f, found, err := Get(tx, evidenceID)
		if err != nil || !found {
			return err
		}
		return SetHandleOwner(tx, "feature/"+evidenceID, f.Target, featureHandles(f))
	})
	st.AddGroupExceptionBytes(func(tx *store.Tx, evidenceID string) int64 {
		f, found, err := Get(tx, evidenceID)
		if err != nil || !found {
			return 0
		}
		handles := featureHandles(f)
		// The ownership row, and for each handle a dictionary entry of the
		// size of its group row (or of the entry it already has).
		size := int64(len("feature/") + len(evidenceID) + len(f.Target) + 64)
		for _, h := range handles {
			if h == "" {
				continue
			}
			size += int64(2*len(h) + 8)
			if raw := tx.GetRaw(bucketHandles, h); raw != nil {
				size += int64(len(raw)) + 24
			} else if raw, err := tx.GroupHandle(h); err == nil {
				size += int64(len(raw)) + 24
			}
		}
		return size
	})
}
