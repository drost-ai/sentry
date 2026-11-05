package preparedpublication

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

const pinsBucket = "prototype_publication_pins"

type operationPin struct{ Intent, Session, Token, Kind string }
type Collection struct {
	IntentID, State string
	Version         objstore.Version
	Blocked         bool
	ReapedPins      int
}

func pinKey(id, token string) string { return id + "\x00" + token }
func (r *Repository) putPin(tx catalog.Tx, id, token, kind string) error {
	if kind != "read" && kind != "stage" {
		return ErrInvalid
	}
	key := pinKey(id, token)
	raw, err := tx.Get(pinsBucket, []byte(key))
	if err != nil {
		return err
	}
	if raw != nil {
		return ErrConflict
	}
	return put(tx, pinsBucket, key, operationPin{id, r.life.session, token, kind})
}
func (r *Repository) releasePin(ctx context.Context, id, token string) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return r.db.Update(cleanup, func(tx catalog.Tx) error {
		if err := r.check(tx, true); err != nil {
			return err
		}
		var p operationPin
		ok, err := get(tx, pinsBucket, pinKey(id, token), &p)
		if err != nil || !ok {
			return err
		}
		if p.Intent != id || p.Session != r.life.session || p.Token != token {
			return ErrInvalid
		}
		return tx.Delete(pinsBucket, []byte(pinKey(id, token)))
	})
}

// pinState removes only pins whose local operation has ended. A fresh Lifetime
// owns the exclusive directory reservation, so a prior session cannot still use
// this local scope. It does not infer remote-provider quiescence from a DB lease.
func (r *Repository) pinState(tx catalog.Tx, id string) (live bool, reaped int, err error) {
	var stale [][]byte
	visited := 0
	err = tx.Scan(pinsBucket, catalog.ScanOptions{Prefix: []byte(id + "\x00"), PageRows: 128}, func(k, v []byte) error {
		var p operationPin
		if json.Unmarshal(v, &p) != nil || p.Intent != id || string(k) != pinKey(id, p.Token) || !contract.ValidEpoch(p.Session) || !contract.ValidEpoch(p.Token) || (p.Kind != "read" && p.Kind != "stage") {
			return ErrInvalid
		}
		if r.life.live(p.Session, p.Token) {
			live = true
			return catalog.ErrStop
		}
		stale = append(stale, append([]byte(nil), k...))
		visited++
		if visited >= 128 {
			live = true
			return catalog.ErrStop
		}
		return nil
	})
	if err != nil && !errors.Is(err, catalog.ErrStop) {
		return false, 0, err
	}
	for _, key := range stale {
		if err := tx.Delete(pinsBucket, key); err != nil {
			return false, 0, err
		}
	}
	return live, len(stale), nil
}
func (r *Repository) lockedIntent(tx catalog.Tx, id string) (intent, error) {
	if _, err := tx.GetForShare(intentsBucket, []byte(id)); err != nil {
		return intent{}, err
	}
	return r.loadIntent(tx, id)
}

// Collect authorizes removal only after all bindings owned by this object are
// logically retired and current guards permit deletion. A durable exact-version
// checkpoint precedes every physical delete. Reads/staging pin the object; stale
// local operation pins are recoverable without a timeout-based safety guess.
// Partially live/protected objects stay intact; exception repacking is separate.
func (r *Repository) Collect(ctx context.Context, id string, eligible Eligible) (Collection, error) {
	end, err := r.life.begin()
	if err != nil {
		return Collection{}, err
	}
	defer end()
	if eligible == nil {
		return Collection{}, ErrInvalid
	}
	token, done := r.life.token()
	defer done()
	var in intent
	var out Collection
	ready := false
	err = r.db.Update(catalog.WithWriteLane(ctx, catalog.LaneRetention), func(tx catalog.Tx) error {
		ready = false
		out = Collection{IntentID: id}
		if err := r.check(tx, true); err != nil {
			return err
		}
		var err error
		in, err = r.lockedIntent(tx, id)
		if err != nil {
			return err
		}
		if in.State == "collected" {
			out.State = "collected"
			out.Version = in.Version
			return nil
		}
		live, reaped, err := r.pinState(tx, id)
		if err != nil {
			return err
		}
		out.ReapedPins = reaped
		if live {
			out.State = in.State
			out.Blocked = true
			return nil
		}
		if in.State == "gc_pending" {
			if !contract.ValidEpoch(in.GCSession) || !contract.ValidEpoch(in.GCToken) {
				return ErrInvalid
			}
			if r.life.live(in.GCSession, in.GCToken) {
				out.State = in.State
				out.Blocked = true
				return nil
			}
		} else if in.State == "published" {
			rows, err := getBindings(tx, in.Facts)
			if err != nil {
				return err
			}
			cache := map[string]intent{id: in}
			for _, f := range in.Facts {
				b, err := r.checkedBinding(tx, f.Identity.EvidenceID(), rows[f.Identity.EvidenceID()], cache)
				if err != nil {
					return err
				}
				if b.Fact != f {
					return ErrInvalid
				}
				if b.IntentID != id {
					continue
				}
				if !b.Retired {
					out.State = in.State
					out.Blocked = true
					return nil
				}
				yes, err := eligible(tx, f.Identity)
				if err != nil {
					return err
				}
				if !yes {
					out.State = in.State
					out.Blocked = true
					return nil
				}
			}
		} else if in.State == "cancelled" {
			// Cancellation is valid only for an unpublished reservation. A
			// contradictory marker must not turn referenced bytes into garbage.
			rows, err := getBindings(tx, in.Facts)
			if err != nil {
				return err
			}
			cache := map[string]intent{id: in}
			for _, f := range in.Facts {
				raw := rows[f.Identity.EvidenceID()]
				if raw == nil {
					continue
				}
				b, err := r.checkedBinding(tx, f.Identity.EvidenceID(), raw, cache)
				if err != nil {
					return err
				}
				if b.IntentID == id {
					return ErrInvalid
				}
			}
		} else {
			out.State = in.State
			out.Blocked = true
			return nil
		}
		in.State = "gc_pending"
		in.GCSession = r.life.session
		in.GCToken = token
		if err := put(tx, intentsBucket, id, in); err != nil {
			return err
		}
		out.State = in.State
		ready = true
		return nil
	})
	if err != nil {
		return Collection{}, err
	}
	if !ready {
		return out, nil
	}
	// The authorized object may already be absent after a lost delete response.
	// A cancelled reservation whose stage never completed has no stored version;
	// discover and validate its unique immutable object before recording deletion.
	if in.Version.VersionID == "" {
		if in.Lease.Partition < 0 || in.Lease.Partition >= len(r.parts) {
			return Collection{}, ErrInvalid
		}
		v, err := r.parts[in.Lease.Partition].Reader.Head(ctx, objectKey(in), "")
		if err != nil && !errors.Is(err, objstore.ErrNotFound) {
			return Collection{}, err
		}
		if err == nil {
			if _, err := r.readObject(ctx, in, v); err != nil {
				return Collection{}, err
			}
			if err := r.gcCheckpoint(ctx, id, token, func(cur *intent) error { cur.Version = v; return nil }); err != nil {
				return Collection{}, err
			}
			in.Version = v
		}
	}
	if in.Version.VersionID != "" {
		if in.Version.Key != objectKey(in) || in.Lease.Partition < 0 || in.Lease.Partition >= len(r.parts) {
			return Collection{}, ErrInvalid
		}
		err := r.parts[in.Lease.Partition].Deleter.DeleteVersion(ctx, in.Version.Key, in.Version.VersionID)
		if err != nil && !errors.Is(err, objstore.ErrNotFound) {
			return Collection{}, err
		}
	}
	if err := r.gcCheckpoint(ctx, id, token, func(cur *intent) error { cur.State = "collected"; cur.GCSession = ""; cur.GCToken = ""; return nil }); err != nil {
		return Collection{}, err
	}
	out.State = "collected"
	out.Version = in.Version
	return out, nil
}
func (r *Repository) gcCheckpoint(ctx context.Context, id, token string, change func(*intent) error) error {
	return r.db.Update(catalog.WithWriteLane(ctx, catalog.LaneRetention), func(tx catalog.Tx) error {
		if err := r.check(tx, true); err != nil {
			return err
		}
		in, err := r.lockedIntent(tx, id)
		if err != nil {
			return err
		}
		if in.State != "gc_pending" || in.GCSession != r.life.session || in.GCToken != token {
			return ErrStale
		}
		if err := change(&in); err != nil {
			return err
		}
		return put(tx, intentsBucket, id, in)
	})
}

// CancelAbandoned only cancels work reserved under an obsolete owner/history.
// Finished staging by a current owner can still be legitimately awaiting publish.
func (r *Repository) CancelAbandoned(ctx context.Context, id string) (bool, error) {
	end, err := r.life.begin()
	if err != nil {
		return false, err
	}
	defer end()
	cancelled := false
	err = r.db.Update(ctx, func(tx catalog.Tx) error {
		cancelled = false
		if err := r.check(tx, true); err != nil {
			return err
		}
		in, err := r.lockedIntent(tx, id)
		if err != nil {
			return err
		}
		if in.State != "reserved" {
			return nil
		}
		var current Lease
		ok, err := get(tx, ownersBucket, ownerKey(in.Lease.Partition), &current)
		if err != nil {
			return err
		}
		if ok && current == in.Lease && in.History == r.history && in.Lease.Session == r.life.session {
			return nil
		}
		in.State = "cancelled"
		if err := put(tx, intentsBucket, id, in); err != nil {
			return err
		}
		cancelled = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return cancelled, nil
}

// Pending exposes bounded, resumable discovery for recovery tooling. Results
// contain metadata only. It does not assume that an old job was acknowledged.
func (r *Repository) Pending(ctx context.Context, after string, limit int) ([]Collection, string, error) {
	end, err := r.life.begin()
	if err != nil {
		return nil, "", err
	}
	defer end()
	if limit < 1 || limit > 128 {
		return nil, "", ErrInvalid
	}
	var out []Collection
	next := after
	err = r.db.View(ctx, func(tx catalog.Tx) error {
		if err := r.check(tx, false); err != nil {
			return err
		}
		visited := 0
		return tx.Scan(intentsBucket, catalog.ScanOptions{Start: []byte(after), Exclusive: true, PageRows: limit}, func(k, v []byte) error {
			var in intent
			if json.Unmarshal(v, &in) != nil || in.ID != string(k) {
				return ErrInvalid
			}
			next = string(k)
			visited++
			if in.State == "reserved" || in.State == "cancelled" || in.State == "gc_pending" {
				out = append(out, Collection{IntentID: in.ID, State: in.State, Version: in.Version})
			}
			if visited == limit {
				return catalog.ErrStop
			}
			return nil
		})
	})
	if errors.Is(err, catalog.ErrStop) {
		err = nil
	}
	if err != nil {
		return nil, "", err
	}
	return out, next, nil
}

// ClaimProtection atomically admits a claim only while the record is still
// live. Acceptance means the claim was recorded, not that preservation copies
// have been independently verified. The adapter owns authorization and claim
// contents and must have no effects outside this transaction.
func (r *Repository) ClaimProtection(ctx context.Context, id contract.EvidenceIdentity, claim func(catalog.Tx, contract.EvidenceIdentity) error) error {
	end, err := r.life.begin()
	if err != nil {
		return err
	}
	defer end()
	if claim == nil {
		return ErrInvalid
	}
	if _, err := r.Route(id); err != nil {
		return err
	}
	return r.db.Update(catalog.WithWriteLane(ctx, catalog.LaneControl), func(tx catalog.Tx) error {
		if err := r.check(tx, true); err != nil {
			return err
		}
		raw, err := tx.GetForShare(recordsBucket, []byte(id.EvidenceID()))
		if err != nil {
			return err
		}
		if raw == nil {
			return ErrUnavailable
		}
		b, err := r.checkedBinding(tx, id.EvidenceID(), raw, map[string]intent{})
		if err != nil {
			return err
		}
		if b.Retired {
			return ErrRetired
		}
		return claim(tx, id)
	})
}
