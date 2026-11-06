// Package work is the platform's durable work and lease layer
// (docs/e03-custody-contract.md section 6).
//
// Work items are catalog rows written in the same transaction as the state
// transition that causes them (an outbox). In-memory queues and wakeups
// only shorten latency: workers rediscover due items by scanning the
// catalog at start and periodically, so a lost wakeup or a crashed process
// loses no work.
//
// A lease names the one current owner of a worker role and carries a
// generation that increases on every takeover. A worker checks its lease in
// the transaction that commits each consequence (Lease.Check), so a worker
// that paused or lost its lease may still finish external I/O, but can never
// commit a result after a newer owner took over. Its external effect is not
// assumed to have failed or succeeded; the next owner reconciles it.
package work

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

const (
	bucketItems  = "work_items"  // queue \x00 key -> Item
	bucketDue    = "work_due"    // queue \x00 due \x00 key -> nil
	bucketLeases = "work_leases" // name -> Lease
)

// QueueRevalidate holds targets whose active controls must be revalidated
// (control lane): written by custody changes and pending-age deadlines,
// consumed by the action service.
const QueueRevalidate = "revalidate"

// Lanes separate control work (verification, revalidation, custody
// reconciliation, gaps) from bulk work (archival, retention), so a bulk
// backlog never delays control work.
const (
	LaneControl = "control"
	LaneBulk    = "bulk"
)

// Item is one durable unit of work.
type Item struct {
	ID        string          `json:"id"`
	Queue     string          `json:"queue"`
	Key       string          `json:"key"`
	Lane      string          `json:"lane"`
	DueAt     time.Time       `json:"due_at"`
	CreatedAt time.Time       `json:"created_at"`
	Attempts  int             `json:"attempts"`
	LastError string          `json:"last_error,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}

// ErrItemChanged means a handler's captured work item is no longer the
// current input. Returning it from a transaction rolls back stale consequences.
var ErrItemChanged = errors.New("work item changed; process its current snapshot")

// CheckItem guards the input of work prepared outside this transaction.
// An identical enqueue remains coalesced; changed identity, scheduling,
// retry state or payload requires a fresh handler. No new stored version is
// necessary: these facts already identify the current durable request.
func CheckItem(current *Item, captured Item) error {
	if current == nil {
		return nil
	}
	if current.ID == "" || current.ID != captured.ID || current.Queue != captured.Queue || current.Key != captured.Key || current.Lane != captured.Lane || !current.DueAt.Equal(captured.DueAt) || current.Attempts != captured.Attempts || !bytes.Equal(current.Payload, captured.Payload) {
		return ErrItemChanged
	}
	return nil
}

func itemKey(queue, key string) string { return queue + "\x00" + key }

func dueKey(queue string, due time.Time, key string) string {
	return queue + "\x00" + store.TimeKey(due) + "\x00" + key
}

// Enqueue records work in tx. It is idempotent per (queue, key): an
// existing item keeps its identity and attempts, and its due time moves to
// the earlier of the two.
func Enqueue(tx *store.Tx, queue, lane, key string, due time.Time, payload any) error {
	if queue == "" || strings.ContainsRune(queue, 0) || key == "" || strings.ContainsRune(key, 0) {
		return errors.New("work: invalid queue or key")
	}
	if lane != LaneControl && lane != LaneBulk {
		return errors.New("work: unknown lane")
	}
	var raw json.RawMessage
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		raw = data
	}
	var it Item
	found, err := tx.Get(bucketItems, itemKey(queue, key), &it)
	if err != nil {
		return err
	}
	if found {
		if !due.Before(it.DueAt) && raw == nil {
			return nil
		}
		if due.Before(it.DueAt) {
			if err := tx.Delete(bucketDue, dueKey(queue, it.DueAt, key)); err != nil {
				return err
			}
			it.DueAt = due
		}
		if raw != nil {
			it.Payload = raw
		}
	} else {
		it = Item{ID: contract.NewID("wk"), Queue: queue, Key: key, Lane: lane, DueAt: due, CreatedAt: tx.Store().Now(), Payload: raw}
	}
	if err := tx.Put(bucketItems, itemKey(queue, key), it); err != nil {
		return err
	}
	return tx.PutRaw(bucketDue, dueKey(queue, it.DueAt, key), nil)
}

// Prefetch reads the items of keys in queue in one catalog round trip
// where the backend can (store.Tx.Prefetch).
func Prefetch(tx *store.Tx, queue string, keys []string) {
	ik := make([]string, len(keys))
	for i, k := range keys {
		ik[i] = itemKey(queue, k)
	}
	tx.Prefetch(bucketItems, ik)
}

// Get returns the item for (queue, key).
func Get(tx *store.Tx, queue, key string) (*Item, error) {
	var it Item
	found, err := tx.Get(bucketItems, itemKey(queue, key), &it)
	if err != nil || !found {
		return nil, err
	}
	return &it, nil
}

// Due lists up to limit items of queue due at or before now, earliest
// first.
func Due(tx *store.Tx, queue string, now time.Time, limit int) ([]Item, error) {
	var out []Item
	limitKey := queue + "\x00" + store.TimeKey(now) + "\x01"
	err := tx.ForEach(bucketDue, queue+"\x00", "", func(k string, _ []byte) error {
		if k > limitKey || len(out) >= limit {
			return store.ErrStop
		}
		key := k[strings.LastIndexByte(k, 0)+1:]
		var it Item
		found, err := tx.Get(bucketItems, itemKey(queue, key), &it)
		if err != nil {
			return err
		}
		if found {
			out = append(out, it)
		}
		return nil
	})
	return out, err
}

// Complete removes a finished item (in the transaction that commits its
// consequence).
func Complete(tx *store.Tx, it Item) error {
	cur, err := Get(tx, it.Queue, it.Key)
	if err != nil || cur == nil {
		return err
	}
	if err := CheckItem(cur, it); err != nil {
		return err
	}
	if err := tx.Delete(bucketDue, dueKey(it.Queue, cur.DueAt, it.Key)); err != nil {
		return err
	}
	return tx.Delete(bucketItems, itemKey(it.Queue, it.Key))
}

// Retry reschedules an item after a failed attempt.
func Retry(tx *store.Tx, it Item, at time.Time, cause string) error {
	cur, err := Get(tx, it.Queue, it.Key)
	if err != nil || cur == nil {
		return err
	}
	if err := CheckItem(cur, it); err != nil {
		return err
	}
	if err := tx.Delete(bucketDue, dueKey(it.Queue, cur.DueAt, it.Key)); err != nil {
		return err
	}
	cur.Attempts++
	cur.DueAt = at
	if len(cause) > 256 {
		cause = cause[:256]
	}
	cur.LastError = cause
	if err := tx.Put(bucketItems, itemKey(it.Queue, it.Key), cur); err != nil {
		return err
	}
	return tx.PutRaw(bucketDue, dueKey(it.Queue, at, it.Key), nil)
}

// Defer moves an item to a new due time and replaces its payload (nil
// clears it) without counting a failed attempt: its work is not done yet,
// but nothing failed.
func Defer(tx *store.Tx, it Item, at time.Time, payload any) error {
	cur, err := Get(tx, it.Queue, it.Key)
	if err != nil || cur == nil {
		return err
	}
	if err := CheckItem(cur, it); err != nil {
		return err
	}
	if err := tx.Delete(bucketDue, dueKey(it.Queue, cur.DueAt, it.Key)); err != nil {
		return err
	}
	cur.DueAt, cur.Attempts, cur.LastError, cur.Payload = at, 0, "", nil
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		cur.Payload = data
	}
	if err := tx.Put(bucketItems, itemKey(it.Queue, it.Key), cur); err != nil {
		return err
	}
	return tx.PutRaw(bucketDue, dueKey(it.Queue, at, it.Key), nil)
}

// Backoff is the retry delay after attempts failures: 1 s doubling to at
// most 5 min.
func Backoff(attempts int) time.Duration {
	d := time.Second << min(attempts, 9)
	if d > 5*time.Minute {
		d = 5 * time.Minute
	}
	return d
}

// QueueStats summarizes a queue for health.
type QueueStats struct {
	Queue     string        `json:"queue"`
	Lane      string        `json:"lane"`
	Depth     int           `json:"depth"`
	Due       int           `json:"due"`
	OldestDue time.Duration `json:"oldest_due_age_ns"`
	MaxRetry  int           `json:"max_attempts"`
}

// Stats scans queue (bounded by scanLimit items).
func Stats(tx *store.Tx, queue string, now time.Time, scanLimit int) (QueueStats, error) {
	st := QueueStats{Queue: queue}
	n := 0
	err := tx.ForEach(bucketItems, queue+"\x00", "", func(_ string, raw []byte) error {
		if n++; n > scanLimit {
			return store.ErrStop
		}
		var it Item
		if err := json.Unmarshal(raw, &it); err != nil {
			return err
		}
		st.Lane = it.Lane
		st.Depth++
		if !it.DueAt.After(now) {
			st.Due++
			if age := now.Sub(it.DueAt); age > st.OldestDue {
				st.OldestDue = age
			}
		}
		if it.Attempts > st.MaxRetry {
			st.MaxRetry = it.Attempts
		}
		return nil
	})
	return st, err
}

// Lease is the current owner of a worker role. ProcessGeneration is the
// catalog open generation of the owning process: a lease of an earlier
// process generation is taken over at once, because that process can no
// longer commit anything (the catalog's own single-owner fence).
type Lease struct {
	Name              string    `json:"name"`
	Owner             string    `json:"owner"`
	Generation        uint64    `json:"generation"`
	ProcessGeneration uint64    `json:"process_generation"`
	ExpiresAt         time.Time `json:"expires_at"`
	AcquiredAt        time.Time `json:"acquired_at"`
}

// ErrLeaseHeld means another owner holds an unexpired lease.
var ErrLeaseHeld = errors.New("work: lease is held by another owner")

// ErrLeaseLost means the caller's lease is no longer current: a newer owner
// took over (or it expired). The caller must not commit consequences.
var ErrLeaseLost = errors.New("work: lease lost to a newer owner; consequence not committed")

// Acquire takes the lease for owner if it is free, expired or already
// owner's; taking it from another owner (or after expiry) increments the
// generation.
func Acquire(st *store.Store, name, owner string, ttl time.Duration) (Lease, error) {
	var out Lease
	err := st.Update(func(tx *store.Tx) error {
		now := st.Now()
		var cur Lease
		found, err := tx.Get(bucketLeases, name, &cur)
		if err != nil {
			return err
		}
		pg := st.OpenGeneration()
		switch {
		case found && cur.Owner == owner && cur.ProcessGeneration == pg && now.Before(cur.ExpiresAt):
			cur.ExpiresAt = now.Add(ttl)
			out = cur
		case found && cur.ProcessGeneration == pg && now.Before(cur.ExpiresAt):
			return fmt.Errorf("%w (%s until %s)", ErrLeaseHeld, cur.Owner, cur.ExpiresAt.Format(time.RFC3339))
		default:
			out = Lease{Name: name, Owner: owner, Generation: cur.Generation + 1, ProcessGeneration: pg, ExpiresAt: now.Add(ttl), AcquiredAt: now}
		}
		return tx.Put(bucketLeases, name, out)
	})
	return out, err
}

// Takeover takes the lease regardless of its holder (an operator or a
// supervisor replacing a stalled worker); the generation increments.
func Takeover(st *store.Store, name, owner string, ttl time.Duration) (Lease, error) {
	var out Lease
	err := st.Update(func(tx *store.Tx) error {
		var cur Lease
		if _, err := tx.Get(bucketLeases, name, &cur); err != nil {
			return err
		}
		now := st.Now()
		out = Lease{Name: name, Owner: owner, Generation: cur.Generation + 1, ProcessGeneration: st.OpenGeneration(), ExpiresAt: now.Add(ttl), AcquiredAt: now}
		return tx.Put(bucketLeases, name, out)
	})
	return out, err
}

// Renew extends a lease the caller still holds.
func Renew(st *store.Store, l Lease, ttl time.Duration) (Lease, error) {
	err := st.Update(func(tx *store.Tx) error {
		if err := l.Check(tx); err != nil {
			return err
		}
		l.ExpiresAt = st.Now().Add(ttl)
		return tx.Put(bucketLeases, l.Name, l)
	})
	return l, err
}

// Check fails with ErrLeaseLost unless l is still the current, unexpired
// lease. Call it in the transaction that commits a consequence.
func (l Lease) Check(tx *store.Tx) error {
	var cur Lease
	found, err := tx.GetForShare(bucketLeases, l.Name, &cur)
	if err != nil {
		return err
	}
	if !found || cur.Generation != l.Generation || cur.Owner != l.Owner || cur.ProcessGeneration != l.ProcessGeneration || l.ProcessGeneration != tx.Store().OpenGeneration() || !tx.Store().Now().Before(cur.ExpiresAt) {
		return ErrLeaseLost
	}
	return nil
}

// CurrentLease returns the lease row of name.
func CurrentLease(tx *store.Tx, name string) (Lease, bool, error) {
	var cur Lease
	found, err := tx.Get(bucketLeases, name, &cur)
	return cur, found, err
}

// Overview aggregates Stats for every queue, scanning at most scanLimit
// items in total.
func Overview(tx *store.Tx, now time.Time, scanLimit int) ([]QueueStats, error) {
	byQueue := map[string]*QueueStats{}
	var order []string
	n := 0
	err := tx.ForEach(bucketItems, "", "", func(_ string, raw []byte) error {
		if n++; n > scanLimit {
			return store.ErrStop
		}
		var it Item
		if err := json.Unmarshal(raw, &it); err != nil {
			return err
		}
		st := byQueue[it.Queue]
		if st == nil {
			st = &QueueStats{Queue: it.Queue, Lane: it.Lane}
			byQueue[it.Queue] = st
			order = append(order, it.Queue)
		}
		st.Depth++
		if !it.DueAt.After(now) {
			st.Due++
			if age := now.Sub(it.DueAt); age > st.OldestDue {
				st.OldestDue = age
			}
		}
		if it.Attempts > st.MaxRetry {
			st.MaxRetry = it.Attempts
		}
		return nil
	})
	out := make([]QueueStats, 0, len(order))
	for _, q := range order {
		out = append(out, *byQueue[q])
	}
	return out, err
}
