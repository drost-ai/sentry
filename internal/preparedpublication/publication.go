// Package preparedpublication is an isolated ownership/publication prototype.
// It is not wired into production ingestion. Partition owners durably stage
// complete encrypted batches outside the catalog writer. One SERIALIZABLE
// transaction validates current authority, owner and history and publishes
// bindings, global journal positions and receipts together. No receipt escapes
// an aborted attempt. Cancellation fences late prepared work.
//
// Local collection uses durable operation pins, exact-version intents and an
// exclusively owned storage lifetime. Sparse-exception repacking, bounded result
// history, production adapters and full capacity qualification remain open.
// Retire changes logical visibility; Collect separately removes eligible bytes.
package preparedpublication

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"time"

	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

const (
	MaxMembers    = 128
	MaxPlain      = 8 << 20
	rootBucket    = "prototype_publication_root"
	ownersBucket  = "prototype_publication_owners"
	intentsBucket = "prototype_publication_intents"
	recordsBucket = "prototype_publication_records"
	eventsBucket  = "prototype_publication_events"
)

var (
	ErrInvalid     = errors.New("invalid prepared publication")
	ErrStale       = errors.New("stale publication owner or history")
	ErrConflict    = errors.New("prepared publication conflicts with current state")
	ErrUnavailable = errors.New("record is not published")
	ErrRetired     = errors.New("published record is logically retired")
)

type Record struct {
	Identity contract.EvidenceIdentity
	Payload  []byte
}
type Lease struct {
	Partition               int
	Generation              uint64
	Owner, History, Session string
}
type Partition struct {
	Writer, Reader, Deleter objstore.Store
	Scope                   string
}
type Receipt struct {
	EvidenceID string
	JournalSeq uint64
}
type Event struct {
	Sequence              uint64
	EvidenceID, Operation string
}
type fact struct {
	Identity    contract.EvidenceIdentity
	Fingerprint string
}
type root struct {
	Version, Partitions                 int
	Installation, History, KeyID, Scope string
}
type intent struct {
	ID, History, State string
	Lease              Lease
	Facts              []fact
	Version            objstore.Version
	Receipts           []Receipt
	GCSession, GCToken string
}
type binding struct {
	Fact     fact
	IntentID string
	Index    int
	Receipt  Receipt
	Retired  bool
}

// Prepared is an opaque capability derived only from a durable reservation and
// a verified immutable object. It carries no application authority.
type Prepared struct {
	reservation intent
	version     objstore.Version
}
type Repository struct {
	db                    catalog.Backend
	key                   *seal.Key
	installation, history string
	parts                 []Partition
	life                  *Lifetime
}

// Validate runs in every publication attempt, including replay. It must check
// current source epoch, replay floor, authority and applicable admission rules.
// It may read this transaction, but must have no out-of-transaction effects.
type Validate func(catalog.Tx, []contract.EvidenceIdentity) error

// Eligible rechecks current consumer/settlement, policy horizon, preservation,
// references and custody. A stale precomputed decision is never acceptable.
type Eligible func(catalog.Tx, contract.EvidenceIdentity) (bool, error)

func Open(ctx context.Context, db catalog.Backend, key *seal.Key, installation, history string, parts []Partition, life *Lifetime) (*Repository, error) {
	if life == nil || db == nil || key == nil || !contract.ValidName(installation) || history == "" || len(history) > 128 || len(parts) < 2 || len(parts) > 64 {
		return nil, ErrInvalid
	}
	for _, p := range parts {
		if p.Writer == nil || p.Reader == nil || p.Deleter == nil || p.Scope != life.id || p.Writer.Kind() != "local" || p.Reader.Kind() != "local" || p.Deleter.Kind() != "local" {
			return nil, ErrInvalid
		}
	}
	end, err := life.begin()
	if err != nil {
		return nil, err
	}
	defer end()
	r := &Repository{life: life, db: db, key: key, installation: installation, history: history, parts: append([]Partition(nil), parts...)}
	err = db.Update(ctx, func(tx catalog.Tx) error {
		raw, err := tx.Get(rootBucket, []byte("root"))
		if err != nil {
			return err
		}
		if raw != nil {
			return r.check(tx, true)
		}
		return put(tx, rootBucket, "root", root{2, len(parts), installation, history, key.ID(), life.id})
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}
func put(tx catalog.Tx, b, k string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return tx.Put(b, []byte(k), raw)
}
func get(tx catalog.Tx, b, k string, v any) (bool, error) {
	raw, err := tx.Get(b, []byte(k))
	if err != nil || raw == nil {
		return false, err
	}
	if json.Unmarshal(raw, v) != nil {
		return false, ErrInvalid
	}
	return true, nil
}
func (r *Repository) check(tx catalog.Tx, write bool) error {
	var raw []byte
	var err error
	if write {
		raw, err = tx.GetForShare(rootBucket, []byte("root"))
	} else {
		raw, err = tx.Get(rootBucket, []byte("root"))
	}
	if err != nil {
		return err
	}
	var s root
	if json.Unmarshal(raw, &s) != nil || s.Version != 2 || s.Installation != r.installation || s.Partitions != len(r.parts) || s.KeyID != r.key.ID() || s.Scope != r.life.id {
		return ErrInvalid
	}
	if s.History != r.history {
		return ErrStale
	}
	return nil
}
func (r *Repository) Route(id contract.EvidenceIdentity) (int, error) {
	if id.Validate() != nil || id.Installation != r.installation {
		return 0, ErrInvalid
	}
	h := sha256.Sum256([]byte(id.EvidenceID()))
	return int(binary.BigEndian.Uint64(h[:8]) % uint64(len(r.parts))), nil
}
func ownerKey(p int) string { return fmt.Sprintf("%02d", p) }
func (r *Repository) checkLease(tx catalog.Tx, l Lease) error {
	if l.Partition < 0 || l.Partition >= len(r.parts) || l.History != r.history || l.Session != r.life.session || l.Generation == 0 || l.Owner == "" {
		return ErrStale
	}
	raw, err := tx.GetForShare(ownersBucket, []byte(ownerKey(l.Partition)))
	if err != nil {
		return err
	}
	var current Lease
	if json.Unmarshal(raw, &current) != nil {
		return ErrInvalid
	}
	if current != l {
		return ErrStale
	}
	return nil
}

// Acquire replaces one preparation owner; existing operations pin that row
// through commit. It never revives work reserved by a previous generation.
func (r *Repository) Acquire(ctx context.Context, partition int, owner string) (Lease, error) {
	end, opErr := r.life.begin()
	if opErr != nil {
		return Lease{}, opErr
	}
	defer end()
	if partition < 0 || partition >= len(r.parts) || !contract.ValidName(owner) {
		return Lease{}, ErrInvalid
	}
	var out Lease
	err := r.db.Update(ctx, func(tx catalog.Tx) error {
		out = Lease{}
		if err := r.check(tx, true); err != nil {
			return err
		}
		var old Lease
		if _, err := get(tx, ownersBucket, ownerKey(partition), &old); err != nil {
			return err
		}
		if old.Generation == math.MaxUint64 {
			return ErrInvalid
		}
		out = Lease{Partition: partition, Generation: old.Generation + 1, Owner: owner, History: r.history, Session: r.life.session}
		return put(tx, ownersBucket, ownerKey(partition), out)
	})
	if err != nil {
		return Lease{}, err
	}
	return out, nil
}
func (r *Repository) fingerprint(rec Record) string {
	m := hmac.New(sha256.New, r.key.Subkey(seal.PurposeMAC))
	m.Write([]byte("prototype-publication/v1\x00"))
	m.Write([]byte(rec.Identity.EvidenceID()))
	m.Write([]byte{0})
	m.Write(rec.Payload)
	return hex.EncodeToString(m.Sum(nil))
}
func (r *Repository) facts(records []Record, part int) ([]fact, []byte, error) {
	if len(records) == 0 || len(records) > MaxMembers {
		return nil, nil, ErrInvalid
	}
	seen := map[string]bool{}
	facts := make([]fact, len(records))
	total := 0
	for i, rec := range records {
		p, err := r.Route(rec.Identity)
		if err != nil || p != part {
			return nil, nil, ErrInvalid
		}
		id := rec.Identity.EvidenceID()
		if seen[id] || len(rec.Payload) > MaxPlain-total {
			return nil, nil, ErrInvalid
		}
		seen[id] = true
		total += len(rec.Payload)
		facts[i] = fact{rec.Identity, r.fingerprint(rec)}
	}
	plain, err := json.Marshal(records)
	if err != nil {
		return nil, nil, err
	}
	if len(plain) > MaxPlain {
		return nil, nil, ErrInvalid
	}
	return facts, plain, nil
}
func objectKey(in intent) string { return "prepared/" + in.History + "/" + in.ID }
func aad(in intent) string       { return "prototype-publication/" + in.History + "/" + in.ID }

// Prepare first reserves a unique job, then encrypts and persists its full bytes
// outside the database transaction. A failure leaves an inspectable reservation,
// never a published record or an acknowledgement.
func (r *Repository) Prepare(ctx context.Context, l Lease, records []Record) (Prepared, error) {
	end, opErr := r.life.begin()
	if opErr != nil {
		return Prepared{}, opErr
	}
	defer end()
	facts, plain, err := r.facts(records, l.Partition)
	if err != nil {
		return Prepared{}, err
	}
	token, untrack := r.life.token()
	defer untrack()
	in := intent{ID: contract.NewID("pb"), History: r.history, State: "reserved", Lease: l, Facts: facts}
	err = r.db.Update(ctx, func(tx catalog.Tx) error {
		if err := r.check(tx, true); err != nil {
			return err
		}
		if err := r.checkLease(tx, l); err != nil {
			return err
		}
		if err := put(tx, intentsBucket, in.ID, in); err != nil {
			return err
		}
		return r.putPin(tx, in.ID, token, "stage")
	})
	if err != nil {
		return Prepared{}, err
	}
	defer r.releasePin(ctx, in.ID, token)
	blob, err := seal.SealBytes(r.key, aad(in), plain)
	if err != nil {
		return Prepared{}, err
	}
	sum := sha256.Sum256(blob)
	checksum := base64.StdEncoding.EncodeToString(sum[:])
	v, err := r.parts[l.Partition].Writer.PutIfAbsent(ctx, objectKey(in), bytes.NewReader(blob), int64(len(blob)), checksum)
	if err != nil {
		return Prepared{}, err
	}
	if v.Key != objectKey(in) || v.VersionID == "" || v.Size != int64(len(blob)) || v.Checksum != checksum || v.DeleteMarker {
		return Prepared{}, ErrInvalid
	}
	checkpoint, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	err = r.db.Update(checkpoint, func(tx catalog.Tx) error {
		if err := r.check(tx, true); err != nil {
			return err
		}
		cur, err := r.lockedIntent(tx, in.ID)
		if err != nil {
			return err
		}
		if cur.State != "reserved" && cur.State != "cancelled" {
			return ErrConflict
		}
		cur.Version = v
		return put(tx, intentsBucket, in.ID, cur)
	})
	if err != nil {
		return Prepared{}, err
	}
	return Prepared{in, v}, nil
}
func (p Prepared) ID() string { return p.reservation.ID }
func identities(facts []fact) []contract.EvidenceIdentity {
	ids := make([]contract.EvidenceIdentity, len(facts))
	for i, f := range facts {
		ids[i] = f.Identity
	}
	return ids
}
func sameFacts(a, b []fact) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
func (r *Repository) loadIntent(tx catalog.Tx, id string) (intent, error) {
	var in intent
	ok, err := get(tx, intentsBucket, id, &in)
	if err != nil {
		return in, err
	}
	if !ok || in.ID != id || !contract.ValidID("pb", id) || in.History == "" || len(in.Facts) == 0 || len(in.Facts) > MaxMembers {
		return in, ErrInvalid
	}
	return in, nil
}
func getBindings(tx catalog.Tx, facts []fact) (map[string][]byte, error) {
	keys := make([][]byte, len(facts))
	for i, f := range facts {
		keys[i] = []byte(f.Identity.EvidenceID())
	}
	if br, ok := tx.(catalog.BatchReader); ok {
		return br.GetMany(recordsBucket, keys)
	}
	out := map[string][]byte{}
	for _, k := range keys {
		v, err := tx.Get(recordsBucket, k)
		if err != nil {
			return nil, err
		}
		if v != nil {
			out[string(k)] = v
		}
	}
	return out, nil
}

// Publish performs no object I/O and returns only a committed result. The
// stored reservation owns the exact fact list; callers cannot substitute it.
func (r *Repository) Publish(ctx context.Context, p Prepared, validate Validate) ([]Receipt, error) {
	end, opErr := r.life.begin()
	if opErr != nil {
		return nil, opErr
	}
	defer end()
	if validate == nil {
		return nil, ErrInvalid
	}
	var out []Receipt
	err := r.db.Update(ctx, func(tx catalog.Tx) error {
		out = nil
		if err := r.check(tx, true); err != nil {
			return err
		}
		if err := r.checkLease(tx, p.reservation.Lease); err != nil {
			return err
		}
		in, err := r.loadIntent(tx, p.ID())
		if err != nil {
			return err
		}
		if in.History != r.history || in.Lease != p.reservation.Lease || !sameFacts(in.Facts, p.reservation.Facts) {
			return ErrConflict
		}
		if err := validate(tx, identities(in.Facts)); err != nil {
			return err
		}
		if in.State == "published" || in.State == "collected" && len(in.Receipts) > 0 {
			if len(in.Receipts) != len(in.Facts) {
				return ErrInvalid
			}
			rows, err := getBindings(tx, in.Facts)
			if err != nil {
				return err
			}
			cache := map[string]intent{in.ID: in}
			for i, f := range in.Facts {
				b, err := r.checkedBinding(tx, f.Identity.EvidenceID(), rows[f.Identity.EvidenceID()], cache)
				if err != nil {
					return err
				}
				if b.Fact != f || b.Receipt != in.Receipts[i] {
					return ErrInvalid
				}
			}
			out = append([]Receipt(nil), in.Receipts...)
			return nil
		}
		if in.State != "reserved" {
			return ErrConflict
		}
		if p.version.Key != objectKey(in) || p.version.VersionID == "" || p.version.Size <= 0 || p.version.Size > MaxPlain+(1<<20) || p.version.Checksum == "" || p.version.DeleteMarker {
			return ErrInvalid
		}
		rows, err := getBindings(tx, in.Facts)
		if err != nil {
			return err
		}
		head, err := tx.Counter(eventsBucket)
		if err != nil {
			return err
		}
		var batch catalog.Batch
		cache := map[string]intent{}
		out = make([]Receipt, len(in.Facts))
		add := func(bucket, key string, value any) error {
			v, err := json.Marshal(value)
			if err != nil {
				return err
			}
			batch.PutBuckets = append(batch.PutBuckets, bucket)
			batch.PutKeys = append(batch.PutKeys, []byte(key))
			batch.PutValues = append(batch.PutValues, v)
			return nil
		}
		for i, f := range in.Facts {
			id := f.Identity.EvidenceID()
			if raw := rows[id]; raw != nil {
				b, err := r.checkedBinding(tx, id, raw, cache)
				if err != nil {
					return err
				}
				if b.Fact != f {
					return ErrConflict
				}
				if b.Retired {
					return ErrRetired
				}
				out[i] = b.Receipt
				continue
			}
			if head == math.MaxUint64 {
				return ErrInvalid
			}
			head++
			out[i] = Receipt{id, head}
			if err := add(recordsBucket, id, binding{Fact: f, IntentID: in.ID, Index: i, Receipt: out[i]}); err != nil {
				return err
			}
			if err := add(eventsBucket, fmt.Sprintf("%020d", head), Event{head, id, "published"}); err != nil {
				return err
			}
		}
		in.State = "published"
		in.Version = p.version
		in.Receipts = append([]Receipt(nil), out...)
		if err := add(intentsBucket, in.ID, in); err != nil {
			return err
		}
		batch.CounterBuckets = []string{eventsBucket}
		batch.CounterValues = []uint64{head}
		return apply(tx, batch)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
func apply(tx catalog.Tx, b catalog.Batch) error {
	if bw, ok := tx.(catalog.BatchWriter); ok {
		return bw.WriteBatch(b)
	}
	for i, k := range b.PutKeys {
		if err := tx.Put(b.PutBuckets[i], k, b.PutValues[i]); err != nil {
			return err
		}
	}
	for i, k := range b.CounterBuckets {
		if err := tx.SetCounter(k, b.CounterValues[i]); err != nil {
			return err
		}
	}
	return nil
}

// Cancel fences future publication, including work already outside the writer.
// Collect separately removes the cancelled object after all staging ends.
func (r *Repository) Cancel(ctx context.Context, id string) error {
	end, opErr := r.life.begin()
	if opErr != nil {
		return opErr
	}
	defer end()
	return r.db.Update(ctx, func(tx catalog.Tx) error {
		if err := r.check(tx, true); err != nil {
			return err
		}
		in, err := r.loadIntent(tx, id)
		if err != nil {
			return err
		}
		if len(in.Receipts) > 0 || in.State == "published" {
			return ErrConflict
		}
		if in.State == "cancelled" || in.State == "collected" || in.State == "gc_pending" {
			return nil
		}
		if in.State != "reserved" {
			return ErrInvalid
		}
		in.State = "cancelled"
		return put(tx, intentsBucket, id, in)
	})
}

// Retire checks current eligibility and changes visibility with its event in
// one transaction. The receipt binding remains to prevent identity resurrection.
func (r *Repository) Retire(ctx context.Context, id contract.EvidenceIdentity, eligible Eligible) error {
	end, opErr := r.life.begin()
	if opErr != nil {
		return opErr
	}
	defer end()
	if eligible == nil {
		return ErrInvalid
	}
	if _, err := r.Route(id); err != nil {
		return err
	}
	return r.db.Update(ctx, func(tx catalog.Tx) error {
		if err := r.check(tx, true); err != nil {
			return err
		}
		raw, err := tx.Get(recordsBucket, []byte(id.EvidenceID()))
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
		if b.Fact.Identity != id {
			return ErrInvalid
		}
		if b.Retired {
			return nil
		}
		yes, err := eligible(tx, id)
		if err != nil {
			return err
		}
		if !yes {
			return ErrConflict
		}
		head, err := tx.Counter(eventsBucket)
		if err != nil {
			return err
		}
		if head == math.MaxUint64 {
			return ErrInvalid
		}
		head++
		b.Retired = true
		if err := put(tx, recordsBucket, id.EvidenceID(), b); err != nil {
			return err
		}
		if err := put(tx, eventsBucket, fmt.Sprintf("%020d", head), Event{head, id.EvidenceID(), "retired"}); err != nil {
			return err
		}
		return tx.SetCounter(eventsBucket, head)
	})
}
func (r *Repository) readObject(ctx context.Context, in intent, v objstore.Version) ([]Record, error) {
	if v.Key != objectKey(in) || v.VersionID == "" || v.Size <= 0 || v.Size > MaxPlain+(1<<20) || in.Lease.Partition < 0 || in.Lease.Partition >= len(r.parts) {
		return nil, ErrInvalid
	}
	body, err := r.parts[in.Lease.Partition].Reader.GetRange(ctx, v.Key, v.VersionID, 0, v.Size)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	blob, err := io.ReadAll(io.LimitReader(body, v.Size+1))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(blob)
	if int64(len(blob)) != v.Size || base64.StdEncoding.EncodeToString(sum[:]) != v.Checksum {
		return nil, ErrInvalid
	}
	plain, err := seal.OpenBytes(r.key, aad(in), blob, MaxPlain)
	if err != nil {
		return nil, err
	}
	var records []Record
	if json.Unmarshal(plain, &records) != nil {
		return nil, ErrInvalid
	}
	facts, _, err := r.facts(records, in.Lease.Partition)
	if err != nil || !sameFacts(facts, in.Facts) {
		return nil, ErrInvalid
	}
	return records, nil
}

// Recover reconstructs an interrupted staging result from the exact immutable
// object and reservation. It does not publish or acknowledge anything.
func (r *Repository) Recover(ctx context.Context, id string) (Prepared, error) {
	end, opErr := r.life.begin()
	if opErr != nil {
		return Prepared{}, opErr
	}
	defer end()
	token, untrack := r.life.token()
	defer untrack()
	var in intent
	err := r.db.Update(ctx, func(tx catalog.Tx) error {
		if err := r.check(tx, true); err != nil {
			return err
		}
		var err error
		in, err = r.lockedIntent(tx, id)
		if err != nil {
			return err
		}
		if in.State != "reserved" && in.State != "published" {
			return ErrConflict
		}
		if in.State == "reserved" {
			live, _, err := r.pinState(tx, id)
			if err != nil {
				return err
			}
			if live {
				return ErrBusy
			}
		}
		return r.putPin(tx, id, token, "read")
	})
	if err != nil {
		return Prepared{}, err
	}
	defer r.releasePin(ctx, id, token)
	if in.State == "cancelled" {
		return Prepared{}, ErrConflict
	}
	if in.Lease.Partition < 0 || in.Lease.Partition >= len(r.parts) {
		return Prepared{}, ErrInvalid
	}
	v := in.Version
	if in.State == "reserved" {
		v, err = r.parts[in.Lease.Partition].Reader.Head(ctx, objectKey(in), "")
		if err != nil {
			return Prepared{}, err
		}
	}
	if _, err := r.readObject(ctx, in, v); err != nil {
		return Prepared{}, err
	}
	return Prepared{in, v}, nil
}
func (r *Repository) Read(ctx context.Context, id contract.EvidenceIdentity) (Record, Receipt, error) {
	end, opErr := r.life.begin()
	if opErr != nil {
		return Record{}, Receipt{}, opErr
	}
	defer end()
	if _, err := r.Route(id); err != nil {
		return Record{}, Receipt{}, err
	}
	token, untrack := r.life.token()
	defer untrack()
	var b binding
	var in intent
	err := r.db.Update(ctx, func(tx catalog.Tx) error {
		if err := r.check(tx, true); err != nil {
			return err
		}
		raw, err := tx.Get(recordsBucket, []byte(id.EvidenceID()))
		if err != nil {
			return err
		}
		if raw == nil {
			return ErrUnavailable
		}
		b, err = r.checkedBinding(tx, id.EvidenceID(), raw, map[string]intent{})
		if err != nil {
			return err
		}
		if b.Fact.Identity != id || b.Receipt.EvidenceID != id.EvidenceID() {
			return ErrInvalid
		}
		if b.Retired {
			return ErrRetired
		}
		in, err = r.lockedIntent(tx, b.IntentID)
		if err != nil {
			return err
		}
		if in.State != "published" {
			return ErrInvalid
		}
		return r.putPin(tx, in.ID, token, "read")
	})
	if err != nil {
		return Record{}, Receipt{}, err
	}
	defer r.releasePin(ctx, in.ID, token)
	records, err := r.readObject(ctx, in, in.Version)
	if err != nil {
		return Record{}, Receipt{}, err
	}
	if b.Index < 0 || b.Index >= len(records) || records[b.Index].Identity != id || r.fingerprint(records[b.Index]) != b.Fact.Fingerprint {
		return Record{}, Receipt{}, ErrInvalid
	}
	return records[b.Index], b.Receipt, nil
}

// Reincarnate models the history fence after a consistent restore. It is not a
// backup operation: it drains this local scope before changing history. Actual
// rollback still requires verifying every restored version; remote deletion
// quiescence or isolated copies remain separate provider obligations.
func (r *Repository) Reincarnate(ctx context.Context) (*Repository, error) {
	end, err := r.life.quiesce(ctx)
	if err != nil {
		return nil, err
	}
	defer end()
	history := contract.NewEpoch()
	err = r.db.Update(ctx, func(tx catalog.Tx) error {
		if err := r.check(tx, true); err != nil {
			return err
		}
		return put(tx, rootBucket, "root", root{2, len(r.parts), r.installation, history, r.key.ID(), r.life.id})
	})
	if err != nil {
		return nil, err
	}
	next := *r
	next.history = history
	return &next, nil
}
