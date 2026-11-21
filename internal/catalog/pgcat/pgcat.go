// Package pgcat is the PostgreSQL catalog backend
// (docs/e03-custody-contract.md section 5.2).
//
// The catalog lives in one schema per installation:
//   - catalog_entries(bucket, key, value): the same byte-ordered keys and
//     sealed or JSON values the bbolt backend stores;
//   - catalog_counters(bucket, value);
//   - catalog_owner: the single owner row with its generation;
//   - schema_migrations: applied versions with their checksums.
//
// Read-write transactions run SERIALIZABLE and are retried as a whole after
// a serialization failure or deadlock. Within one platform process they are
// also serialized by default. An explicit development option permits three
// functional lanes; conflicting attempts retry under an exclusive gate.
// Read transactions run REPEATABLE READ READ ONLY on one snapshot.
//
// Durability: a successful commit is reported as locally durable (producer
// receipts retire spool copies on it), so commits wait for the server's WAL
// flush. Every connection's synchronous_commit=off, whether it comes from
// the DSN, the role or the database, is replaced by on when the connection
// opens; every read-write transaction reads the setting with its owner
// check and refuses to commit while it is off; and Open refuses a server
// running with fsync or full_page_writes off.
//
// Ownership: Open takes the installation's session advisory lock on a
// dedicated connection and increments the owner generation. Every
// read-write transaction reads the owner row FOR SHARE and refuses to
// commit if the generation changed, so a process that lost ownership can
// never commit after another one took over.
package pgcat

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"math/big"
	"net"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
)

// Options configure Open.
type Options struct {
	// DSN of the runtime role. It is read from an owner-only secret file
	// by the caller and never logged.
	DSN string
	// Schema holding the installation's catalog (created by Migrate).
	Schema string
	// Owner names this process in the owner row (for operators).
	Owner string
	// AllowInsecureLocal permits a connection without verified TLS when
	// the server is reached over a Unix socket or loopback address. A
	// remote server always needs sslmode=verify-full.
	AllowInsecureLocal bool
	// MaxConns bounds the pool (default 8).
	MaxConns int32
	// ExperimentalWriterLanes is 0/1 (serialized) or 3 (one writer per lane).
	ExperimentalWriterLanes int
	// ExperimentalIngestPriority keeps one writer, preferring ingest at a
	// bounded 2:1 grant ratio while ordinary work is queued. Default is FIFO.
	ExperimentalIngestPriority bool
	// MaterializedBackupScan enables the full flat-namespace backup reader
	// on a connection with an independently bounded PostgreSQL scratch cap.
	MaterializedBackupScan bool
	Log                    *slog.Logger
}

// Backend is an open PostgreSQL catalog.
type Backend struct {
	readScopes             catalog.GroupReadScopes
	pool                   *pgxpool.Pool
	lockConn               *pgx.Conn
	schema                 string
	quoted                 string
	generation             int64
	version                string
	location               string
	writerLanes            int
	writerSlots            [catalog.LaneCount]chan struct{}
	ingestPriority         bool
	materializedBackupScan bool
	admission              singleAdmission
	// A failed concurrent attempt retries exclusively. A waiting exclusive
	// writer prevents newer concurrent attempts from starving the retry.
	retryGate                sync.RWMutex
	laneStats                [catalog.LaneCount]laneCounters
	activeWrites, peakWrites atomic.Int64
	fenced                   atomic.Bool
	leaseLost                atomic.Bool
	closeOnce                sync.Once
	connConfig               *pgx.ConnConfig
	stop                     chan struct{}
	stopped                  chan struct{}
	log                      *slog.Logger
	retries                  atomic.Int64
}

var schemaRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// ValidSchema reports whether name is an acceptable catalog schema name.
func ValidSchema(name string) bool { return schemaRE.MatchString(name) }

func quoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

// lockKey is the advisory lock key of an installation's schema.
func lockKey(schema string) int64 {
	h := fnv.New64a()
	h.Write([]byte("drost.sentry.catalog-owner:" + schema))
	return int64(h.Sum64())
}

// parseConfig parses a DSN and enforces the transport rule: verified TLS
// (sslmode=verify-full) with no plaintext fallback, unless the server is
// local (Unix socket or loopback) and insecure local connections are
// allowed.
func parseConfig(dsn string, allowLocal bool) (*pgxpool.Config, string, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, "", errors.New("postgresql catalog: the connection string could not be parsed (its value is not shown)")
	}
	cc := cfg.ConnConfig
	local := strings.HasPrefix(cc.Host, "/") || isLoopback(cc.Host)
	verified := func(c *pgconn.Config) bool {
		return c.TLSConfig != nil && !c.TLSConfig.InsecureSkipVerify && c.TLSConfig.ServerName != ""
	}
	ok := verified(&cc.Config)
	for _, fb := range cc.Fallbacks {
		if fb.TLSConfig == nil || fb.TLSConfig.InsecureSkipVerify {
			ok = false
		}
	}
	if !ok && !(local && allowLocal) {
		return nil, "", fmt.Errorf("postgresql catalog: host %s needs sslmode=verify-full with a CA (sslrootcert); unverified or plaintext connections are allowed only to a local socket or loopback in an explicitly local profile", cc.Host)
	}
	if cc.RuntimeParams == nil {
		cc.RuntimeParams = map[string]string{}
	}
	if cc.RuntimeParams["application_name"] == "" {
		cc.RuntimeParams["application_name"] = "sentry-platform"
	}
	location := fmt.Sprintf("%s:%d/%s", cc.Host, cc.Port, cc.Database)
	return cfg, location, nil
}

// ErrAsyncCommit refuses a commit that would be acknowledged before its WAL
// is flushed.
var ErrAsyncCommit = errors.New("postgresql catalog: synchronous_commit is off on this connection; a commit would be reported durable before it is")

// durableCommit makes conn's commits wait for the WAL flush: an effective
// synchronous_commit of off is replaced by on for the session. The other
// values (local, remote_write, on, remote_apply) all wait for the local
// flush and are kept. It reports whether it replaced the setting.
func durableCommit(ctx context.Context, conn *pgx.Conn) (bool, error) {
	var v string
	if err := conn.QueryRow(ctx, "SHOW synchronous_commit").Scan(&v); err != nil {
		return false, safeError("durability", err)
	}
	if v != "off" {
		return false, nil
	}
	if _, err := conn.Exec(ctx, "SET synchronous_commit TO on"); err != nil {
		return true, safeError("durability", err)
	}
	if err := conn.QueryRow(ctx, "SHOW synchronous_commit").Scan(&v); err != nil {
		return true, safeError("durability", err)
	}
	if v == "off" {
		return true, ErrAsyncCommit
	}
	return true, nil
}

// enforceDurable applies durableCommit to every pooled connection as it
// opens (including after a reconnect), logging once that it overrode a
// configured setting.
func enforceDurable(cfg *pgxpool.Config, log *slog.Logger) {
	var once sync.Once
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		replaced, err := durableCommit(ctx, conn)
		if replaced && log != nil {
			once.Do(func() {
				log.Warn("postgresql catalog: synchronous_commit=off (from the connection string, role or database) is replaced by on; catalog commits are reported durable only after the WAL flush")
			})
		}
		return err
	}
}

// checkServerDurability refuses a server whose commits are not crash-safe
// whatever a session sets.
func checkServerDurability(fsync, fullPageWrites string) error {
	switch {
	case fsync != "on":
		return errors.New("postgresql catalog: the server runs with fsync=off, so a committed transaction can be lost in a crash; the catalog promises durable commits and refuses it (set fsync=on)")
	case fullPageWrites != "on":
		return errors.New("postgresql catalog: the server runs with full_page_writes=off, so a crash can leave torn pages; the catalog promises durable commits and refuses it (set full_page_writes=on)")
	}
	return nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// safeError reports a connection or server error without the DSN or
// password: the SQLSTATE and server message for server errors, the error
// class otherwise.
func safeError(op string, err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return &Error{Op: op, Code: pgErr.Code, Message: pgErr.Message, err: err}
	}
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("postgresql catalog: %s: %w", op, err)
	}
	var netErr net.Error
	if errors.As(err, &netErr) || strings.Contains(err.Error(), "connect") {
		return &Error{Op: op, Message: "connection failed (server unreachable, refused, or authentication failed)", err: err}
	}
	return &Error{Op: op, Message: "database error", err: err}
}

// Error is a catalog error safe to log: it carries the operation, SQLSTATE
// and server message, never connection parameters.
type Error struct {
	Op, Code, Message string
	err               error
}

func (e *Error) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("postgresql catalog: %s: %s (SQLSTATE %s)", e.Op, e.Message, e.Code)
	}
	return fmt.Sprintf("postgresql catalog: %s: %s", e.Op, e.Message)
}

// Unwrap exposes the cause for errors.Is/As (not for printing).
func (e *Error) Unwrap() error { return e.err }

func retryable(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && (pgErr.Code == "40001" || pgErr.Code == "40P01")
}

// Open connects as the runtime role, checks the schema version, takes the
// owner lease and increments the owner generation.
func Open(ctx context.Context, o Options) (*Backend, error) {
	if o.ExperimentalWriterLanes != 0 && o.ExperimentalWriterLanes != 1 && o.ExperimentalWriterLanes != 3 {
		return nil, errors.New("postgresql catalog: experimental_writer_lanes must be 0, 1 or 3")
	}
	if o.ExperimentalWriterLanes == 3 && o.MaxConns > 0 && o.MaxConns < 4 {
		return nil, errors.New("postgresql catalog: three writers require at least four pool connections")
	}
	if o.ExperimentalWriterLanes == 3 && o.ExperimentalIngestPriority {
		return nil, errors.New("postgresql catalog: ingest-priority admission requires one writer")
	}
	if !ValidSchema(o.Schema) {
		return nil, errors.New("postgresql catalog: invalid schema name")
	}
	cfg, location, err := parseConfig(o.DSN, o.AllowInsecureLocal)
	if err != nil {
		return nil, err
	}
	if o.MaxConns > 0 {
		cfg.MaxConns = o.MaxConns
	} else {
		cfg.MaxConns = 8
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	b := &Backend{schema: o.Schema, quoted: quoteIdent(o.Schema), location: location + "/" + o.Schema, stop: make(chan struct{}), stopped: make(chan struct{}), log: o.Log}
	b.writerLanes = 1
	b.ingestPriority = o.ExperimentalIngestPriority
	b.materializedBackupScan = o.MaterializedBackupScan
	if o.ExperimentalWriterLanes == 3 {
		b.writerLanes = 3
	}
	for i := range b.writerSlots {
		b.writerSlots[i] = make(chan struct{}, 1)
	}
	enforceDurable(cfg, o.Log)
	b.pool, err = pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, safeError("connect", err)
	}
	fail := func(err error) (*Backend, error) {
		b.pool.Close()
		if b.lockConn != nil {
			b.lockConn.Close(context.Background())
		}
		return nil, err
	}
	var fsync, fullPageWrites string
	if err := b.pool.QueryRow(ctx, "SELECT current_setting('server_version'), current_setting('fsync'), current_setting('full_page_writes')").Scan(&b.version, &fsync, &fullPageWrites); err != nil {
		return fail(safeError("connect", err))
	}
	if err := checkServerDurability(fsync, fullPageWrites); err != nil {
		return fail(err)
	}
	if err := checkRuntimeRole(ctx, b.pool, o.Schema); err != nil {
		return fail(err)
	}
	if err := checkSchemaVersion(ctx, b.pool, o.Schema); err != nil {
		return fail(err)
	}
	if err := checkNativeRevisionPrivileges(ctx, b.pool, o.Schema); err != nil {
		return fail(err)
	}
	b.connConfig = cfg.ConnConfig
	b.lockConn, err = pgx.ConnectConfig(ctx, cfg.ConnConfig)
	if err != nil {
		return fail(safeError("owner lease", err))
	}
	// The owner generation is committed on this connection.
	if _, err := durableCommit(ctx, b.lockConn); err != nil {
		return fail(err)
	}
	var got bool
	if err := b.lockConn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", lockKey(o.Schema)).Scan(&got); err != nil {
		return fail(safeError("owner lease", err))
	}
	if !got {
		return fail(catalog.ErrLocked)
	}
	owner := o.Owner
	if owner == "" {
		owner = "sentry-platform"
	}
	handoff, err := b.lockConn.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fail(safeError("owner handoff begin", err))
	}
	defer handoff.Rollback(context.Background())
	// Readers acquire this relation lock before their first snapshot-bearing
	// query. Wait them out before publishing a replacement owner generation.
	if _, err := handoff.Exec(ctx, "LOCK TABLE "+b.quoted+".catalog_owner IN ACCESS EXCLUSIVE MODE"); err != nil {
		return fail(safeError("owner reader drain", err))
	}
	if err := handoff.QueryRow(ctx, "UPDATE "+b.quoted+".catalog_owner SET generation = generation + 1, owner = $1, acquired_at = now() WHERE id = 1 RETURNING generation", owner).Scan(&b.generation); err != nil {
		return fail(safeError("owner generation", err))
	}
	if err := handoff.Commit(ctx); err != nil {
		return fail(safeError("owner handoff commit", err))
	}
	go b.watchLease()
	return b, nil
}

// watchLease keeps the owner lease. If its connection is lost (for example
// a database restart), writes stop (ErrLeaseLost) until the lease is taken
// again; if another process took ownership meanwhile (the generation
// moved), this process stays fenced for good.
func (b *Backend) watchLease() {
	defer close(b.stopped)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-b.stop:
			return
		case <-t.C:
		}
		if b.fenced.Load() {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if b.leaseLost.Load() {
			b.reacquire(ctx)
		} else if err := b.lockConn.Ping(ctx); err != nil {
			b.leaseLost.Store(true)
			b.log.Warn("postgresql catalog owner lease connection lost; writes paused until it is re-established", "error", safeError("owner lease", err).Error())
		}
		cancel()
	}
}

func (b *Backend) reacquire(ctx context.Context) {
	b.lockConn.Close(ctx)
	conn, err := pgx.ConnectConfig(ctx, b.connConfig)
	if err != nil {
		return
	}
	if _, err := durableCommit(ctx, conn); err != nil {
		conn.Close(ctx)
		return
	}
	var got bool
	var gen int64
	if conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", lockKey(b.schema)).Scan(&got) != nil || !got {
		conn.Close(ctx)
		return
	}
	if err := conn.QueryRow(ctx, "SELECT generation FROM "+b.quoted+".catalog_owner WHERE id = 1").Scan(&gen); err != nil {
		conn.Close(ctx)
		return
	}
	if gen != b.generation {
		conn.Exec(ctx, "SELECT pg_advisory_unlock($1)", lockKey(b.schema))
		conn.Close(ctx)
		b.fenced.Store(true)
		b.log.Error("postgresql catalog ownership moved to another process; this process is fenced", "generation", b.generation, "current", gen)
		return
	}
	b.lockConn = conn
	b.leaseLost.Store(false)
	b.log.Info("postgresql catalog owner lease re-established", "generation", gen)
}

// ErrLeaseLost means the owner lease connection is down; writes resume
// when it is re-established with an unchanged generation.
var ErrLeaseLost = errors.New("postgresql catalog: owner lease connection lost; writes are paused until it is re-established")

// Generation is this process's owner generation.
func (b *Backend) Generation() int64 { return b.generation }

// Retries counts whole-transaction retries after serialization failures.
func (b *Backend) Retries() int64 { return b.retries.Load() }

// Describe reports the backend without credentials.
func (b *Backend) Describe() catalog.Description {
	isolation := "serializable (whole-transaction retry; writes serialized in process)"
	if b.writerLanes == 3 {
		isolation = "serializable (whole-transaction retry; three experimental writer lanes)"
	} else if b.ingestPriority {
		isolation = "serializable (whole-transaction retry; one writer, experimental bounded ingest-priority admission)"
	}
	return catalog.Description{Kind: "postgresql", Version: b.version, Isolation: isolation, Location: b.location, WriterLanes: b.writerLanes,
		Durability: "WAL flushed before a commit returns (synchronous_commit off is refused or replaced; server fsync and full_page_writes on)"}
}

// Size reports the catalog schema's tables, indexes and TOAST on disk;
// PostgreSQL reuses the space VACUUM frees, so both figures are the same.
func (b *Backend) Size(ctx context.Context) (catalog.Size, error) {
	var n int64
	err := b.pool.QueryRow(ctx, `SELECT coalesce(sum(pg_total_relation_size(c.oid)), 0)::bigint FROM pg_class c
		JOIN pg_namespace ns ON ns.oid = c.relnamespace WHERE ns.nspname = $1 AND c.relkind IN ('r', 'm')`, b.schema).Scan(&n)
	return catalog.Size{Bytes: n, InUse: n}, err
}

// Close releases the owner lease and the pool. It is idempotent.
func (b *Backend) Close() error {
	first := false
	b.closeOnce.Do(func() { first = true })
	if !first {
		return nil
	}
	close(b.stop)
	<-b.stopped
	if b.lockConn != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		b.lockConn.Exec(ctx, "SELECT pg_advisory_unlock($1)", lockKey(b.schema))
		b.lockConn.Close(ctx)
		cancel()
	}
	b.pool.Close()
	return nil
}

const maxAttempts = 12

func backoff(attempt int) time.Duration {
	limit := int64(2*time.Millisecond) << min(attempt, 7)
	if limit > int64(200*time.Millisecond) {
		limit = int64(200 * time.Millisecond)
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(limit))
	return time.Duration(n.Int64()) + time.Millisecond
}

// Update runs fn in a SERIALIZABLE transaction, retrying the whole
// transaction after a serialization failure or deadlock.
func (b *Backend) Update(ctx context.Context, fn func(catalog.Tx) error) (result error) {
	var releaseScope func()
	var scopeErr error
	ctx, releaseScope, scopeErr = b.readScopes.Enter(ctx)
	if scopeErr != nil {
		return scopeErr
	}
	defer releaseScope()

	queued := time.Now()
	diag, class := writerdiag.Enabled(), ""
	var waited time.Time
	if diag {
		class, waited = writerdiag.ClassOf(ctx), time.Now()
	}
	lane := catalog.LaneOf(ctx)
	if !lane.Valid() {
		return errors.New("postgresql catalog: invalid writer lane")
	}
	requestedLane := lane
	if b.writerLanes == 1 || lane == catalog.LaneInteractive {
		// Interactive work shares the control writer; only admission
		// order distinguishes it.
		lane = catalog.LaneControl
	}
	if b.writerLanes != 1 {
		// Bound queueing, retries and database waits in this experimental mode.
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Minute)
		defer cancel()
	}
	if b.ingestPriority {
		class := admitOrdinary
		switch requestedLane {
		case catalog.LaneIngest:
			class = admitIngest
		case catalog.LaneInteractive:
			class = admitInteractive
		}
		release, err := b.admission.acquireClass(ctx, class)
		if err != nil {
			return err
		}
		defer release()
	} else {
		select {
		case b.writerSlots[lane] <- struct{}{}:
			defer func() { <-b.writerSlots[lane] }()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	counters := &b.laneStats[lane]
	held := time.Now()
	counters.transactions.Add(1)
	counters.waitNanos.Add(int64(held.Sub(queued)))
	defer func() { counters.finish(held, result) }()
	if diag {
		held := time.Now()
		writerdiag.Record(class, writerdiag.PhaseMutexWait, held.Sub(waited))
		writerdiag.Count(class, writerdiag.CountTransactions, 1)
		defer func() { writerdiag.Record(class, writerdiag.PhaseHeld, time.Since(held)) }()
	}
	for attempt := 0; ; attempt++ {
		if b.fenced.Load() {
			return catalog.ErrFenced
		}
		if b.leaseLost.Load() {
			return ErrLeaseLost
		}
		counters.attempts.Add(1)
		var err error
		if b.writerLanes == 3 {
			var gateStart time.Time
			if diag {
				gateStart = time.Now()
			}
			if attempt == 0 {
				b.retryGate.RLock()
				if diag {
					writerdiag.Record(class, writerdiag.PhaseRetryGate, time.Since(gateStart))
				}
				err = b.attempt(ctx, fn)
				b.retryGate.RUnlock()
			} else {
				b.retryGate.Lock()
				if diag {
					writerdiag.Record(class, writerdiag.PhaseRetryGate, time.Since(gateStart))
				}
				err = b.attempt(ctx, fn)
				b.retryGate.Unlock()
			}
		} else {
			err = b.attempt(ctx, fn)
		}
		if diag {
			writerdiag.Count(class, writerdiag.CountAttempts, 1)
			if err != nil {
				writerdiag.Count(class, writerdiag.CountFailed, 1)
			}
		}
		if err == nil || !retryable(err) || attempt+1 >= maxAttempts {
			return err
		}
		b.retries.Add(1)
		counters.retries.Add(1)
		var slept time.Time
		if diag {
			writerdiag.Count(class, writerdiag.CountRetries, 1)
			slept = time.Now()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff(attempt)):
		}
		if diag {
			writerdiag.Record(class, writerdiag.PhaseBackoff, time.Since(slept))
		}
	}
}

func (b *Backend) attempt(ctx context.Context, fn func(catalog.Tx) error) error {
	done := b.enterAttempt()
	defer done()
	if err := ctx.Err(); err != nil {
		return err
	}
	// mark records the time since the previous mark under phase, while
	// the diagnostics are on.
	diag, class, last := writerdiag.Enabled(), "", time.Time{}
	if diag {
		class, last = writerdiag.ClassOf(ctx), time.Now()
	}
	mark := func(phase string) {
		if diag {
			now := time.Now()
			writerdiag.Record(class, phase, now.Sub(last))
			last = now
		}
	}
	tx, err := b.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable, AccessMode: pgx.ReadWrite})
	if err != nil {
		return safeError("begin", err)
	}
	defer tx.Rollback(context.Background())
	mark(writerdiag.PhaseBegin)
	var gen int64
	var commit string
	if err := tx.QueryRow(ctx, "SELECT generation, current_setting('synchronous_commit') FROM "+b.quoted+".catalog_owner WHERE id = 1 FOR SHARE").Scan(&gen, &commit); err != nil {
		if retryable(err) {
			return err
		}
		return safeError("owner check", err)
	}
	if gen != b.generation {
		b.fenced.Store(true)
		return catalog.ErrFenced
	}
	if commit == "off" {
		return ErrAsyncCommit
	}
	mark(writerdiag.PhaseOwner)
	t := &ptx{ctx: ctx, tx: tx, b: b, writable: true}
	err = fn(t)
	mark(writerdiag.PhaseCallback)
	if err != nil {
		if retryable(err) || errors.Is(err, catalog.ErrFenced) {
			return err
		}
		var e *Error
		if errors.As(err, &e) && retryable(e.err) {
			return e.err
		}
		return err
	}
	if t.err != nil {
		return t.err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	defer mark(writerdiag.PhaseCommit)
	if err := tx.Commit(ctx); err != nil {
		if retryable(err) {
			return err
		}
		return safeError("commit", err)
	}
	return nil
}

// View runs fn in a REPEATABLE READ READ ONLY transaction.
func (b *Backend) View(ctx context.Context, fn func(catalog.Tx) error) error {
	var releaseScope func()
	var scopeErr error
	ctx, releaseScope, scopeErr = b.readScopes.Enter(ctx)
	if scopeErr != nil {
		return scopeErr
	}
	defer releaseScope()

	if err := ctx.Err(); err != nil {
		return err
	}
	tx, err := b.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return safeError("begin", err)
	}
	defer tx.Rollback(context.Background())
	// LOCK is a utility command and does not establish the RR snapshot. If
	// it waits behind a handoff, the first SELECT must see the new generation.
	if _, err := tx.Exec(ctx, "LOCK TABLE "+b.quoted+".catalog_owner IN ACCESS SHARE MODE"); err != nil {
		return safeError("reader owner lock", err)
	}
	var generation int64
	if err := tx.QueryRow(ctx, "SELECT generation FROM "+b.quoted+".catalog_owner WHERE id=1").Scan(&generation); err != nil {
		return safeError("reader owner check", err)
	}
	if generation != b.generation {
		b.fenced.Store(true)
		return catalog.ErrFenced
	}
	t := &ptx{ctx: ctx, tx: tx, b: b}
	if err := fn(t); err != nil {
		return err
	}
	return t.err
}

type ptx struct {
	groupSnapshot       []catalog.GroupState
	groupSnapshotLoaded bool
	groupWork           catalog.GroupWork
	ctx                 context.Context
	tx                  pgx.Tx
	b                   *Backend
	writable            bool
	err                 error
}

func (t *ptx) Writable() bool { return t.writable }

// Buckets lists the buckets holding entries or counters.
func (t *ptx) Buckets() ([]string, error) {
	rows, err := t.tx.Query(t.ctx, "SELECT bucket FROM "+t.b.quoted+".catalog_entries GROUP BY bucket UNION SELECT bucket FROM "+t.b.quoted+".catalog_counters WHERE value <> 0")
	if err != nil {
		return nil, t.failed("list", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var b string
		if err := rows.Scan(&b); err != nil {
			return nil, t.failed("list", err)
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, t.failed("list", err)
	}
	extra, err := catalog.ExportGroupBuckets(t)
	if err != nil {
		return nil, err
	}
	out = append(out, extra...)
	return out, nil
}

// Truncate empties the catalog (an aborted restore or migration into it).
func (b *Backend) Truncate(ctx context.Context) error {
	return b.Update(ctx, func(tx catalog.Tx) error {
		t := tx.(*ptx)
		groups, err := t.Groups(true)
		if err != nil {
			return err
		}
		for _, g := range groups {
			if err := t.RetireGroup(g.ID); err != nil {
				return err
			}
			if err := t.PhysicalDropGroup(g.ID); err != nil {
				return err
			}
		}
		if _, err := t.tx.Exec(t.ctx, "DELETE FROM "+b.quoted+".catalog_entries"); err != nil {
			return t.failed("truncate", err)
		}
		if _, err := t.tx.Exec(t.ctx, "DELETE FROM "+b.quoted+".catalog_counters"); err != nil {
			return t.failed("truncate", err)
		}
		return nil
	})
}

func (t *ptx) failed(op string, err error) error {
	if retryable(err) {
		// Surface the raw serialization error so Update retries.
		if t.err == nil {
			t.err = err
		}
		return err
	}
	e := safeError(op, err)
	if t.err == nil {
		t.err = e
	}
	return e
}

func (t *ptx) Get(bucket string, key []byte) ([]byte, error) {
	if t.writable {
		defer writerdiag.BeginBucketRead(writerdiag.ClassOf(t.ctx), bucket, "point", 1)()
	}

	if v, handled, err := catalog.ExportGroupGet(t, bucket, key); handled {
		return v, err
	}
	var v []byte
	err := t.tx.QueryRow(t.ctx, "SELECT value FROM "+t.b.quoted+".catalog_entries WHERE bucket = $1 AND key = $2", bucket, key).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, t.failed("get", err)
	}
	if v == nil {
		v = []byte{}
	}
	return v, nil
}

// GetForShare pins the row through commit, so a successful takeover
// cannot return while a previously checked writer can still commit.
func (t *ptx) GetForShare(bucket string, key []byte) ([]byte, error) {
	if t.writable {
		defer writerdiag.BeginBucketRead(writerdiag.ClassOf(t.ctx), bucket, "share", 1)()
	}

	if !t.writable {
		return nil, catalog.ErrReadOnly
	}
	if bucket == catalog.GroupRegistryBucket {
		var id string
		err := t.tx.QueryRow(t.ctx, "SELECT group_id FROM "+t.b.quoted+".catalog_groups WHERE group_id=$1 FOR SHARE", string(key)).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, t.failed("group share", err)
		}
		return t.Get(bucket, key)
	}
	if id, b, ok := catalog.ParseGroupBucket(bucket); ok {
		state, err := t.liveGroup(id)
		if errors.Is(err, catalog.ErrGroupMissing) || errors.Is(err, catalog.ErrGroupRetired) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		var v []byte
		err = t.tx.QueryRow(t.ctx, "SELECT e.value FROM "+t.b.quoted+".catalog_groups g JOIN "+t.b.quoted+".catalog_group_entries e ON e.slot=g.slot WHERE g.group_id=$1 AND NOT g.retired AND e.bucket=$2 AND e.key=$3"+groupSlotPruning([]int32{int32(state.Slot)})+" FOR SHARE OF g,e", id, b, key).Scan(&v)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, t.failed("group share", err)
		}
		return v, nil
	}
	var v []byte
	err := t.tx.QueryRow(t.ctx, "SELECT value FROM "+t.b.quoted+".catalog_entries WHERE bucket=$1 AND key=$2 FOR SHARE", bucket, key).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, t.failed("get for share", err)
	}
	if v == nil {
		v = []byte{}
	}
	return v, nil
}

// GetMany reads the given keys of bucket in one round trip.
func (t *ptx) GetMany(bucket string, keys [][]byte) (map[string][]byte, error) {
	if t.writable {
		defer writerdiag.BeginBucketRead(writerdiag.ClassOf(t.ctx), bucket, "batch", len(keys))()
	}

	if bucket == catalog.GroupRegistryBucket {
		out := map[string][]byte{}
		for _, k := range keys {
			v, err := t.Get(bucket, k)
			if err != nil {
				return nil, err
			}
			if v != nil {
				out[string(k)] = v
			}
		}
		return out, nil
	}
	if id, b, ok := catalog.ParseGroupBucket(bucket); ok {
		out := map[string][]byte{}
		for _, k := range keys {
			v, err := t.GetGroup(id, b, k)
			if err != nil {
				return nil, err
			}
			if v != nil {
				out[string(k)] = v
			}
		}
		return out, nil
	}

	out := make(map[string][]byte, len(keys))
	if len(keys) == 0 {
		return out, nil
	}
	rows, err := t.tx.Query(t.ctx, "SELECT key, value FROM "+t.b.quoted+".catalog_entries WHERE bucket = $1 AND key = ANY($2::bytea[])", bucket, keys)
	if err != nil {
		return nil, t.failed("get many", err)
	}
	defer rows.Close()
	for rows.Next() {
		var k, v []byte
		if err := rows.Scan(&k, &v); err != nil {
			return nil, t.failed("get many", err)
		}
		if v == nil {
			v = []byte{}
		}
		out[string(k)] = v
	}
	if err := rows.Err(); err != nil {
		return nil, t.failed("get many", err)
	}
	return out, nil
}

func (t *ptx) Put(bucket string, key, value []byte) error {
	if handled, err := catalog.ExportGroupPut(t, bucket, key, value); handled {
		return err
	}
	if !t.writable {
		return catalog.ErrReadOnly
	}
	if value == nil {
		value = []byte{}
	}
	_, err := t.tx.Exec(t.ctx, "INSERT INTO "+t.b.quoted+".catalog_entries (bucket, key, value) VALUES ($1, $2, $3) ON CONFLICT (bucket, key) DO UPDATE SET value = excluded.value", bucket, key, value)
	if err != nil {
		return t.failed("put", err)
	}
	return nil
}

func (t *ptx) Delete(bucket string, key []byte) error {
	if handled, err := catalog.ExportGroupDelete(t, bucket, key); handled {
		return err
	}
	if !t.writable {
		return catalog.ErrReadOnly
	}
	if _, err := t.tx.Exec(t.ctx, "DELETE FROM "+t.b.quoted+".catalog_entries WHERE bucket = $1 AND key = $2", bucket, key); err != nil {
		return t.failed("delete", err)
	}
	return nil
}

// WriteBatch applies many writes in three statements (catalog.BatchWriter).
func (t *ptx) WriteBatch(w catalog.Batch) error {
	if !t.writable {
		return catalog.ErrReadOnly
	}
	if len(w.PutBuckets) != len(w.PutKeys) || len(w.PutKeys) != len(w.PutValues) || len(w.DeleteBuckets) != len(w.DeleteKeys) || len(w.CounterBuckets) != len(w.CounterValues) {
		return errors.New("invalid catalog batch")
	}
	flat := catalog.Batch{}
	for i, b := range w.CounterBuckets {
		_, _, alias := catalog.ParseGroupBucket(b)
		if b == catalog.GroupRegistryBucket || alias {
			if w.CounterValues[i] != 0 {
				return errors.New("group export has no counters")
			}
			continue
		}
		flat.CounterBuckets = append(flat.CounterBuckets, b)
		flat.CounterValues = append(flat.CounterValues, w.CounterValues[i])
	}
	for i, b := range w.PutBuckets {
		handled, err := catalog.ExportGroupPut(t, b, w.PutKeys[i], w.PutValues[i])
		if err != nil {
			return err
		}
		if !handled {
			flat.PutBuckets = append(flat.PutBuckets, b)
			flat.PutKeys = append(flat.PutKeys, w.PutKeys[i])
			flat.PutValues = append(flat.PutValues, w.PutValues[i])
		}
	}
	for i, b := range w.DeleteBuckets {
		handled, err := catalog.ExportGroupDelete(t, b, w.DeleteKeys[i])
		if err != nil {
			return err
		}
		if !handled {
			flat.DeleteBuckets = append(flat.DeleteBuckets, b)
			flat.DeleteKeys = append(flat.DeleteKeys, w.DeleteKeys[i])
		}
	}
	w = flat
	diag, class, last := writerdiag.Enabled(), "", time.Time{}
	if diag {
		class, last = writerdiag.ClassOf(t.ctx), time.Now()
	}
	mark := func(phase string) {
		if diag {
			now := time.Now()
			writerdiag.Record(class, phase, now.Sub(last))
			last = now
		}
	}
	if len(w.PutBuckets) > 0 {
		if _, err := t.tx.Exec(t.ctx, "INSERT INTO "+t.b.quoted+".catalog_entries (bucket, key, value) SELECT * FROM unnest($1::text[], $2::bytea[], $3::bytea[]) ON CONFLICT (bucket, key) DO UPDATE SET value = excluded.value",
			w.PutBuckets, w.PutKeys, w.PutValues); err != nil {
			return t.failed("write", err)
		}
		mark(writerdiag.PhaseWritePut)
	}
	if len(w.DeleteBuckets) > 0 {
		if _, err := t.tx.Exec(t.ctx, "DELETE FROM "+t.b.quoted+".catalog_entries e USING unnest($1::text[], $2::bytea[]) AS d(bucket, key) WHERE e.bucket = d.bucket AND e.key = d.key",
			w.DeleteBuckets, w.DeleteKeys); err != nil {
			return t.failed("write", err)
		}
		mark(writerdiag.PhaseWriteDelete)
	}
	if len(w.CounterBuckets) > 0 {
		vals := make([]int64, len(w.CounterValues))
		for i, v := range w.CounterValues {
			vals[i] = int64(v)
		}
		if _, err := t.tx.Exec(t.ctx, "INSERT INTO "+t.b.quoted+".catalog_counters (bucket, value) SELECT * FROM unnest($1::text[], $2::bigint[]) ON CONFLICT (bucket) DO UPDATE SET value = excluded.value",
			w.CounterBuckets, vals); err != nil {
			return t.failed("write", err)
		}
		mark(writerdiag.PhaseWriteCounter)
	}
	return nil
}

// Scan pages through the range so the callback can issue other queries on
// the same transaction; each page holds at most scanPageRows rows and
// stops early after scanPageBytes of values.
const (
	scanPageRows  = 256
	scanPageBytes = 8 << 20
)

func (t *ptx) Scan(bucket string, o catalog.ScanOptions, fn func(k, v []byte) error) error {
	if handled, err := catalog.ExportGroupScan(t, bucket, o, fn); handled {
		return err
	}
	end := catalog.PrefixEnd(o.Prefix)
	pageRows := scanPageRows
	if o.PageRows > 0 {
		pageRows = min(pageRows, o.PageRows)
	}
	// cursor is the moving bound: the lower bound of an ascending scan,
	// the upper bound of a descending one.
	var cursor []byte
	exclusive := false
	if !o.Reverse {
		if o.Start != nil && string(o.Start) >= string(o.Prefix) {
			cursor, exclusive = o.Start, o.Exclusive
		} else if len(o.Prefix) > 0 {
			cursor = o.Prefix
		}
	} else {
		switch {
		case o.Start != nil && (end == nil || string(o.Start) < string(end)):
			cursor, exclusive = o.Start, o.Exclusive
		case end != nil:
			cursor, exclusive = end, true
		}
	}
	type row struct{ k, v []byte }
	for {
		var q strings.Builder
		args := []any{bucket}
		q.WriteString("SELECT key, value FROM " + t.b.quoted + ".catalog_entries WHERE bucket = $1")
		add := func(cond string, v []byte) {
			args = append(args, v)
			fmt.Fprintf(&q, " AND key %s $%d", cond, len(args))
		}
		if !o.Reverse {
			if cursor != nil {
				if exclusive {
					add(">", cursor)
				} else {
					add(">=", cursor)
				}
			}
			if end != nil {
				args = append(args, end)
				fmt.Fprintf(&q, " AND key < $%d", len(args))
			}
			q.WriteString(" ORDER BY key")
		} else {
			if cursor != nil {
				if exclusive {
					add("<", cursor)
				} else {
					add("<=", cursor)
				}
			}
			if len(o.Prefix) > 0 {
				add(">=", o.Prefix)
			}
			q.WriteString(" ORDER BY key DESC")
		}
		fmt.Fprintf(&q, " LIMIT %d", pageRows)
		rows, err := t.tx.Query(t.ctx, q.String(), args...)
		if err != nil {
			return t.failed("scan", err)
		}
		var page []row
		size := 0
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.k, &r.v); err != nil {
				rows.Close()
				return t.failed("scan", err)
			}
			if r.v == nil {
				r.v = []byte{}
			}
			page = append(page, r)
			if size += len(r.v); size >= scanPageBytes {
				break
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return t.failed("scan", err)
		}
		for _, r := range page {
			if err := fn(r.k, r.v); err != nil {
				if errors.Is(err, catalog.ErrStop) {
					return nil
				}
				return err
			}
		}
		if len(page) == 0 || (len(page) < pageRows && size < scanPageBytes) {
			return nil
		}
		cursor, exclusive = page[len(page)-1].k, true
	}
}

func (t *ptx) Counter(bucket string) (uint64, error) {
	if bucket == catalog.GroupRegistryBucket {
		return 0, nil
	}
	if _, _, ok := catalog.ParseGroupBucket(bucket); ok {
		return 0, nil
	}
	var v int64
	err := t.tx.QueryRow(t.ctx, "SELECT "+t.b.quoted+".counter_value($1)", bucket).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, t.failed("counter", err)
	}
	return uint64(v), nil
}

func (t *ptx) SetCounter(bucket string, value uint64) error {
	if !t.writable {
		return catalog.ErrReadOnly
	}
	if bucket == catalog.GroupRegistryBucket {
		if value != 0 {
			return errors.New("group export has no counters")
		}
		return nil
	}
	if _, _, ok := catalog.ParseGroupBucket(bucket); ok {
		if value != 0 {
			return errors.New("group export has no counters")
		}
		return nil
	}
	_, err := t.tx.Exec(t.ctx, "INSERT INTO "+t.b.quoted+".catalog_counters (bucket, value) VALUES ($1, $2) ON CONFLICT (bucket) DO UPDATE SET value = excluded.value", bucket, int64(value))
	if err != nil {
		return t.failed("counter", err)
	}
	return nil
}

func (b *Backend) InstallGroupReadScope(factory func(context.Context) (context.Context, func(), error)) error {
	return b.readScopes.Install(factory)
}
