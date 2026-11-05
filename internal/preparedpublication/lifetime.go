package preparedpublication

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/durable"
	"github.com/drost-ai/sentry/internal/store"
)

var ErrBusy = errors.New("publication storage scope is busy or quiescing")
var ErrClosed = errors.New("publication storage scope is closed")

// Lifetime exclusively owns one local storage scope across cooperating
// processes. All repository handles for that scope share this object. Close
// drains admitted operations before releasing the filesystem reservation.
// External-provider cancellation/quiescence is NOT supplied by this lock.
type Lifetime struct {
	mu                         sync.Mutex
	changed                    chan struct{}
	active                     int
	exclusive, closing, closed bool
	closeErr                   error
	pins                       map[string]bool
	path, id, session          string
	reservation                *store.DirectoryReservation
}
type lifetimeIdentity struct{ Format, ID string }

func OpenLifetime(path string) (*Lifetime, error) {
	reservation, err := store.ReserveStateDirectory(path)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Lifetime, error) { reservation.Close(); return nil, err }
	abs, err := filepath.Abs(path)
	if err != nil {
		return fail(err)
	}
	abs, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return fail(err)
	}
	name := filepath.Join(abs, "publication-scope.json")
	raw, err := os.ReadFile(name)
	var identity lifetimeIdentity
	if errors.Is(err, os.ErrNotExist) {
		identity = lifetimeIdentity{"drost.sentry.prototype-publication-scope.v1", contract.NewEpoch()}
		raw, _ = json.Marshal(identity)
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fail(err)
		}
		_, werr := f.Write(raw)
		err = errors.Join(werr, f.Sync(), f.Close(), durable.SyncDirs([]string{abs}))
		if err != nil {
			return fail(err)
		}
	} else if err != nil {
		return fail(err)
	} else if json.Unmarshal(raw, &identity) != nil || identity.Format != "drost.sentry.prototype-publication-scope.v1" || !contract.ValidEpoch(identity.ID) {
		return fail(ErrInvalid)
	}
	return &Lifetime{changed: make(chan struct{}), pins: map[string]bool{}, path: abs, id: identity.ID, session: contract.NewEpoch(), reservation: reservation}, nil
}
func (l *Lifetime) signal() { close(l.changed); l.changed = make(chan struct{}) }
func (l *Lifetime) begin() (func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closing || l.closed {
		return nil, ErrClosed
	}
	if l.exclusive {
		return nil, ErrBusy
	}
	l.active++
	var once sync.Once
	return func() { once.Do(func() { l.mu.Lock(); l.active--; l.signal(); l.mu.Unlock() }) }, nil
}
func (l *Lifetime) quiesce(ctx context.Context) (func(), error) {
	l.mu.Lock()
	if l.closing || l.closed {
		l.mu.Unlock()
		return nil, ErrClosed
	}
	if l.exclusive {
		l.mu.Unlock()
		return nil, ErrBusy
	}
	l.exclusive = true
	for l.active > 0 {
		ch := l.changed
		l.mu.Unlock()
		select {
		case <-ctx.Done():
			l.mu.Lock()
			l.exclusive = false
			l.signal()
			l.mu.Unlock()
			return nil, ctx.Err()
		case <-ch:
		}
		l.mu.Lock()
	}
	l.mu.Unlock()
	var once sync.Once
	return func() { once.Do(func() { l.mu.Lock(); l.exclusive = false; l.signal(); l.mu.Unlock() }) }, nil
}
func (l *Lifetime) token() (string, func()) {
	token := contract.NewEpoch()
	l.mu.Lock()
	l.pins[token] = true
	l.mu.Unlock()
	var once sync.Once
	return token, func() { once.Do(func() { l.mu.Lock(); delete(l.pins, token); l.signal(); l.mu.Unlock() }) }
}
func (l *Lifetime) live(session, token string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return session == l.session && l.pins[token]
}
func (l *Lifetime) Close() error {
	l.mu.Lock()
	if l.closing {
		for !l.closed {
			ch := l.changed
			l.mu.Unlock()
			<-ch
			l.mu.Lock()
		}
		err := l.closeErr
		l.mu.Unlock()
		return err
	}
	l.closing = true
	for l.active > 0 || l.exclusive {
		ch := l.changed
		l.mu.Unlock()
		<-ch
		l.mu.Lock()
	}
	l.mu.Unlock()
	err := l.reservation.Close()
	l.mu.Lock()
	l.closeErr = err
	l.closed = true
	l.signal()
	l.mu.Unlock()
	return err
}

// LocalPartition is the only qualified physical-storage adapter in this
// prototype. Its writer/reader/deleter roles share a scope owned by Lifetime.
func (l *Lifetime) LocalPartition(installation string, index int) (Partition, error) {
	end, err := l.begin()
	if err != nil {
		return Partition{}, err
	}
	defer end()
	if !contract.ValidName(installation) || index < 0 || index >= 64 {
		return Partition{}, ErrInvalid
	}
	path := filepath.Join(l.path, fmt.Sprintf("partition-%02d", index))
	w, err := objstore.OpenLocal(path, installation, objstore.RoleWriter)
	if err != nil {
		return Partition{}, err
	}
	rd, err := objstore.OpenLocal(path, installation, objstore.RoleReader)
	if err != nil {
		return Partition{}, err
	}
	d, err := objstore.OpenLocal(path, installation, objstore.RoleDeleter)
	if err != nil {
		return Partition{}, err
	}
	return Partition{Writer: w, Reader: rd, Deleter: d, Scope: l.id}, nil
}
