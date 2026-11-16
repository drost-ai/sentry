package pgcat

import (
	"context"
	"sync"
)

// singleAdmission changes queue order only. One holder still owns every write
// attempt, retry and commit. Each class is FIFO. While ordinary work waits, at
// most two ingest grants precede the next ordinary grant; no work is dropped.
// Interactive work (a write a principal's request is waiting on, such as the
// audit of a raw read) goes first: at most maxInteractiveRun interactive
// grants in a row while other work waits, so a flood of requests cannot
// starve ingest or maintenance.
type singleAdmission struct {
	mu                          sync.Mutex
	busy                        bool
	highRun, interactiveRun     int
	high, ordinary, interactive []*admissionWaiter
}

type admissionClass uint8

const (
	admitOrdinary admissionClass = iota
	admitIngest
	admitInteractive
)

// maxInteractiveRun bounds consecutive interactive grants while other work waits.
const maxInteractiveRun = 4

type admissionWaiter struct {
	ready   chan struct{}
	granted bool
}

func (q *singleAdmission) acquire(ctx context.Context, high bool) (func(), error) {
	if high {
		return q.acquireClass(ctx, admitIngest)
	}
	return q.acquireClass(ctx, admitOrdinary)
}

func (q *singleAdmission) queue(class admissionClass) *[]*admissionWaiter {
	switch class {
	case admitIngest:
		return &q.high
	case admitInteractive:
		return &q.interactive
	}
	return &q.ordinary
}

func (q *singleAdmission) acquireClass(ctx context.Context, class admissionClass) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	w := &admissionWaiter{ready: make(chan struct{})}
	q.mu.Lock()
	if !q.busy {
		q.busy = true
		switch class {
		case admitInteractive:
			q.interactiveRun = min(q.interactiveRun+1, maxInteractiveRun)
		case admitIngest:
			q.highRun, q.interactiveRun = min(q.highRun+1, 2), 0
		default:
			q.highRun, q.interactiveRun = 0, 0
		}
		w.granted = true
		close(w.ready)
	} else {
		queue := q.queue(class)
		*queue = append(*queue, w)
	}
	q.mu.Unlock()
	select {
	case <-w.ready:
		if err := ctx.Err(); err != nil {
			q.release()
			return nil, err
		}
		var once sync.Once
		return func() { once.Do(q.release) }, nil
	case <-ctx.Done():
		q.mu.Lock()
		if w.granted {
			q.nextLocked()
		} else {
			queue := q.queue(class)
			for i, v := range *queue {
				if v == w {
					copy((*queue)[i:], (*queue)[i+1:])
					(*queue)[len(*queue)-1] = nil
					*queue = (*queue)[:len(*queue)-1]
					break
				}
			}
		}
		q.mu.Unlock()
		return nil, ctx.Err()
	}
}

func (q *singleAdmission) release() { q.mu.Lock(); q.nextLocked(); q.mu.Unlock() }
func (q *singleAdmission) nextLocked() {
	var w *admissionWaiter
	others := len(q.high)+len(q.ordinary) > 0
	if len(q.interactive) > 0 && (!others || q.interactiveRun < maxInteractiveRun) {
		w = q.interactive[0]
		q.interactive[0] = nil
		q.interactive = q.interactive[1:]
		q.interactiveRun = min(q.interactiveRun+1, maxInteractiveRun)
		w.granted = true
		close(w.ready)
		return
	}
	q.interactiveRun = 0
	if len(q.high) > 0 && (len(q.ordinary) == 0 || q.highRun < 2) {
		w = q.high[0]
		q.high[0] = nil
		q.high = q.high[1:]
		q.highRun = min(q.highRun+1, 2)
	} else if len(q.ordinary) > 0 {
		w = q.ordinary[0]
		q.ordinary[0] = nil
		q.ordinary = q.ordinary[1:]
		q.highRun = 0
	}
	if w == nil {
		q.busy = false
		q.highRun = 0
		return
	}
	w.granted = true
	close(w.ready)
}
