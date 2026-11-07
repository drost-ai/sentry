package pgcat

import (
	"context"
	"sync"
)

// singleAdmission changes queue order only. One holder still owns every write
// attempt, retry and commit. Each class is FIFO. While ordinary work waits, at
// most two ingest grants precede the next ordinary grant; no work is dropped.
type singleAdmission struct {
	mu             sync.Mutex
	busy           bool
	highRun        int
	high, ordinary []*admissionWaiter
}

type admissionWaiter struct {
	ready   chan struct{}
	granted bool
}

func (q *singleAdmission) acquire(ctx context.Context, high bool) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	w := &admissionWaiter{ready: make(chan struct{})}
	q.mu.Lock()
	if !q.busy {
		q.busy = true
		if high {
			q.highRun = min(q.highRun+1, 2)
		} else {
			q.highRun = 0
		}
		w.granted = true
		close(w.ready)
	} else if high {
		q.high = append(q.high, w)
	} else {
		q.ordinary = append(q.ordinary, w)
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
			queue := &q.ordinary
			if high {
				queue = &q.high
			}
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
