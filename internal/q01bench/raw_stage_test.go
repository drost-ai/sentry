package q01bench

import (
	"encoding/json"
	"errors"
	"os"
	"sync"

	"github.com/drost-ai/sentry/internal/api"
)

type rawStageRecorder struct {
	mu      sync.Mutex
	file    *os.File
	events  int
	failure error
}

func (r *rawStageRecorder) record(span api.RawReadSpan) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failure != nil {
		return
	}
	if r.events >= 100000 {
		r.failure = errors.New("raw-read stage trace exceeds100000 event bound")
		return
	}
	if err := json.NewEncoder(r.file).Encode(span); err != nil {
		r.failure = err
		return
	}
	r.events++
}
func (r *rawStageRecorder) err() error { r.mu.Lock(); defer r.mu.Unlock(); return r.failure }
func (r *rawStageRecorder) close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failure = errors.Join(r.failure, r.file.Sync(), r.file.Close())
	return r.failure
}
