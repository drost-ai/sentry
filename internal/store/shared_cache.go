package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"

	"github.com/drost-ai/sentry/internal/archive/segment"
)

const maxSharedIndexes = 64

// Only confirmed immutable file/index identities are cached. Record references,
// lifecycle, grants, owners and queue revisions are always read in the caller's
// current catalog transaction.
type sharedIndexCache struct {
	mu      sync.Mutex
	clock   uint64
	entries map[string]*sharedIndex
}
type sharedIndex struct {
	file    *os.File
	segment *segment.Segment
	facts   sharedFileFacts
	users   int
	touched uint64
}

func sameSharedFacts(a, b sharedFileFacts) bool {
	return a.Kind == b.Kind && a.ID == b.ID && a.Target == b.Target && a.Size == b.Size && a.SHA256 == b.SHA256 && a.Members == b.Members && a.CreatedAt.Equal(b.CreatedAt)
}
func (s *Store) acquireSharedIndex(f sharedFileFacts) (*segment.Segment, func(), error) {
	if !contractSharedID(f.ID) || f.Size < 1 || f.Size > maxSharedBytes+(1<<20) || f.Members < 1 || f.Members > maxSharedMembers {
		return nil, nil, ErrIntegrity
	}
	c := &s.sharedIndexes
	c.mu.Lock()
	c.clock++
	if e := c.entries[f.ID]; e != nil {
		if !sameSharedFacts(e.facts, f) {
			c.mu.Unlock()
			return nil, nil, ErrIntegrity
		}
		e.users++
		e.touched = c.clock
		c.mu.Unlock()
		return e.segment, c.release(e, false), nil
	}
	c.mu.Unlock()
	fd, err := syscall.Open(s.blobPath(f.ID), syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: shared file: %v", ErrIntegrity, err)
	}
	file := os.NewFile(uintptr(fd), s.blobPath(f.ID))
	stat, err := file.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Size() != f.Size {
		file.Close()
		return nil, nil, ErrIntegrity
	}
	opened, err := segment.Open(context.Background(), file, f.Size, segment.Expect{SegmentID: f.ID, Installation: s.inst, Target: f.Target, Class: sharedClass(f.Kind)}, s.unwrapSharedKey)
	if err != nil {
		file.Close()
		return nil, nil, fmt.Errorf("%w: shared index: %v", ErrIntegrity, err)
	}
	if len(opened.Entries()) != f.Members || !opened.Header.CreatedAt.Equal(f.CreatedAt) {
		file.Close()
		return nil, nil, ErrIntegrity
	}
	e := &sharedIndex{file: file, segment: opened, facts: f, users: 1}
	c.mu.Lock()
	if current := c.entries[f.ID]; current != nil {
		if !sameSharedFacts(current.facts, f) {
			c.mu.Unlock()
			file.Close()
			return nil, nil, ErrIntegrity
		}
		current.users++
		c.clock++
		current.touched = c.clock
		c.mu.Unlock()
		file.Close()
		return current.segment, c.release(current, false), nil
	}
	if c.entries == nil {
		c.entries = map[string]*sharedIndex{}
	}
	if len(c.entries) == maxSharedIndexes {
		var oldest *sharedIndex
		for _, candidate := range c.entries {
			if candidate.users == 0 && (oldest == nil || candidate.touched < oldest.touched) {
				oldest = candidate
			}
		}
		if oldest == nil {
			c.mu.Unlock()
			return opened, c.release(e, true), nil
		}
		delete(c.entries, oldest.facts.ID)
		oldest.file.Close()
	}
	c.clock++
	e.touched = c.clock
	c.entries[f.ID] = e
	c.mu.Unlock()
	return opened, c.release(e, false), nil
}
func (c *sharedIndexCache) release(e *sharedIndex, temporary bool) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			if temporary {
				e.file.Close()
				return
			}
			c.mu.Lock()
			e.users--
			c.mu.Unlock()
		})
	}
}
func (c *sharedIndexCache) drop(id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[id]
	if e == nil {
		return nil
	}
	if e.users != 0 {
		return errPayloadScopeBusy
	}
	delete(c.entries, id)
	return e.file.Close()
}
func (c *sharedIndexCache) close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var err error
	for id, e := range c.entries {
		if e.users != 0 {
			err = errors.Join(err, errPayloadScopeBusy)
			continue
		}
		err = errors.Join(err, e.file.Close())
		delete(c.entries, id)
	}
	return err
}
