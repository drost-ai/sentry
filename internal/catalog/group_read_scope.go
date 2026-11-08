package catalog

import (
	"context"
	"errors"
	"sync"
)

// GroupReadScopeInstaller lets the owning Store attach resource lifetimes to
// EVERY native backend transaction, including internal raw View/Update paths.
// Installation is allowed only with no transaction in flight and cannot be
// replaced. A factory must preserve context values and return an idempotent
// release; a ticket may conservatively span an operation's transaction retries.
type GroupReadScopeInstaller interface {
	InstallGroupReadScope(func(context.Context) (context.Context, func(), error)) error
}

type GroupReadScopes struct {
	mu      sync.Mutex
	active  int
	factory func(context.Context) (context.Context, func(), error)
}

func (s *GroupReadScopes) Install(factory func(context.Context) (context.Context, func(), error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if factory == nil {
		return errors.New("nil native read scope factory")
	}
	if s.factory != nil {
		return errors.New("native read scope already installed")
	}
	if s.active != 0 {
		return errors.New("native read scope requires a quiescent backend")
	}
	s.factory = factory
	return nil
}

func (s *GroupReadScopes) Enter(ctx context.Context) (context.Context, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	s.mu.Lock()
	s.active++
	factory := s.factory
	s.mu.Unlock()
	var inner func()
	var err error
	if factory != nil {
		ctx, inner, err = factory(ctx)
	}
	finish := func() {
		if inner != nil {
			inner()
		}
		s.mu.Lock()
		s.active--
		s.mu.Unlock()
	}
	if err != nil {
		finish()
		return nil, nil, err
	}
	if ctx == nil || factory != nil && inner == nil {
		finish()
		return nil, nil, errors.New("invalid native read scope factory result")
	}
	var once sync.Once
	return ctx, func() { once.Do(finish) }, nil
}
