package api

import (
	"context"
	"strconv"
	"sync"
	"time"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/contract"
)

// Verifier is the subset of the verification service the API needs.
type Verifier interface {
	Enqueue(actionID string, release bool)
	Verify(ctx context.Context, actionID string, release bool) (contract.Verification, error)
}

// setBroadcaster wakes long-polling executors when a target's desired set
// changes.
type setBroadcaster struct {
	mu sync.Mutex
	ch map[string]chan struct{}
}

func (b *setBroadcaster) wait(target string) <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ch == nil {
		b.ch = map[string]chan struct{}{}
	}
	c, ok := b.ch[target]
	if !ok {
		c = make(chan struct{})
		b.ch[target] = c
	}
	return c
}

func (b *setBroadcaster) notify(target string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if c, ok := b.ch[target]; ok {
		close(c)
		delete(b.ch, target)
	}
}

// RegisterExecutor installs the executor and verification handlers.
func (s *Server) RegisterExecutor(svc *action.Service, verifier Verifier) {
	s.verifier = verifier
	b := &setBroadcaster{}
	prev := svc.SetChanged
	svc.SetChanged = func(target string) {
		b.notify(target)
		if prev != nil {
			prev(target)
		}
	}
	s.Handle("getPolicySet", func(c *Call) (any, error) {
		exec := c.Principal
		if exec.Target == "" {
			return nil, contract.Errorf(contract.ErrForbiddenRole, "executor principal is not bound to a target")
		}
		q := c.Request.URL.Query()
		after, _ := strconv.ParseUint(q.Get("after"), 10, 64)
		wait := 0
		if v := q.Get("wait"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n > 30 {
				return nil, contract.Errorf(contract.ErrInvalidRequest, "wait must be 0-30 seconds")
			}
			wait = n
		}
		first := svc.NotePoll(exec)
		changed := b.wait(exec.Target)
		cur := svc.SetRevision(exec.Target)
		if first && !q.Has("incarnation") && after != 0 && after == cur {
			if err := svc.Rebase(exec.Target, after); err != nil {
				return nil, err
			}
			cur = svc.SetRevision(exec.Target)
		}
		// No wait for an executor holding a set this platform did not
		// distribute: one of another recovery history (E03 executors name
		// it), or a revision above the current one (a lost history).
		stale := q.Has("incarnation") && q.Get("incarnation") != s.opts.Store.Incarnation() || after > cur
		if wait > 0 && !stale && cur <= after {
			select {
			case <-changed:
			case <-time.After(time.Duration(wait) * time.Second):
			case <-c.Request.Context().Done():
			case <-s.closing:
			}
		}
		return svc.Dispatch(exec)
	})
	s.Handle("ackPolicySet", func(c *Call) (any, error) {
		var ack contract.ExecutorAck
		if err := c.DecodeJSON(&ack); err != nil {
			return nil, err
		}
		if ack.Format == contract.FormatExecutorAckV2 {
			if err := contract.RequireCapability("actions.multi_gateway_rollout"); err != nil {
				return nil, err
			}
		}
		out, err := svc.Ack(c.Principal, ack)
		if err != nil {
			return nil, err
		}
		if verifier != nil {
			for _, id := range append(out.Applied, out.Stale.Verify...) {
				verifier.Enqueue(id, false)
			}
			for _, id := range append(out.Reverted, out.Stale.Release...) {
				verifier.Enqueue(id, true)
			}
		}
		return nil, nil
	})
	s.Handle("verifyAction", func(c *Call) (any, error) {
		id := c.Param("action_id")
		if !contract.ValidID("ac", id) {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "malformed action id")
		}
		a, err := svc.Get(c.Principal, id)
		if err != nil {
			return nil, err
		}
		if verifier == nil {
			return nil, contract.Errorf(contract.ErrCapabilityUnavailable, "no probe key is configured on this platform")
		}
		release := false
		switch {
		case a.State == contract.StateApplied || a.State == contract.StateVerified || a.State == contract.StateVerificationFailed:
		case a.State == contract.StateReverted || a.State == contract.StateExpired:
			release = true
		default:
			return nil, contract.Errorf(contract.ErrActionState, "action is %s; only applied or ended controls can be verified", a.State)
		}
		if _, err := verifier.Verify(c.Request.Context(), id, release); err != nil {
			return nil, err
		}
		return svc.Get(c.Principal, id)
	})
}
