package agent

import (
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/sensor/kube"
	"github.com/drost-ai/sentry/internal/sensor/tetragon"
)

// sockOwner is a socket's owner as observed in process context: the
// container instance and process of its connect or accept.
type sockOwner struct {
	life     kube.ContainerLife
	proc     *contract.ProcessRef
	closedAt time.Time
}

const (
	// maxSockOwners bounds the owner table; the oldest entries go first.
	maxSockOwners = 65536
	// sockOwnerLinger keeps a closed socket's owner for the state changes
	// that follow its close (FIN_WAIT, TIME_WAIT, CLOSE).
	sockOwnerLinger = 2 * time.Minute
)

// ownsSocket reports whether an event establishes a socket's owner: a
// connect or an accept runs in the owning process's context.
func ownsSocket(ev *tetragon.Event) bool {
	return ev.Socket != nil && ev.Socket.Cookie != "" &&
		(ev.Socket.Semantics == contract.SocketConnectAttempt || ev.Socket.Semantics == contract.SocketAccept)
}

// rememberSocket records the owner of a socket from a connect or accept
// whose container is known.
func (a *Agent) rememberSocket(ev *tetragon.Event) {
	if !ownsSocket(ev) {
		return
	}
	cl := a.inv.Resolve(ev.ContainerID, ev.ContainerPrefix)
	if cl == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sockOwners == nil {
		a.sockOwners = map[string]*sockOwner{}
	}
	if _, ok := a.sockOwners[ev.Socket.Cookie]; !ok {
		a.sockOrder = append(a.sockOrder, ev.Socket.Cookie)
	}
	a.sockOwners[ev.Socket.Cookie] = &sockOwner{life: *cl, proc: ev.Socket.Process}
	for len(a.sockOrder) > maxSockOwners {
		delete(a.sockOwners, a.sockOrder[0])
		a.sockOrder = a.sockOrder[1:]
	}
}

// socketOwner returns a socket's owner, noting a close and dropping owners
// closed longer than sockOwnerLinger.
func (a *Agent) socketOwner(s *contract.SocketEvent, at time.Time) *sockOwner {
	a.mu.Lock()
	defer a.mu.Unlock()
	o := a.sockOwners[s.Cookie]
	if o == nil {
		if a.observation != nil {
			a.observation.gap("", contract.PlaneFlow)
		}
		return nil
	}
	if !o.closedAt.IsZero() && at.Sub(o.closedAt) > sockOwnerLinger {
		delete(a.sockOwners, s.Cookie)
		return nil
	}
	if s.Semantics == contract.SocketClose && o.closedAt.IsZero() {
		o.closedAt = at
	}
	c := *o
	return &c
}

// joinedStateChange builds a state change's records from its socket's
// owner: the event's own process is whichever task ran the transition
// (softirq, timer, another pod's task on a shared kernel), so it is never
// used. A state change of a socket whose owner this agent did not observe
// is not published.
func (a *Agent) joinedStateChange(ev *tetragon.Event, observed time.Time) []*contract.SensorRecord {
	o := a.socketOwner(ev.Socket, ev.Time)
	if o == nil {
		a.mu.Lock()
		a.unjoinedStates++
		a.mu.Unlock()
		return nil
	}
	targets := a.targetsFor(o.life.Namespace, contract.PlaneFlow)
	occurred := ev.Time
	var recs []*contract.SensorRecord
	for _, t := range targets {
		r := a.base(t, ev.Kind, observed, &occurred, contract.ClockNodeRealtime)
		r.Source.Collector, r.Source.CollectorVersion, r.Source.Hook, r.Source.NativeID = "tetragon", a.cfg.Tetragon.Version, ev.Hook, ev.NativeID
		r.Workload = o.life.Workload(contract.AttributionMetadata)
		s := *ev.Socket
		s.Process, s.OwnerJoined = o.proc, true
		r.Socket = &s
		recs = append(recs, r)
	}
	if len(recs) > 0 {
		a.mu.Lock()
		a.stats[contract.PlaneFlow].events++
		if observed.After(a.stats[contract.PlaneFlow].lastEvent) {
			a.stats[contract.PlaneFlow].lastEvent = observed
		}
		a.mu.Unlock()
	}
	return recs
}
