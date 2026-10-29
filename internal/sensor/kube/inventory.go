package kube

import (
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// ContainerLife is one container instance (runtime container ID) and the
// pod lifetime it belongs to. Runtime container IDs are never reused, so a
// record carrying one resolves to exactly this lifetime, however late it
// arrives.
type ContainerLife struct {
	ContainerID   string
	PodUID        string
	Namespace     string
	PodName       string
	ContainerName string
	RestartCount  int
	Init          bool
	Owner         *contract.OwnerRef
	StartedAt     *time.Time
	FinishedAt    *time.Time
	FirstSeen     time.Time
	LastSeen      time.Time
}

// PodLife is the latest observed revision of a pod lifetime (pod UID).
type PodLife struct {
	UID, Name, Namespace, NodeName, Phase, ResourceVersion string
	IPs                                                    []string
	Owner                                                  *contract.OwnerRef
	Labels                                                 map[string]string
	DeletedAt                                              *time.Time
	LastSeen                                               time.Time
	Containers                                             []contract.InventoryContainer
}

// Inventory is the node's bounded history of pod and container lifetimes.
type Inventory struct {
	mu          sync.RWMutex
	byContainer map[string]*ContainerLife
	byPrefix    map[string][]string // container ID hex prefix -> full IDs
	pods        map[string]*PodLife
	// Retain keeps deleted pods' container lifetimes for late records.
	Retain time.Duration
	// MaxContainers bounds the history.
	MaxContainers int
}

// NewInventory returns an empty inventory.
func NewInventory() *Inventory {
	return &Inventory{byContainer: map[string]*ContainerLife{}, byPrefix: map[string][]string{}, pods: map[string]*PodLife{}, Retain: 2 * time.Hour, MaxContainers: 20000}
}

// PrefixLen is the length of the container ID prefix Tetragon reports.
const PrefixLen = 31

func hexOf(containerID string) string {
	_, h, _ := strings.Cut(containerID, "://")
	return h
}

func ownerOf(m ObjectMeta) *contract.OwnerRef {
	for _, o := range m.OwnerReferences {
		if o.Controller != nil && *o.Controller && contract.ValidKubeUID(o.UID) {
			return &contract.OwnerRef{Kind: o.Kind, Name: o.Name, UID: o.UID}
		}
	}
	return nil
}

func containers(statuses []ContainerStatus, init bool) []contract.InventoryContainer {
	var out []contract.InventoryContainer
	for _, cs := range statuses {
		ic := contract.InventoryContainer{Name: cs.Name, RestartCount: cs.RestartCount, Init: init}
		if contract.ValidContainerID(cs.ContainerID) {
			ic.ContainerID = cs.ContainerID
		}
		if len(cs.ImageID) <= 256 {
			ic.ImageDigest = cs.ImageID
		}
		switch {
		case cs.State.Running != nil:
			t := cs.State.Running.StartedAt.UTC()
			ic.StartedAt = &t
		case cs.State.Terminated != nil:
			s, f := cs.State.Terminated.StartedAt.UTC(), cs.State.Terminated.FinishedAt.UTC()
			ic.StartedAt, ic.FinishedAt = &s, &f
		}
		out = append(out, ic)
	}
	return out
}

// Apply records a pod revision (an add, update, delete or relist entry)
// and returns its inventory revision.
func (inv *Inventory) Apply(ev PodEvent, at time.Time) contract.InventoryRevision {
	p := ev.Pod
	m := p.Metadata
	rev := contract.InventoryRevision{Object: contract.InvPod, UID: m.UID, Name: m.Name, Namespace: m.Namespace, ResourceVersion: m.ResourceVersion,
		NodeName: p.Spec.NodeName, Phase: p.Status.Phase, Owner: ownerOf(m), Deleted: m.DeletionTimestamp}
	switch ev.Type {
	case "ADDED":
		rev.Change = contract.ChangeAdded
	case "DELETED":
		rev.Change = contract.ChangeDelete
	case "RELIST":
		rev.Change = contract.ChangeRelist
	default:
		rev.Change = contract.ChangeUpdate
	}
	for _, ip := range p.Status.PodIPs {
		if len(rev.PodIPs) < 4 {
			rev.PodIPs = append(rev.PodIPs, ip.IP)
		}
	}
	rev.Containers = append(containers(p.Status.InitContainerStatuses, true), containers(p.Status.ContainerStatuses, false)...)
	if len(rev.Containers) > 64 {
		rev.Containers = rev.Containers[:64]
	}
	inv.mu.Lock()
	defer inv.mu.Unlock()
	pl := inv.pods[m.UID]
	if pl == nil {
		pl = &PodLife{UID: m.UID}
		inv.pods[m.UID] = pl
	}
	pl.Name, pl.Namespace, pl.NodeName, pl.Phase, pl.ResourceVersion = m.Name, m.Namespace, p.Spec.NodeName, p.Status.Phase, m.ResourceVersion
	pl.IPs, pl.Owner, pl.Labels, pl.LastSeen, pl.Containers = rev.PodIPs, rev.Owner, m.Labels, at, rev.Containers
	if ev.Type == "DELETED" {
		t := at
		pl.DeletedAt = &t
	}
	record := func(cs ContainerStatus, init bool, terminated *containerState) {
		id := cs.ContainerID
		if terminated != nil && terminated.Terminated != nil {
			id = terminated.Terminated.ContainerID
		}
		if !contract.ValidContainerID(id) {
			return
		}
		cl := inv.byContainer[id]
		if cl == nil {
			cl = &ContainerLife{ContainerID: id, FirstSeen: at}
			inv.byContainer[id] = cl
			h := hexOf(id)
			if len(h) >= PrefixLen {
				inv.byPrefix[h[:PrefixLen]] = append(inv.byPrefix[h[:PrefixLen]], id)
			}
		}
		cl.PodUID, cl.Namespace, cl.PodName, cl.ContainerName, cl.Init, cl.Owner, cl.LastSeen = m.UID, m.Namespace, m.Name, cs.Name, init, rev.Owner, at
		restart := cs.RestartCount
		if terminated != nil {
			// The previous instance (lastState) ended before the current
			// restart count was reached.
			restart = max(cs.RestartCount-1, 0)
		}
		if cl.RestartCount == 0 || terminated == nil {
			cl.RestartCount = restart
		}
		st := cs.State
		if terminated != nil {
			st = *terminated
		}
		if st.Running != nil {
			t := st.Running.StartedAt.UTC()
			cl.StartedAt = &t
		}
		if st.Terminated != nil {
			s, f := st.Terminated.StartedAt.UTC(), st.Terminated.FinishedAt.UTC()
			cl.StartedAt, cl.FinishedAt = &s, &f
		}
	}
	for _, list := range []struct {
		statuses []ContainerStatus
		init     bool
	}{{p.Status.InitContainerStatuses, true}, {p.Status.ContainerStatuses, false}} {
		for _, cs := range list.statuses {
			record(cs, list.init, nil)
			if cs.LastState.Terminated != nil {
				ls := cs.LastState
				record(cs, list.init, &ls)
			}
		}
	}
	inv.trim(at)
	return rev
}

// trim drops deleted pods and their containers past the retention, and the
// oldest containers beyond the bound.
func (inv *Inventory) trim(now time.Time) {
	for uid, pl := range inv.pods {
		if pl.DeletedAt != nil && now.Sub(*pl.DeletedAt) > inv.Retain {
			delete(inv.pods, uid)
		}
	}
	if len(inv.byContainer) <= inv.MaxContainers {
		for id, cl := range inv.byContainer {
			if _, alive := inv.pods[cl.PodUID]; !alive && now.Sub(cl.LastSeen) > inv.Retain {
				inv.drop(id)
			}
		}
		return
	}
	type aged struct {
		id   string
		seen time.Time
	}
	var all []aged
	for id, cl := range inv.byContainer {
		all = append(all, aged{id, cl.LastSeen})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].seen.Before(all[j].seen) })
	for _, a := range all[:len(all)-inv.MaxContainers] {
		inv.drop(a.id)
	}
}

func (inv *Inventory) drop(id string) {
	delete(inv.byContainer, id)
	h := hexOf(id)
	if len(h) >= PrefixLen {
		p := h[:PrefixLen]
		ids := inv.byPrefix[p][:0]
		for _, x := range inv.byPrefix[p] {
			if x != id {
				ids = append(ids, x)
			}
		}
		if len(ids) == 0 {
			delete(inv.byPrefix, p)
		} else {
			inv.byPrefix[p] = ids
		}
	}
}

// Resolve finds the container lifetime of a runtime container ID or of the
// 31-character prefix Tetragon reports; an ambiguous prefix resolves to
// nothing.
func (inv *Inventory) Resolve(containerID, prefix string) *ContainerLife {
	inv.mu.RLock()
	defer inv.mu.RUnlock()
	if containerID != "" {
		if cl := inv.byContainer[containerID]; cl != nil {
			c := *cl
			return &c
		}
	}
	if len(prefix) >= PrefixLen {
		if ids := inv.byPrefix[prefix[:PrefixLen]]; len(ids) == 1 {
			c := *inv.byContainer[ids[0]]
			return &c
		}
	}
	return nil
}

// Pod returns a pod lifetime by UID.
func (inv *Inventory) Pod(uid string) *PodLife {
	inv.mu.RLock()
	defer inv.mu.RUnlock()
	if pl := inv.pods[uid]; pl != nil {
		c := *pl
		return &c
	}
	return nil
}

// Pods returns the live pods (not deleted) of the node.
func (inv *Inventory) Pods() []PodLife {
	inv.mu.RLock()
	defer inv.mu.RUnlock()
	var out []PodLife
	for _, pl := range inv.pods {
		if pl.DeletedAt == nil {
			out = append(out, *pl)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UID < out[j].UID })
	return out
}

// MarkGone records pods absent from a relist as deleted (their deletion was
// missed while the watch was down).
func (inv *Inventory) MarkGone(present map[string]bool, at time.Time) []string {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	var gone []string
	for uid, pl := range inv.pods {
		if pl.DeletedAt == nil && !present[uid] {
			t := at
			pl.DeletedAt = &t
			gone = append(gone, uid)
		}
	}
	sort.Strings(gone)
	return gone
}

// Workload returns the workload reference of a container lifetime.
func (cl *ContainerLife) Workload(attribution string) *contract.WorkloadRef {
	restart := cl.RestartCount
	w := &contract.WorkloadRef{Attribution: attribution, Namespace: cl.Namespace, PodUID: cl.PodUID, PodName: cl.PodName,
		ContainerID: cl.ContainerID, ContainerName: cl.ContainerName, RestartCount: &restart, Owner: cl.Owner}
	return w
}

// Containers returns the known container instances (live and retained),
// ordered by pod UID, container name and restart count.
func (inv *Inventory) Containers() []ContainerLife {
	inv.mu.RLock()
	defer inv.mu.RUnlock()
	out := make([]ContainerLife, 0, len(inv.byContainer))
	for _, cl := range inv.byContainer {
		out = append(out, *cl)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.PodUID != b.PodUID {
			return a.PodUID < b.PodUID
		}
		if a.ContainerName != b.ContainerName {
			return a.ContainerName < b.ContainerName
		}
		return a.RestartCount < b.RestartCount
	})
	return out
}
