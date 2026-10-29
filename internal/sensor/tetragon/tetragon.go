// Package tetragon maps Tetragon's JSON export (one event per line, as
// written by a pinned Tetragon v1.7 agent with observation-only policies)
// to sensor record payloads (docs/e05-sensor-contract.md sections 2 and 9).
// It reads only the export: it never loads, changes or reads Tetragon
// policies, and it has no Tetragon library dependency.
package tetragon

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// Event is one export event mapped to a sensor payload. Exactly one of
// Exec, Exit, File and Socket is set, or Lost for an export loss report.
type Event struct {
	Kind string
	Time time.Time // the event's own time (node realtime)
	// TimeIsCallEntry: Time is when the hooked call was entered, not when
	// it returned (Tetragon times a return probe at entry, so an accept
	// that blocked for an hour carries its entry time).
	TimeIsCallEntry bool
	NodeName        string
	// ContainerID is the runtime-qualified container ID when the source
	// reported it; ContainerPrefix is the cgroup-derived prefix it always
	// reports for a containerized process.
	ContainerID     string
	ContainerPrefix string
	// Pod facts as Tetragon reported them (empty when its Kubernetes API
	// access is off). Sentry's own inventory decides attribution.
	PodUID, Namespace, PodName, ContainerName string
	HostProcess                               bool
	NativeID                                  string
	Hook                                      string

	Exec   *contract.ProcessExec
	Exit   *contract.ProcessExit
	File   *contract.FileAccess
	Socket *contract.SocketEvent
	// Lost is the number of events the exporter reported dropping
	// (rate_limit_info); the loss is exact as reported, unattributed.
	Lost int64
}

// ErrIgnored marks an export event type the adapter does not map.
var ErrIgnored = errors.New("tetragon event type not mapped")

type podInfo struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
	Container struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"container"`
}

type process struct {
	ExecID       string    `json:"exec_id"`
	PID          uint32    `json:"pid"`
	UID          *uint32   `json:"uid"`
	AUID         *uint32   `json:"auid"`
	Cwd          string    `json:"cwd"`
	Binary       string    `json:"binary"`
	Arguments    string    `json:"arguments"`
	Flags        string    `json:"flags"`
	StartTime    time.Time `json:"start_time"`
	Pod          *podInfo  `json:"pod"`
	Docker       string    `json:"docker"`
	ParentExecID string    `json:"parent_exec_id"`
	Cap          struct {
		Effective []string `json:"effective"`
	} `json:"cap"`
	NS struct {
		PID struct {
			Inum uint64 `json:"inum"`
		} `json:"pid"`
	} `json:"ns"`
}

type sockArg struct {
	Family   string `json:"family"`
	Protocol string `json:"protocol"`
	Saddr    string `json:"saddr"`
	Daddr    string `json:"daddr"`
	Sport    uint16 `json:"sport"`
	Dport    uint16 `json:"dport"`
	Cookie   string `json:"cookie"`
	State    string `json:"state"`
}

type arg struct {
	StringArg *string `json:"string_arg"`
	IntArg    *int64  `json:"int_arg"`
	FileArg   *struct {
		Path       string `json:"path"`
		Permission string `json:"permission"`
	} `json:"file_arg"`
	PathArg *struct {
		Path       string `json:"path"`
		Permission string `json:"permission"`
	} `json:"path_arg"`
	DentryArg *struct {
		Name string `json:"name"`
	} `json:"dentry_arg"`
	SockArg *sockArg `json:"sock_arg"`
}

type envelope struct {
	NodeName    string    `json:"node_name"`
	Time        time.Time `json:"time"`
	ProcessExec *struct {
		Process process  `json:"process"`
		Parent  *process `json:"parent"`
	} `json:"process_exec"`
	ProcessExit *struct {
		Process process  `json:"process"`
		Parent  *process `json:"parent"`
		Signal  string   `json:"signal"`
		Status  *int32   `json:"status"`
	} `json:"process_exit"`
	ProcessKprobe *struct {
		Process      process `json:"process"`
		FunctionName string  `json:"function_name"`
		Args         []arg   `json:"args"`
		Return       *arg    `json:"return"`
	} `json:"process_kprobe"`
	RateLimitInfo *struct {
		Dropped json.Number `json:"number_of_dropped_process_events"`
	} `json:"rate_limit_info"`
}

var (
	runcInitRE = regexp.MustCompile(`^/proc/self/fd/[0-9]+$`)
	flagRE     = regexp.MustCompile(`^[A-Za-z]{1,32}$`)
	capRE      = regexp.MustCompile(`^[A-Z_]{1,40}$`)
	hexRE      = regexp.MustCompile(`^[0-9a-f]{8,64}$`)
)

// bundlePrefix is containerd's task bundle directory; OCI hooks run with
// their cwd there.
const bundlePrefix = "/run/containerd/io.containerd.runtime.v2.task/"

// Parse maps one export line. It returns ErrIgnored for event types the
// adapter does not map and an error for a line that is not a Tetragon
// event (parser loss, counted by the caller).
func Parse(line []byte) (*Event, error) {
	var env envelope
	dec := json.NewDecoder(strings.NewReader(string(line)))
	dec.UseNumber()
	if err := dec.Decode(&env); err != nil {
		return nil, fmt.Errorf("tetragon export line does not decode: %w", err)
	}
	ev := &Event{NodeName: env.NodeName, Time: env.Time.UTC()}
	switch {
	case env.ProcessExec != nil:
		p := env.ProcessExec.Process
		ev.Kind = contract.SensorProcessExec
		ev.Exec = execOf(&p, env.ProcessExec.Parent)
		ev.fromProcess(&p)
		ev.NativeID = p.ExecID + ":exec"
		ev.Hook = "tetragon:process_exec"
	case env.ProcessExit != nil:
		x := env.ProcessExit
		p := x.Process
		ev.Kind = contract.SensorProcessExit
		// The export omits a zero status: an exit without a signal and
		// without a status exited 0.
		status := x.Status
		if status == nil && x.Signal == "" {
			zero := int32(0)
			status = &zero
		}
		ev.Exit = &contract.ProcessExit{Process: ref(&p), Status: status, Signal: x.Signal, OutcomeKnown: true}
		if x.Signal != "" {
			ev.Exit.Status = nil
		}
		ev.fromProcess(&p)
		ev.NativeID = p.ExecID + ":exit"
		ev.Hook = "tetragon:process_exit"
	case env.ProcessKprobe != nil:
		k := env.ProcessKprobe
		ev.fromProcess(&k.Process)
		ev.Hook = "kprobe:" + k.FunctionName
		ev.NativeID = k.Process.ExecID + ":" + k.FunctionName + ":" + env.Time.UTC().Format(time.RFC3339Nano)
		if err := ev.kprobe(&k.Process, k.FunctionName, k.Args, k.Return); err != nil {
			return nil, err
		}
	case env.RateLimitInfo != nil:
		n, err := env.RateLimitInfo.Dropped.Int64()
		if err != nil || n < 0 {
			return nil, fmt.Errorf("rate_limit_info count %q", env.RateLimitInfo.Dropped)
		}
		ev.Kind, ev.Lost = contract.SensorGap, n
		ev.HostProcess = true
	default:
		return nil, ErrIgnored
	}
	return ev, nil
}

func (ev *Event) fromProcess(p *process) {
	if p.Pod != nil {
		ev.PodUID, ev.Namespace, ev.PodName = p.Pod.UID, p.Pod.Namespace, p.Pod.Name
		ev.ContainerName = p.Pod.Container.Name
		if contract.ValidContainerID(p.Pod.Container.ID) {
			ev.ContainerID = p.Pod.Container.ID
		}
	}
	if hexRE.MatchString(p.Docker) {
		ev.ContainerPrefix = p.Docker
	}
	ev.HostProcess = ev.ContainerID == "" && ev.ContainerPrefix == ""
}

func ref(p *process) contract.ProcessRef {
	return contract.ProcessRef{ExecID: p.ExecID, PID: p.PID, Binary: p.Binary}
}

func execOf(p *process, parent *process) *contract.ProcessExec {
	e := &contract.ProcessExec{Process: ref(p), Acquisition: contract.AcquireKernelEvent, UID: p.UID, AUID: p.AUID, ArgvForm: contract.ArgvUnavailable}
	if !p.StartTime.IsZero() {
		t := p.StartTime.UTC()
		e.StartedAt = &t
	}
	if parent != nil && parent.ExecID != "" {
		r := ref(parent)
		e.Parent = &r
	} else if p.ParentExecID != "" {
		e.Parent = &contract.ProcessRef{ExecID: p.ParentExecID}
	}
	if p.Arguments != "" {
		e.Argv, e.ArgvForm = []byte(p.Arguments), contract.ArgvJoinedLossy
	}
	if p.Cwd != "" {
		e.Cwd = []byte(p.Cwd)
	}
	for _, f := range strings.Fields(p.Flags) {
		if !flagRE.MatchString(f) || len(e.Flags) == 16 {
			continue
		}
		e.Flags = append(e.Flags, f)
		switch f {
		case "procFS":
			e.Acquisition = contract.AcquireProcScan
		case "truncArgs":
			e.ArgvTruncated = true
		}
	}
	if e.ArgvTruncated && e.ArgvForm == contract.ArgvUnavailable {
		e.ArgvForm = contract.ArgvJoinedLossy
	}
	e.RuntimeHelper = runcInitRE.MatchString(p.Binary) || strings.HasPrefix(p.Cwd, bundlePrefix)
	e.PIDNamespace = p.NS.PID.Inum
	for _, c := range p.Cap.Effective {
		if capRE.MatchString(c) && len(e.Capabilities) < 64 {
			e.Capabilities = append(e.Capabilities, c)
		}
	}
	return e
}

// errnoResult classifies a syscall-style return value.
func errnoResult(ret int64) (string, int) {
	switch {
	case ret >= 0:
		return contract.FileResultAllowed, 0
	case ret == -1 || ret == -13: // EPERM, EACCES
		return contract.FileResultRefused, int(-ret)
	case ret >= -4095:
		return contract.FileResultError, int(-ret)
	}
	return contract.FileResultUnknown, 0
}

// Linux MAY_* access bits of security_file_permission.
const (
	mayExec  = 1
	mayWrite = 2
	mayRead  = 4
)

func access(mask int64) string {
	switch {
	case mask&mayRead != 0 && mask&mayWrite != 0:
		return "read_write"
	case mask&mayWrite != 0:
		return "write"
	case mask&mayRead != 0:
		return "read"
	case mask&mayExec != 0:
		return "exec"
	}
	return "other"
}

// tcpStates are the kernel TCP state numbers (include/net/tcp_states.h).
var tcpStates = map[int64]string{1: "TCP_ESTABLISHED", 2: "TCP_SYN_SENT", 3: "TCP_SYN_RECV", 4: "TCP_FIN_WAIT1", 5: "TCP_FIN_WAIT2",
	6: "TCP_TIME_WAIT", 7: "TCP_CLOSE", 8: "TCP_CLOSE_WAIT", 9: "TCP_LAST_ACK", 10: "TCP_LISTEN", 11: "TCP_CLOSING", 12: "TCP_NEW_SYN_RECV"}

func (ev *Event) kprobe(p *process, fn string, args []arg, ret *arg) error {
	pr := ref(p)
	switch fn {
	case "do_sys_openat2":
		if len(args) < 1 || args[0].StringArg == nil || ret == nil || ret.IntArg == nil {
			return fmt.Errorf("do_sys_openat2 event lacks its path or return value")
		}
		result, errno := errnoResult(*ret.IntArg)
		ev.Kind = contract.SensorFileAccess
		ev.File = &contract.FileAccess{Process: pr, Operation: contract.FileOpOpen, Path: *args[0].StringArg, PathKind: "process_supplied", Result: result, Errno: errno}
	case "security_file_permission":
		if len(args) < 2 || args[0].FileArg == nil || args[1].IntArg == nil {
			return fmt.Errorf("security_file_permission event lacks its file or mask")
		}
		result, errno := contract.FileResultUnknown, 0
		if ret != nil && ret.IntArg != nil {
			result, errno = errnoResult(*ret.IntArg)
		}
		ev.Kind = contract.SensorFileAccess
		ev.File = &contract.FileAccess{Process: pr, Operation: contract.FileOpPermission, Access: access(*args[1].IntArg), Path: args[0].FileArg.Path,
			PathKind: "kernel_resolved", Result: result, Errno: errno, Mode: modeOf(args[0].FileArg.Permission)}
	case "security_path_rename":
		// security_path_rename(old_dir, old_dentry, new_dir, new_dentry,
		// flags) with the policy extracting (path, dentry, path, dentry).
		// Tetragon v1.7 reports a dentry as a path resolved from the
		// host's root (on a nested node, the outer host's volume path), so
		// only its last element is used, under the container-view parent.
		if len(args) < 4 || args[0].PathArg == nil || args[2].PathArg == nil {
			return fmt.Errorf("security_path_rename event lacks its paths")
		}
		oldName, newName := dentryName(args[1]), dentryName(args[3])
		if oldName == "" || newName == "" {
			return fmt.Errorf("security_path_rename event lacks its names")
		}
		// The hook's return is the security decision only: the kernel
		// checks permissions and performs the rename afterwards, so a
		// zero return does not show that the rename happened.
		result, errno := contract.FileResultUnknown, 0
		if ret != nil && ret.IntArg != nil && *ret.IntArg < 0 {
			result, errno = errnoResult(*ret.IntArg)
		}
		ev.Kind = contract.SensorFileAccess
		ev.File = &contract.FileAccess{Process: pr, Operation: contract.FileOpRename, Path: joinPath(args[0].PathArg.Path, oldName),
			NewPath: joinPath(args[2].PathArg.Path, newName), PathKind: "kernel_resolved", Result: result, Errno: errno}
	case "tcp_connect", "tcp_close", "inet_csk_accept", "tcp_set_state":
		var s *sockArg
		switch {
		case fn == "inet_csk_accept" && ret != nil:
			s = ret.SockArg
		case len(args) > 0:
			s = args[0].SockArg
		}
		if s == nil {
			return fmt.Errorf("%s event lacks its socket", fn)
		}
		if fn == "inet_csk_accept" && s.Family == "AF_UNSPEC" {
			// The accept returned no socket (a non-blocking accept with no
			// pending connection, as every Go listener does): no
			// connection was accepted, so there is no event.
			return ErrIgnored
		}
		se, err := socketOf(s, &pr)
		if err != nil {
			return err
		}
		switch fn {
		case "tcp_connect":
			se.Semantics, se.Direction = contract.SocketConnectAttempt, "outbound"
		case "tcp_close":
			se.Semantics, se.Direction = contract.SocketClose, "unknown"
		case "inet_csk_accept":
			se.Semantics, se.Direction = contract.SocketAccept, "inbound"
			ev.TimeIsCallEntry = true
		case "tcp_set_state":
			if len(args) < 2 || args[1].IntArg == nil || tcpStates[*args[1].IntArg] == "" {
				return fmt.Errorf("tcp_set_state event lacks its new state")
			}
			se.Semantics, se.Direction = contract.SocketStateChange, "unknown"
			se.OldState, se.NewState = s.State, tcpStates[*args[1].IntArg]
			if !strings.HasPrefix(se.OldState, "TCP_") {
				return fmt.Errorf("tcp_set_state event lacks its old state")
			}
		}
		ev.Kind, ev.Socket = contract.SensorSocket, se
	default:
		return ErrIgnored
	}
	return nil
}

// dentryName is a dentry argument's name: a dentry_arg name, or the last
// element of the path Tetragon v1.7 reports for it.
func dentryName(a arg) string {
	switch {
	case a.DentryArg != nil && a.DentryArg.Name != "":
		return a.DentryArg.Name
	case a.PathArg != nil && a.PathArg.Path != "" && !strings.HasSuffix(a.PathArg.Path, "/"):
		return path.Base(a.PathArg.Path)
	}
	return ""
}

func joinPath(dir, name string) string {
	if dir == "" || strings.HasSuffix(dir, "/") {
		return dir + name
	}
	return dir + "/" + name
}

var modeRE = regexp.MustCompile(`^[-a-zA-Z]{10}$`)

func modeOf(s string) string {
	if modeRE.MatchString(s) {
		return s
	}
	return ""
}

func socketOf(s *sockArg, pr *contract.ProcessRef) (*contract.SocketEvent, error) {
	se := &contract.SocketEvent{Process: pr, AddressView: "socket_pre_nat", LocalAddr: s.Saddr, LocalPort: s.Sport, RemoteAddr: s.Daddr, RemotePort: s.Dport}
	switch s.Family {
	case "AF_INET":
		se.Family = "inet"
	case "AF_INET6":
		se.Family = "inet6"
	default:
		return nil, fmt.Errorf("socket family %q is not mapped", s.Family)
	}
	switch s.Protocol {
	case "IPPROTO_TCP":
		se.Protocol = "tcp"
	case "IPPROTO_UDP":
		se.Protocol = "udp"
	default:
		return nil, fmt.Errorf("socket protocol %q is not mapped", s.Protocol)
	}
	if _, err := strconv.ParseUint(s.Cookie, 10, 64); err == nil {
		se.Cookie = s.Cookie
	}
	return se, nil
}

// ExecNode decodes the node name Tetragon embeds in an exec ID
// (base64 of node:ktime:pid), for cross-checking an event's node.
func ExecNode(execID string) (string, bool) {
	raw, err := base64.StdEncoding.DecodeString(execID)
	if err != nil {
		return "", false
	}
	parts := strings.Split(string(raw), ":")
	if len(parts) != 3 {
		return "", false
	}
	return parts[0], true
}
