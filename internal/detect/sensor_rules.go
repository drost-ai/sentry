package detect

import (
	"path"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// SensorRuleSetVersion identifies the sensor rule set (E05); incidents
// built from sensor evidence name it.
const SensorRuleSetVersion = "drost.sentry.sensor-rules.v1"

// HistoricAfter is how long before its collection an event may have
// occurred and still be treated as current; older evidence (a backfill, a
// late delivery, a skewed clock) is marked historic.
const HistoricAfter = store.HistoricAfter

// SensorInput is one committed sensor observation as sensor rules see it:
// the safe projection only (rules never read raw source bytes).
type SensorInput struct {
	Obs            contract.SensorObservation
	LocalDurableAt time.Time
}

var shellNames = map[string]bool{"sh": true, "bash": true, "dash": true, "ash": true, "zsh": true, "ksh": true, "busybox": true}

// writablePrefixes are directories an image normally does not ship
// executables in and an intruder commonly writes to.
var writablePrefixes = []string{"/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/"}

func fact(name, value string) contract.Fact {
	return contract.Fact{Name: name, Value: contract.FactValue(value)}
}

func workloadFacts(o *contract.SensorObservation) []contract.Fact {
	var out []contract.Fact
	if w := o.Workload; w != nil && w.Attribution != contract.AttributionUnresolved {
		out = append(out, fact("namespace", w.Namespace), fact("pod_uid", w.PodUID))
		if w.ContainerName != "" {
			out = append(out, fact("container", w.ContainerName))
		}
	}
	return out
}

// EvaluateSensor applies the sensor rules to one observation. Rules are
// generic and evidence-bound: each states what the source observed (an
// exec, a refused open, an API request) and never infers an HTTP request,
// a payload or an intent from it.
func EvaluateSensor(in *SensorInput) []Finding {
	o := &in.Obs
	var out []Finding
	switch o.Kind {
	case contract.SensorProcessExec:
		p := o.Process
		if p == nil || p.RuntimeHelper || p.Acquisition == contract.AcquireProcScan {
			// Runtime helpers are not workload activity; a scanned process
			// is not an exec event.
			return nil
		}
		name := p.BinaryName
		if shellNames[name] {
			out = append(out, Finding{RuleID: "sensor.process.shell_in_workload", Version: 1, Class: contract.ClassAttempt, Severity: "low",
				Facts: append(workloadFacts(o), fact("binary", p.Binary), fact("exec_id", truncateFact(p.ExecID)))})
		}
		for _, pre := range writablePrefixes {
			if strings.HasPrefix(p.Binary, pre) {
				out = append(out, Finding{RuleID: "sensor.process.exec_from_writable_path", Version: 1, Class: contract.ClassConsequence, Severity: "high",
					Facts: append(workloadFacts(o), fact("binary", p.Binary), fact("directory", path.Dir(p.Binary)))})
				break
			}
		}
	case contract.SensorFileAccess:
		f := o.File
		if f != nil && f.Result == contract.FileResultRefused {
			out = append(out, Finding{RuleID: "sensor.file.access_refused", Version: 1, Class: contract.ClassAttempt, Severity: "low",
				Facts: append(workloadFacts(o), fact("operation", f.Operation), fact("path", f.Path), fact("errno", errnoName(f.Errno)))})
		}
	case contract.SensorAudit:
		a := o.Audit
		if a == nil || !decisiveStage(a) {
			return nil
		}
		system := strings.HasPrefix(a.Username, "system:")
		switch {
		case a.Object.Resource == "pods" && (a.Object.Subresource == "exec" || a.Object.Subresource == "attach") && (a.Verb == "create" || a.Verb == "get"):
			// SPDY clients create the session; WebSocket clients (kubectl
			// since Kubernetes 1.30) open it with a get upgraded to 101.
			out = append(out, Finding{RuleID: "sensor.audit.pod_exec_requested", Version: 1, Class: contract.ClassAttempt, Severity: "medium",
				Facts: auditFacts(a)})
		case a.Object.Resource == "secrets" && (a.Verb == "get" || a.Verb == "list" || a.Verb == "watch") && !system:
			out = append(out, Finding{RuleID: "sensor.audit.secret_read", Version: 1, Class: contract.ClassReconnaissance, Severity: "medium",
				Facts: auditFacts(a)})
		case strings.HasSuffix(a.Object.APIGroup, "rbac.authorization.k8s.io") && (a.Verb == "create" || a.Verb == "update" || a.Verb == "patch" || a.Verb == "delete") && !system:
			out = append(out, Finding{RuleID: "sensor.audit.rbac_changed", Version: 1, Class: contract.ClassAttempt, Severity: "medium",
				Facts: auditFacts(a)})
		}
	}
	return out
}

// longRunning subresources stream after the response started.
var longRunning = map[string]bool{"exec": true, "attach": true, "portforward": true, "proxy": true}

// decisiveStage reports whether this stage is where a request's outcome is
// first known, so each request yields one finding: a long-running request
// (a watch, an exec session) that succeeded announced itself at
// ResponseStarted, and its completion adds nothing; one that failed never
// started, so its completion counts; any other request counts at
// ResponseComplete (or Panic). With an audit policy that omits
// ResponseStarted, successful long-running requests are not seen.
func decisiveStage(a *contract.AuditSummary) bool {
	long := a.Verb == "watch" || longRunning[a.Object.Subresource]
	switch a.Stage {
	case contract.AuditStageStarted:
		return true
	case contract.AuditStageComplete:
		return !long || a.ResponseCode >= 400 || a.ResponseCode == 0
	case contract.AuditStagePanic:
		return true
	}
	return false
}

func auditFacts(a *contract.AuditSummary) []contract.Fact {
	out := []contract.Fact{fact("verb", a.Verb), fact("resource", a.Object.Resource), fact("username", a.Username)}
	if a.Object.Subresource != "" {
		out = append(out, fact("subresource", a.Object.Subresource))
	}
	if a.Object.Namespace != "" {
		out = append(out, fact("namespace", a.Object.Namespace))
	}
	if a.Object.Name != "" {
		out = append(out, fact("object", a.Object.Name))
	}
	if a.ResponseCode != 0 {
		out = append(out, fact("response_code", itoa(a.ResponseCode)))
	}
	return out
}

func errnoName(n int) string {
	switch n {
	case 1:
		return "EPERM"
	case 13:
		return "EACCES"
	}
	return "errno_" + itoa(n)
}

func truncateFact(s string) string {
	if len(s) > 128 {
		return s[:128]
	}
	return s
}

// SensorSourceKey groups a sensor observation's incident: the pod lifetime
// it is attributed to, the API actor of an audit event, or the node for
// unattributed node activity.
func SensorSourceKey(o *contract.SensorObservation) string {
	switch {
	case o.Audit != nil:
		key := "actor:" + contract.FactValue(o.Audit.Username)
		if len(key) > 64 {
			key = key[:64]
		}
		return key
	case o.Workload != nil && o.Workload.PodUID != "":
		return "pod:" + o.Workload.PodUID
	}
	return "node:" + o.Scope.NodeUID
}

// historic reports whether an observation's event occurred long before it
// was collected (or has no source time).
func historic(o *contract.SensorObservation) bool {
	if o.Times.OccurredAt == nil {
		return true
	}
	return o.Times.ObservedAt.Sub(*o.Times.OccurredAt) > HistoricAfter
}
