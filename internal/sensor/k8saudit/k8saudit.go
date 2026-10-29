// Package k8saudit maps Kubernetes API server audit events (audit.k8s.io/v1
// Event objects, one per line as the log backend writes them) to sensor
// audit records (docs/e05-sensor-contract.md sections 3 and 9). The
// original line is kept as the record's raw source bytes; request and
// response objects are never decoded into its fields, so a body the audit
// policy recorded reaches only authorized raw custody.
package k8saudit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// ErrNotAudit marks a line that is not an audit.k8s.io/v1 Event.
var ErrNotAudit = errors.New("not an audit.k8s.io/v1 Event")

// Event is one mapped audit line.
type Event struct {
	Audit *contract.AuditEvent
	// Namespace and Resource locate the object for target binding; a
	// request without an object (a non-resource URL) has neither.
	Namespace, Resource, Name string
}

type user struct {
	Username string   `json:"username"`
	UID      string   `json:"uid"`
	Groups   []string `json:"groups"`
}

type wire struct {
	Kind             string   `json:"kind"`
	APIVersion       string   `json:"apiVersion"`
	Level            string   `json:"level"`
	AuditID          string   `json:"auditID"`
	Stage            string   `json:"stage"`
	RequestURI       string   `json:"requestURI"`
	Verb             string   `json:"verb"`
	User             user     `json:"user"`
	ImpersonatedUser *user    `json:"impersonatedUser"`
	SourceIPs        []string `json:"sourceIPs"`
	UserAgent        string   `json:"userAgent"`
	ObjectRef        *struct {
		Resource    string `json:"resource"`
		Namespace   string `json:"namespace"`
		Name        string `json:"name"`
		UID         string `json:"uid"`
		APIGroup    string `json:"apiGroup"`
		APIVersion  string `json:"apiVersion"`
		Subresource string `json:"subresource"`
	} `json:"objectRef"`
	ResponseStatus *struct {
		Code int `json:"code"`
	} `json:"responseStatus"`
	RequestObject            json.RawMessage   `json:"requestObject"`
	ResponseObject           json.RawMessage   `json:"responseObject"`
	RequestReceivedTimestamp *time.Time        `json:"requestReceivedTimestamp"`
	StageTimestamp           time.Time         `json:"stageTimestamp"`
	Annotations              map[string]string `json:"annotations"`
}

var stages = map[string]bool{contract.AuditStageReceived: true, contract.AuditStageStarted: true, contract.AuditStageComplete: true, contract.AuditStagePanic: true}

var levels = map[string]bool{"Metadata": true, "Request": true, "RequestResponse": true}

// bound cuts a projected string to the contract's limit; the original
// line keeps the full value.
func bound(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func present(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) > 0 && !bytes.Equal(raw, []byte("null"))
}

func auditUser(u user) contract.AuditUser {
	out := contract.AuditUser{Username: bound(u.Username, 256), UID: bound(u.UID, 128)}
	for _, g := range u.Groups {
		if len(out.Groups) == 32 {
			break
		}
		out.Groups = append(out.Groups, bound(g, 256))
	}
	return out
}

// Parse maps one audit log line.
func Parse(line []byte) (*Event, error) {
	var w wire
	if err := json.Unmarshal(line, &w); err != nil {
		return nil, fmt.Errorf("audit line: %w", err)
	}
	if w.Kind != "Event" || w.APIVersion != "audit.k8s.io/v1" {
		return nil, ErrNotAudit
	}
	switch {
	case w.AuditID == "" || len(w.AuditID) > 64:
		return nil, errors.New("audit event lacks a valid audit ID")
	case !stages[w.Stage]:
		return nil, fmt.Errorf("audit stage %q is not known", w.Stage)
	case !levels[w.Level]:
		return nil, fmt.Errorf("audit level %q is not known", w.Level)
	case w.StageTimestamp.IsZero():
		return nil, errors.New("audit event lacks its stage timestamp")
	}
	a := &contract.AuditEvent{AuditID: w.AuditID, Stage: w.Stage, Level: w.Level, Verb: bound(w.Verb, 32), User: auditUser(w.User),
		StageAt: w.StageTimestamp.UTC(), RequestURI: bound(w.RequestURI, 8192), UserAgent: bound(w.UserAgent, 512),
		HasRequest: present(w.RequestObject), HasResponse: present(w.ResponseObject), Original: append([]byte(nil), line...)}
	if len(a.Original) > contract.MaxAuditOriginal {
		a.Original, a.OriginalTrim = a.Original[:contract.MaxAuditOriginal], true
	}
	if w.ImpersonatedUser != nil {
		u := auditUser(*w.ImpersonatedUser)
		a.Impersonate = &u
	}
	for _, ip := range w.SourceIPs {
		if addr, err := netip.ParseAddr(ip); err == nil && len(a.SourceIPs) < 8 {
			a.SourceIPs = append(a.SourceIPs, addr.String())
		}
	}
	if w.RequestReceivedTimestamp != nil && !w.RequestReceivedTimestamp.IsZero() {
		t := w.RequestReceivedTimestamp.UTC()
		a.RequestAt = &t
	}
	if r := w.ResponseStatus; r != nil && w.Stage != contract.AuditStageReceived && r.Code >= 100 && r.Code <= 599 {
		a.ResponseCode = r.Code
	}
	a.Decision = bound(w.Annotations["authorization.k8s.io/decision"], 32)
	ev := &Event{Audit: a}
	if o := w.ObjectRef; o != nil {
		a.Object = contract.AuditObjectRef{Resource: bound(o.Resource, 128), Subresource: bound(o.Subresource, 128), Namespace: bound(o.Namespace, 63),
			Name: bound(o.Name, 253), APIGroup: bound(o.APIGroup, 253), APIVersion: bound(o.APIVersion, 64), UID: bound(o.UID, 64)}
		ev.Namespace, ev.Resource, ev.Name = a.Object.Namespace, a.Object.Resource, a.Object.Name
	}
	return ev, nil
}

// NativeID identifies one stage of one request: the API server's audit ID
// and the stage.
func NativeID(a *contract.AuditEvent) string { return a.AuditID + "/" + a.Stage }
