package console

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
)

const maxSensorRows = 60

// PlaneView is the coverage of one evidence plane on one node.
type PlaneView struct {
	Plane       string     `json:"plane"`
	State       string     `json:"state"`
	Reason      string     `json:"reason,omitempty"`
	LastEventAt *time.Time `json:"last_event_at,omitempty"`
	Gaps        int64      `json:"gaps"`
	LostKnown   int64      `json:"lost_known"`
}

// SensorNode is one sensor source: a node, or the cluster for audit records.
type SensorNode struct {
	Node     string      `json:"node"`
	Producer string      `json:"producer"`
	Planes   []PlaneView `json:"planes"`
}

// SensorRecord is one projected sensor record.
type SensorRecord struct {
	EvidenceID string    `json:"evidence_id"`
	Time       time.Time `json:"time"`
	Plane      string    `json:"plane"`
	Kind       string    `json:"kind"`
	Node       string    `json:"node"`
	Workload   string    `json:"workload"`
	Text       string    `json:"text"`
}

// SensorsPage is the sensor coverage of the target and its latest records.
// Unavailable carries the API's reason when the platform cannot serve
// sensor data to this principal.
type SensorsPage struct {
	Target      string         `json:"target"`
	Unavailable string         `json:"unavailable,omitempty"`
	Nodes       []SensorNode   `json:"nodes"`
	Records     []SensorRecord `json:"records"`
	// PerSecond is the record rate over the last three seconds; Partial is
	// set when those seconds held more records than the console read.
	// WindowSeconds is how far back the listed records and ByPlane reach.
	PerSecond     float64        `json:"per_second"`
	WindowSeconds int            `json:"window_seconds"`
	Partial       bool           `json:"partial"`
	ByPlane       map[string]int `json:"by_plane"`
}

func sensorText(obs contract.SensorObservation) string {
	switch {
	case obs.Process != nil:
		name := obs.Process.Binary
		if name == "" {
			name = obs.Process.BinaryName
		}
		if obs.Kind == "process_exit" {
			if obs.Process.Status != nil {
				return fmt.Sprintf("exit %s, status %d", name, *obs.Process.Status)
			}
			return "exit " + name
		}
		return "exec " + name
	case obs.File != nil:
		return obs.File.Operation + " " + obs.File.Path + " (" + obs.File.Result + ")"
	case obs.Log != nil:
		return fmt.Sprintf("%s, %d bytes", obs.Log.Stream, obs.Log.Bytes)
	case obs.Audit != nil:
		text := obs.Audit.Verb + " by " + obs.Audit.Username
		if obs.Audit.ResponseCode != 0 {
			text += fmt.Sprintf(" (%d)", obs.Audit.ResponseCode)
		}
		return text
	}
	return strings.ReplaceAll(obs.Kind, "_", " ")
}

func sensorWorkload(w *contract.WorkloadRef) string {
	if w == nil || w.Namespace == "" {
		return ""
	}
	out := w.Namespace
	if w.PodName != "" {
		out += "/" + w.PodName
	}
	return out
}

// Sensors builds the sensors page.
func (p *Pages) Sensors(ctx context.Context) (SensorsPage, error) {
	page := SensorsPage{Target: p.Target, Nodes: []SensorNode{}, Records: []SensorRecord{}, ByPlane: map[string]int{}}
	var coverage contract.SensorCoverage
	if err := p.API.Do(ctx, "GET", "/v1/sensor/coverage?target="+url.QueryEscape(p.Target), nil, &coverage); err != nil {
		if code := apiclient.Code(err); code != "" {
			page.Unavailable = string(code)
			return page, nil
		}
		return page, err
	}
	for _, src := range coverage.Sources {
		node := SensorNode{Node: src.NodeName, Producer: src.Producer, Planes: []PlaneView{}}
		if node.Node == "" {
			node.Node = "cluster"
		}
		for _, pl := range src.Planes {
			node.Planes = append(node.Planes, PlaneView{Plane: pl.Plane, State: pl.State, Reason: pl.Reason, LastEventAt: pl.LastEventAt, Gaps: pl.Gaps, LostKnown: pl.LostKnown})
		}
		page.Nodes = append(page.Nodes, node)
	}
	sort.Slice(page.Nodes, func(i, j int) bool {
		return page.Nodes[i].Node+page.Nodes[i].Producer < page.Nodes[j].Node+page.Nodes[j].Producer
	})
	if len(page.Nodes) == 0 {
		return page, nil
	}

	// The rate comes from the last few seconds. The rows come from the
	// narrowest window that fills the table, because the API returns
	// records oldest first.
	now := time.Now().UTC()
	for i, window := range []int{3, 30, 300} {
		since := now.Add(-time.Duration(window) * time.Second)
		query := contract.SensorQuery{Target: p.Target, Since: &since, Limit: 500}
		var all []contract.SensorObservation
		partial := false
		for pageNo := 0; pageNo < 3; pageNo++ {
			var out contract.SensorObservationPage
			if err := p.API.Do(ctx, "POST", "/v1/sensor/observations/query", query, &out); err != nil {
				if code := apiclient.Code(err); code != "" {
					page.Unavailable = string(code)
					return page, nil
				}
				return page, err
			}
			all = append(all, out.Observations...)
			if out.Next == "" {
				break
			}
			query.After, partial = out.Next, pageNo == 2
		}
		if i == 0 {
			page.PerSecond, page.Partial = float64(len(all))/float64(window), partial
		}
		page.WindowSeconds = window
		page.Records, page.ByPlane = page.Records[:0], map[string]int{}
		for _, obs := range all {
			page.ByPlane[obs.Plane]++
		}
		if len(all) > maxSensorRows {
			all = all[len(all)-maxSensorRows:]
		}
		for j := len(all) - 1; j >= 0; j-- {
			obs := all[j]
			page.Records = append(page.Records, SensorRecord{EvidenceID: obs.EvidenceID, Time: obs.Times.ObservedAt.UTC(), Plane: obs.Plane, Kind: obs.Kind,
				Node: obs.Scope.NodeName, Workload: sensorWorkload(obs.Workload), Text: sensorText(obs)})
		}
		if len(page.Records) >= 20 || partial {
			break
		}
	}
	return page, nil
}
