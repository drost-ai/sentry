package gateway

import (
	"context"
	"sort"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway/capture"
)

func (g *Gateway) runRouteShapeReporter(ctx context.Context) {
	if g.Capture == nil || g.Executor == nil {
		return
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var lastCount int64
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cur := g.Capture.Stats.Requests.Load()
			if cur == 0 || cur == lastCount {
				continue
			}
			recent := g.Capture.RecentShapes(2048)
			if len(recent) == 0 {
				continue
			}
			snap := AggregateRouteShapes(g.Config.Target, recent)
			reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			err := g.Executor.ReportRouteShapes(reqCtx, snap)
			cancel()
			if err == nil {
				lastCount = cur
			}
		}
	}
}

// AggregateRouteShapes summarizes sanitized in-memory request shapes by (method, canonical_path).
func AggregateRouteShapes(target string, shapes []capture.RequestShape) contract.RouteShapeSnapshot {
	type key struct {
		method string
		path   string
	}
	type agg struct {
		entry  contract.RouteShapeEntry
		qkeys  map[string]bool
		ctypes map[string]bool
	}
	byRoute := make(map[key]*agg)
	for _, s := range shapes {
		if s.Method == "" || s.CanonicalPath == "" || s.CanonicalPath[0] != '/' {
			continue
		}
		k := key{method: s.Method, path: s.CanonicalPath}
		a, ok := byRoute[k]
		if !ok {
			if len(byRoute) >= 128 {
				continue
			}
			a = &agg{
				entry: contract.RouteShapeEntry{
					Method:        s.Method,
					CanonicalPath: s.CanonicalPath,
					LastSeenAt:    s.ObservedAt,
				},
				qkeys:  make(map[string]bool),
				ctypes: make(map[string]bool),
			}
			byRoute[k] = a
		}
		a.entry.TotalSeen++
		switch {
		case s.Status >= 200 && s.Status < 300:
			a.entry.Status2xx++
		case s.Status >= 400 && s.Status < 500:
			a.entry.Status4xx++
		case s.Status >= 500:
			a.entry.Status5xx++
		}
		if s.ObservedAt.After(a.entry.LastSeenAt) {
			a.entry.LastSeenAt = s.ObservedAt
		}
		for _, qk := range s.QueryKeys {
			if qk != "" && len(a.qkeys) < 32 {
				a.qkeys[qk] = true
			}
		}
		if s.ContentType != "" && len(a.ctypes) < 16 {
			a.ctypes[s.ContentType] = true
		}
	}

	routes := make([]contract.RouteShapeEntry, 0, len(byRoute))
	for _, a := range byRoute {
		for qk := range a.qkeys {
			a.entry.QueryKeys = append(a.entry.QueryKeys, qk)
		}
		sort.Strings(a.entry.QueryKeys)
		for ct := range a.ctypes {
			a.entry.ContentTypes = append(a.entry.ContentTypes, ct)
		}
		sort.Strings(a.entry.ContentTypes)
		routes = append(routes, a.entry)
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].CanonicalPath != routes[j].CanonicalPath {
			return routes[i].CanonicalPath < routes[j].CanonicalPath
		}
		return routes[i].Method < routes[j].Method
	})
	return contract.RouteShapeSnapshot{
		Format:    contract.FormatRouteShapeSnapshot,
		Target:    target,
		UpdatedAt: time.Now().UTC(),
		Routes:    routes,
	}
}
