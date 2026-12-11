package action

import (
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func shapeEntry(method, path string, seen int64, last time.Time) contract.RouteShapeEntry {
	return contract.RouteShapeEntry{Method: method, CanonicalPath: path, TotalSeen: seen, Status2xx: seen, LastSeenAt: last}
}

// A gateway reports its most recent requests. After a restart that is almost
// nothing, and it must not replace what was known of every route.
func TestRouteShapesKeepTheFullestWindowOfEachRoute(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	held := []contract.RouteShapeEntry{
		shapeEntry("GET", "/api/items", 400, now.Add(-10*time.Minute)),
		shapeEntry("POST", "/api/upload", 30, now.Add(-20*time.Minute)),
		shapeEntry("GET", "/api/old", 9, now.Add(-25*time.Hour)),
	}
	// The gateway restarted: one request to a route already known, one to a new route.
	reported := []contract.RouteShapeEntry{
		shapeEntry("GET", "/api/items", 1, now),
		shapeEntry("GET", "/api/search", 1, now),
	}
	got := mergeRouteShapes(held, reported, now)
	if len(got) != 3 {
		t.Fatalf("routes: %+v", got)
	}
	want := []struct {
		path string
		seen int64
		last time.Time
	}{
		{"/api/items", 400, now},                        // the fuller window stays, and the route is known to be current
		{"/api/search", 1, now},                         // a route seen for the first time
		{"/api/upload", 30, now.Add(-20 * time.Minute)}, // not in the new window, and not forgotten
	}
	for i, w := range want {
		if got[i].CanonicalPath != w.path || got[i].TotalSeen != w.seen || !got[i].LastSeenAt.Equal(w.last) {
			t.Fatalf("route %d: %+v, want %+v", i, got[i], w)
		}
	}
	// A fuller window replaces the one held, whole: counts are of one window, never added up.
	got = mergeRouteShapes(got, []contract.RouteShapeEntry{shapeEntry("GET", "/api/items", 512, now)}, now)
	if got[0].TotalSeen != 512 || got[0].Status2xx != 512 {
		t.Fatalf("a fuller window did not replace the one held: %+v", got[0])
	}
}

func TestRouteShapesAreBoundedAndTheLeastRecentGoFirst(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	var held []contract.RouteShapeEntry
	for i := 0; i < contract.MaxRouteShapes; i++ {
		held = append(held, shapeEntry("GET", fmt.Sprintf("/api/r%03d", i), 5, now.Add(-time.Duration(i+1)*time.Minute)))
	}
	got := mergeRouteShapes(held, []contract.RouteShapeEntry{shapeEntry("GET", "/api/new", 1, now)}, now)
	if len(got) != contract.MaxRouteShapes {
		t.Fatalf("kept %d routes", len(got))
	}
	names := map[string]bool{}
	for _, r := range got {
		names[r.CanonicalPath] = true
	}
	oldest := fmt.Sprintf("/api/r%03d", contract.MaxRouteShapes-1)
	if !names["/api/new"] || names[oldest] || !names["/api/r000"] {
		t.Fatalf("the route seen longest ago should have been left out: new=%v oldest=%v newest=%v", names["/api/new"], names[oldest], names["/api/r000"])
	}
	snap := contract.RouteShapeSnapshot{Format: contract.FormatRouteShapeSnapshot, Target: "demo-web", Routes: got}
	if err := snap.Validate(); err != nil {
		t.Fatalf("what is kept must be a valid snapshot: %v", err)
	}
}
