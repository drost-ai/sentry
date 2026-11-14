package store

import (
	"errors"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"

	"github.com/drost-ai/sentry/internal/catalog"
)

// groupChangedError is catalog.ErrGroupChanged with the source location that
// raised it. The conflict is an expected, retried outcome of optimistic work
// against a group that moved on, raised from dozens of places; when it shows
// up in a worker's log the location is what tells them apart. It carries no
// evidence value, identifier or key.
type groupChangedError struct{ site string }

func (e *groupChangedError) Error() string { return catalog.ErrGroupChanged.Error() }
func (e *groupChangedError) Unwrap() error { return catalog.ErrGroupChanged }

// groupChanged returns catalog.ErrGroupChanged tagged with its caller.
func groupChanged() error {
	_, file, line, ok := runtime.Caller(1)
	if !ok {
		return catalog.ErrGroupChanged
	}
	return &groupChangedError{site: filepath.Base(file) + ":" + strconv.Itoa(line)}
}

// GroupChangedSite returns where a group-changed conflict was raised in the
// store ("file.go:line"), or "" when err is not one or carries no location.
func GroupChangedSite(err error) string {
	var e *groupChangedError
	if errors.As(err, &e) {
		return e.site
	}
	return ""
}

// GroupChangedSites returns every distinct place in the store that raised a
// group-changed conflict inside err, which may join many errors (one per
// group a worker tried), as "file.go:line xN", most frequent first.
func GroupChangedSites(err error) []string {
	counts := map[string]int{}
	var walk func(error)
	walk = func(e error) {
		if e == nil {
			return
		}
		if g, ok := e.(*groupChangedError); ok {
			counts[g.site]++
			return
		}
		switch u := e.(type) {
		case interface{ Unwrap() []error }:
			for _, inner := range u.Unwrap() {
				walk(inner)
			}
		case interface{ Unwrap() error }:
			walk(u.Unwrap())
		}
	}
	walk(err)
	sites := make([]string, 0, len(counts))
	for site := range counts {
		sites = append(sites, site)
	}
	sort.Slice(sites, func(i, j int) bool {
		if counts[sites[i]] != counts[sites[j]] {
			return counts[sites[i]] > counts[sites[j]]
		}
		return sites[i] < sites[j]
	})
	for i, site := range sites {
		sites[i] = site + " x" + strconv.Itoa(counts[site])
	}
	return sites
}
