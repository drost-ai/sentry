package store

import (
	"errors"
	"path/filepath"
	"runtime"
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
