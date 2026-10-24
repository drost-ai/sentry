package testenv

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync"

	"github.com/drost-ai/sentry/internal/contract"
)

// ContractChecker wraps the platform API handler and validates every live
// response against the published contract: the route's success status and
// response schema, or the error envelope with a code the route documents and
// the HTTP status that code maps to. Violations fail the test at cleanup.
type ContractChecker struct {
	mu         sync.Mutex
	violations []string
	checked    map[string]int
}

func newContractChecker() *ContractChecker { return &ContractChecker{checked: map[string]int{}} }

// Checked returns how many responses were validated per route ID.
func (c *ContractChecker) Checked() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]int{}
	for k, v := range c.checked {
		out[k] = v
	}
	return out
}

// Violations returns recorded violations.
func (c *ContractChecker) Violations() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.violations...)
}

func (c *ContractChecker) fail(format string, args ...any) {
	c.mu.Lock()
	c.violations = append(c.violations, fmt.Sprintf(format, args...))
	c.mu.Unlock()
}

type capturingWriter struct {
	http.ResponseWriter
	status int
	buf    bytes.Buffer
	limit  int
}

func (w *capturingWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *capturingWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if w.buf.Len() < w.limit {
		w.buf.Write(p)
	}
	return w.ResponseWriter.Write(p)
}

func (w *capturingWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *capturingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func matchRoute(method, path string) (contract.Route, bool) {
	for _, r := range contract.Routes {
		if r.Method != method {
			continue
		}
		ps, xs := strings.Split(r.Path, "/"), strings.Split(path, "/")
		if len(ps) != len(xs) {
			continue
		}
		ok := true
		for i := range ps {
			if strings.HasPrefix(ps[i], "{") {
				ok = ok && xs[i] != ""
			} else if ps[i] != xs[i] {
				ok = false
			}
		}
		if ok {
			return r, true
		}
	}
	return contract.Route{}, false
}

// Wrap returns the checking handler.
func (c *ContractChecker) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route, known := matchRoute(r.Method, r.URL.Path)
		cw := &capturingWriter{ResponseWriter: w, limit: 64 << 20}
		defer func() {
			if v := recover(); v != nil {
				// Aborted streams (for example an integrity failure) are
				// intentional; nothing to validate.
				panic(v)
			}
			c.check(route, known, r, cw)
		}()
		next.ServeHTTP(cw, r)
	})
}

func (c *ContractChecker) check(route contract.Route, known bool, r *http.Request, w *capturingWriter) {
	name := r.Method + " " + r.URL.Path
	status := w.status
	if status == 0 {
		status = http.StatusOK
	}
	if !known {
		c.checkError(name, status, w.buf.Bytes(), []contract.ErrorCode{contract.ErrNotFound, contract.ErrMethodNotAllowed})
		return
	}
	c.mu.Lock()
	c.checked[route.ID]++
	c.mu.Unlock()
	if status == route.Status && !route.Unavailable {
		if route.RawResponse || route.Response == nil {
			return
		}
		value := newValue(route.Response)
		if err := json.Unmarshal(w.buf.Bytes(), value); err != nil {
			c.fail("%s (%s): success body is not JSON: %v", name, route.ID, err)
			return
		}
		if v := contract.ValidateDocument(value); len(v) > 0 {
			c.fail("%s (%s): success body violates %T schema: %v", name, route.ID, route.Response, v)
		}
		return
	}
	c.checkError(name+" ("+route.ID+")", status, w.buf.Bytes(), contract.DocumentedErrors(route))
}

func (c *ContractChecker) checkError(name string, status int, body []byte, documented []contract.ErrorCode) {
	var e contract.ErrorBody
	if err := json.Unmarshal(body, &e); err != nil {
		c.fail("%s: status %d with non-JSON body %q", name, status, truncate(body))
		return
	}
	if v := contract.ValidateDocument(e); len(v) > 0 {
		c.fail("%s: error body violates schema: %v", name, v)
	}
	if contract.StatusFor(e.Error.Code) != status {
		c.fail("%s: code %s returned with status %d (contract maps it to %d)", name, e.Error.Code, status, contract.StatusFor(e.Error.Code))
	}
	for _, d := range documented {
		if d == e.Error.Code {
			return
		}
	}
	c.fail("%s: error code %s is not documented for this route", name, e.Error.Code)
}

func newValue(v any) any { return reflect.New(reflect.TypeOf(v)).Interface() }

func truncate(b []byte) string {
	if len(b) > 200 {
		b = b[:200]
	}
	return string(b)
}
