package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestRunDispatchesVersionAndCommands(t *testing.T) {
	var called []string
	commands := []Command{{Name: "serve", Summary: "run", Run: func(args []string, _, _ io.Writer) error {
		called = append(called, strings.Join(args, ","))
		return nil
	}}}
	var stdout, stderr bytes.Buffer
	if code := Run("sentry-x", commands, []string{"serve", "-a", "b"}, &stdout, &stderr); code != 0 {
		t.Fatalf("serve exit = %d stderr=%s", code, stderr.String())
	}
	if len(called) != 1 || called[0] != "-a,b" {
		t.Fatalf("serve args = %v", called)
	}
	stdout.Reset()
	if code := Run("sentry-x", commands, []string{"version", "-json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("version exit = %d", code)
	}
	var info map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &info); err != nil || info["component"] != "sentry-x" {
		t.Fatalf("version json = %q (%v)", stdout.String(), err)
	}
}

func TestRunReportsUnknownAndFailingCommands(t *testing.T) {
	commands := []Command{
		{Name: "bad", Run: func([]string, io.Writer, io.Writer) error { return errors.New("boom") }},
		{Name: "misuse", Run: func([]string, io.Writer, io.Writer) error { return ErrUsage }},
	}
	var stdout, stderr bytes.Buffer
	if code := Run("sentry-x", commands, []string{"nope"}, &stdout, &stderr); code != 2 {
		t.Fatalf("unknown exit = %d", code)
	}
	if code := Run("sentry-x", commands, []string{"bad"}, &stdout, &stderr); code != 1 {
		t.Fatalf("failing exit = %d", code)
	}
	if code := Run("sentry-x", commands, []string{"misuse"}, &stdout, &stderr); code != 2 {
		t.Fatalf("usage exit = %d", code)
	}
	if code := Run("sentry-x", commands, nil, &stdout, &stderr); code != 2 {
		t.Fatalf("empty exit = %d", code)
	}
}
