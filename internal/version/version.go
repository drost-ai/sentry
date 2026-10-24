// Package version reports build identity for every Sentry binary.
package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

// Version is overridden at link time by the Makefile
// (-X github.com/drost-ai/sentry/internal/version.Version=...).
var Version = "0.0.0-dev"

// Info describes the running binary without exposing host-specific paths.
type Info struct {
	Component string `json:"component"`
	Version   string `json:"version"`
	Revision  string `json:"revision,omitempty"`
	Modified  bool   `json:"modified,omitempty"`
	GoVersion string `json:"go_version"`
}

// Get returns build information for the named component.
func Get(component string) Info {
	info := Info{Component: component, Version: Version, GoVersion: runtime.Version()}
	if build, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range build.Settings {
			switch setting.Key {
			case "vcs.revision":
				info.Revision = setting.Value
			case "vcs.modified":
				info.Modified = setting.Value == "true"
			}
		}
	}
	return info
}

func (i Info) String() string {
	revision := i.Revision
	if revision == "" {
		revision = "unknown"
	} else if len(revision) > 12 {
		revision = revision[:12]
	}
	if i.Modified {
		revision += "+modified"
	}
	return fmt.Sprintf("%s %s (%s, %s)", i.Component, i.Version, revision, i.GoVersion)
}
