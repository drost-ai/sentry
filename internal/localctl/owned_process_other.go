//go:build !linux

package localctl

import "context"

// Strict detached-process migration stop is qualified only with Linux pidfds.
// Development hosts without an equivalent do not receive a numeric-kill fallback.
func probeProcessIdentity(pid int) (*processIdentity, error)           { return nil, errUnverifiableProcess }
func stopVerifiedPlatform(context.Context, *Profile, *pidRecord) error { return errUnverifiableProcess }
func stopVerifiedProcess(context.Context, *pidRecord) error            { return errUnverifiableProcess }
