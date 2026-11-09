package localctl

import (
	"errors"
	"fmt"
	"path/filepath"
)

type processIdentity struct {
	Boot   string   `json:"boot"`
	Start  string   `json:"start"`
	UID    uint32   `json:"uid"`
	Device uint64   `json:"exe_device"`
	Inode  uint64   `json:"exe_inode"`
	SHA256 string   `json:"exe_sha256"`
	Argv   []string `json:"argv"`
}

var errUnverifiableProcess = errors.New("the process instance cannot be verified safely")

func requirePlatformRole(p *Profile, r *pidRecord) error {
	if r == nil || r.Name != "platform" || r.Identity == nil {
		return fmt.Errorf("%w: missing platform birth identity; legacy records are not adopted automatically", errUnverifiableProcess)
	}
	if filepath.Clean(r.Binary) != filepath.Join(p.Bins(), "sentry-platform") || r.BinarySHA == "" || r.Identity.SHA256 != r.BinarySHA {
		return errUnverifiableProcess
	}
	want := []string{"serve", "-config", filepath.Join(p.Layout().Config, "platform.json")}
	if len(r.Identity.Argv) != len(want)+1 || r.Identity.Argv[0] != r.Binary {
		return errUnverifiableProcess
	}
	for i, arg := range want {
		if r.Identity.Argv[i+1] != arg {
			return errUnverifiableProcess
		}
	}
	if len(r.Args) != len(want) {
		return errUnverifiableProcess
	}
	for i := range want {
		if r.Args[i] != want[i] {
			return errUnverifiableProcess
		}
	}
	return nil
}

func processIdentityMatches(a, b *processIdentity) bool {
	if a == nil || b == nil || a.Boot != b.Boot || a.Start != b.Start || a.UID != b.UID || a.Device != b.Device || a.Inode != b.Inode || a.SHA256 != b.SHA256 || len(a.Argv) != len(b.Argv) {
		return false
	}
	for i := range a.Argv {
		if a.Argv[i] != b.Argv[i] {
			return false
		}
	}
	return true
}
