package localctl

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestComposePostgresReadinessRejectsTemporaryBootstrapServer(t *testing.T) {
	for _, tc := range []struct {
		name, init, children, main string
		accepts, want              bool
	}{
		{"bootstrap socket already accepts", "bash", "", "", true, false},
		{"final server", "postgres", "", "", true, true},
		{"final server not yet accepting", "postgres", "", "", false, false},
		{"init with bootstrap and adopted temporary server", "docker-init", "7 48", "bash", true, false},
		{"init with final main server", "docker-init", "7", "postgres", true, true},
		{"tini with final main server", "tini", "7", "postgres", true, true},
		{"init without main process", "docker-init", "", "", true, false},
		{"missing process information", "", "", "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			write := func(name, value string) {
				t.Helper()
				p := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(value+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.init != "" {
				write("proc/1/comm", tc.init)
			}
			write("proc/1/task/1/children", tc.children)
			write("proc/7/comm", tc.main)
			write("proc/48/comm", "postgres")
			bin := filepath.Join(root, "bin")
			if err := os.Mkdir(bin, 0700); err != nil {
				t.Fatal(err)
			}
			result := "0"
			if !tc.accepts {
				result = "1"
			}
			// Probe execution also binds the original private socket/owner/db.
			probe := "#!/bin/sh\n[ \"$*\" = '-h /var/run/postgresql -U sentry_owner -d sentry' ] || exit 9\nexit " + result + "\n"
			if err := os.WriteFile(filepath.Join(bin, "pg_isready"), []byte(probe), 0700); err != nil {
				t.Fatal(err)
			}
			script := strings.ReplaceAll(composePostgresReady, "/proc/", filepath.Join(root, "proc")+"/")
			cmd := exec.Command("sh", "-c", script)
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			err := cmd.Run()
			if (err == nil) != tc.want {
				t.Fatalf("ready=%v, want=%v: %v", err == nil, tc.want, err)
			}
		})
	}
}
