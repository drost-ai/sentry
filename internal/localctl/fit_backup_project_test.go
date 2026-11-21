package localctl

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMaterializedBackupProjectProbeRejectsNestedQuotaAndMissingInheritance(t *testing.T) {
	bin := t.TempDir()
	tools := map[string]string{
		"stat": `#!/bin/sh
case "$2" in
  %m) printf '/mounted\n' ;;
  %d:%m) printf '8:1:/mounted\n' ;;
  *) exit 1 ;;
esac
`,
		"awk": `#!/bin/sh
printf '%s\n' "$FIXTURE_OPTS"
`,
		"lsattr": `#!/bin/sh
case "$3" in
  */base/pgsql_tmp) attrs="$FIXTURE_TEMP" ;;
  */base) attrs="$FIXTURE_BASE" ;;
  *) attrs="$FIXTURE_DATA" ;;
esac
case "$attrs" in *:1) flags='---------------P------';; *) flags='----------------------';; esac
printf '%s %s %s\n' "${attrs%:*}" "$flags" "$3"
`,
	}
	for name, script := range tools {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, data, base, temp, opts string
		stage, ok                    bool
	}{
		{name: "unscoped ext4", data: "0:0", base: "0:0", temp: "0:0", opts: "rw", stage: true, ok: true},
		{name: "root quota but no inheritance", data: "0:0", base: "0:0", temp: "0:0", opts: "rw,prjquota", stage: true},
		{name: "single quota", data: "4:1", base: "4:1", temp: "4:1", opts: "rw,prjquota", stage: true, ok: true},
		{name: "base charged to a tighter project", data: "4:1", base: "5:1", temp: "5:1", opts: "rw,prjquota", stage: true},
		{name: "existing temp directory charged to a tighter project", data: "4:1", base: "4:1", temp: "5:1", opts: "rw,prjquota", stage: true},
		{name: "future temp directory inherits", data: "4:1", base: "4:1", opts: "rw,prjquota", stage: true, ok: true},
		{name: "future temp directory would leave the project", data: "4:1", base: "4:0", opts: "rw,prjquota", stage: true},
		{name: "existing temp files would leave the project", data: "4:1", base: "4:1", temp: "4:0", opts: "rw,prjquota", stage: true},
		{name: "empty inactive fresh volume", data: "4:1", opts: "rw,prjquota", ok: true},
		{name: "missing base on staged database", data: "4:1", opts: "rw,prjquota", stage: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := t.TempDir()
			base := filepath.Join(data, "base")
			if tc.base != "" {
				if err := os.Mkdir(base, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if tc.temp != "" {
				if err := os.Mkdir(filepath.Join(base, "pgsql_tmp"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			requireBase := "0"
			if tc.stage {
				requireBase = "1"
			}
			cmd := exec.CommandContext(t.Context(), "/bin/sh", "-ec", captureBackupProjectProbe, "test", data, requireBase)
			cmd.Env = append(os.Environ(), "PATH="+bin+":/usr/bin:/bin", "FIXTURE_DATA="+tc.data,
				"FIXTURE_BASE="+tc.base, "FIXTURE_TEMP="+tc.temp, "FIXTURE_OPTS="+tc.opts)
			result, err := cmd.CombinedOutput()
			if tc.ok {
				if err != nil || strings.TrimSpace(string(result)) != tc.data {
					t.Fatalf("same quota domain refused: %v %s", err, result)
				}
			} else if err == nil {
				t.Fatalf("unverified quota domain accepted: %s", result)
			}
		})
	}
}
