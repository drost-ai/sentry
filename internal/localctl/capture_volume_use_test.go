package localctl

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestOnlyCheckpointedVerifiedStagedPostgresMayUseDataVolume(t *testing.T) {
	const project = "drost-stage"
	const volumeName = project + "_pgdata"
	const source = "/local/volumes/pgdata"
	id := strings.Repeat("a", 64)
	identity := captureIdentity{UID: 999, GID: 999}
	image := capturePostgresImage{id: "pinned-image", entrypoint: []string{"docker-entrypoint.sh"},
		environment: []string{"PGDATA=/var/lib/postgresql/data"}, identity: identity}
	plan := CapturePlan{Installation: "stage", Slice: "drost-stage.slice",
		Postgres: capturePostgresPlan{Command: []string{"postgres", "-c", "listen_addresses="},
			Environment: map[string]string{"POSTGRES_DB": "sentry"},
			Mounts:      []capturePostgresMount{{Type: "volume", Source: volumeName, Destination: "/var/lib/postgresql/data", RW: true}}}}
	volumes := map[string]captureVolume{volumeName: {Name: volumeName, Mountpoint: source}}

	for _, scenario := range []string{"verified staged", "no checkpoint ID", "label-only lookalike", "wrong image",
		"wrong mounted access", "wrong slice", "wrong live cgroup", "wrong live WAL", "wrong effective identity", "same volume via bind", "paused", "extra environment", "user namespace override", "PID namespace override"} {
		t.Run(scenario, func(t *testing.T) {
			row := map[string]any{
				"Id": id, "Image": image.id,
				"State": map[string]any{"Running": true, "Status": "running", "Pid": 1234},
				"Config": map[string]any{"Cmd": plan.Postgres.Command, "Entrypoint": image.entrypoint,
					"Env": []string{"POSTGRES_DB=sentry", "PGDATA=/var/lib/postgresql/data"},
					"Labels": map[string]string{"ai.drost.sentry.installation": plan.Installation,
						"ai.drost.sentry.component": "postgres", "com.docker.compose.project": project,
						"com.docker.compose.service": "postgres"}},
				"HostConfig": map[string]any{"CgroupParent": plan.Slice},
				"Mounts": []map[string]any{{"Type": "volume", "Name": volumeName, "Source": source,
					"Destination": "/var/lib/postgresql/data", "RW": true}},
			}
			expect, actualID := id, id
			liveIdentity := identity
			switch scenario {
			case "no checkpoint ID":
				expect = ""
			case "label-only lookalike":
				actualID = strings.Repeat("b", 64)
				row["Id"] = actualID
			case "wrong image":
				row["Image"] = "other"
			case "wrong mounted access":
				row["Mounts"].([]map[string]any)[0]["RW"] = false
			case "wrong slice":
				row["HostConfig"].(map[string]any)["CgroupParent"] = "other.slice"
			case "wrong effective identity":
				liveIdentity.UID++
			case "same volume via bind":
				mount := row["Mounts"].([]map[string]any)[0]
				mount["Type"], mount["Name"], mount["Source"] = "bind", "", source+"/child"
			case "paused":
				row["State"].(map[string]any)["Paused"] = true
			case "user namespace override":
				row["HostConfig"].(map[string]any)["UsernsMode"] = "host"
			case "PID namespace override":
				row["HostConfig"].(map[string]any)["PidMode"] = "host"
			case "extra environment":
				row["Config"].(map[string]any)["Env"] = []string{"POSTGRES_DB=sentry",
					"PGDATA=/var/lib/postgresql/data", "POSTGRES_HOST_AUTH_METHOD=trust"}
			}
			probe := captureProbe{stagedPostgresID: expect, stagedSlicePath: "/drost.slice/drost-stage.slice",
				processInSlice: func(pid int, slice string) error {
					if pid != 1234 || slice != "/drost.slice/drost-stage.slice" || scenario == "wrong live cgroup" {
						return fmt.Errorf("postgres is outside the reviewed live slice")
					}
					return nil
				}, docker: func(_ context.Context, args ...string) ([]byte, error) {
					switch args[0] {
					case "ps":
						return []byte(actualID + "\n"), nil
					case "inspect":
						return json.Marshal([]map[string]any{row})
					case "exec":
						if args[1] == expect && args[2] == "/usr/bin/timeout" {
							if scenario == "wrong live WAL" {
								return []byte("/var/lib/postgresql/data\n/var/lib/postgresql/external-wal\n"), nil
							}
							return []byte("/var/lib/postgresql/data\n/var/lib/postgresql/data/pg_wal\n"), nil
						}
						if args[3] != expect || args[len(args)-1] != "/proc/1/status" {
							return nil, fmt.Errorf("unexpected staged identity probe: %v", args)
						}
						return []byte(fmt.Sprintf("Uid: 0 %d 0 0\nGid: 0 %d 0 0\n", liveIdentity.UID, liveIdentity.GID)), nil
					default:
						return nil, fmt.Errorf("unexpected Docker action: %v", args)
					}
				}}
			got, err := checkCaptureVolumeUsers(t.Context(), probe, project, plan, image, volumes)
			if scenario == "verified staged" {
				if err != nil || got != id {
					t.Fatalf("owned staged verification: %q %v", got, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "live container uses") {
				t.Fatalf("unsafe existing PostgreSQL volume user was admitted: %q %v", got, err)
			}
		})
	}
}

func TestStagedPostgresRecheckRequiresItsJournalAndPriorReceipt(t *testing.T) {
	plan := CapturePlan{Digest: strings.Repeat("1", 64), ObservingPlanSHA256: strings.Repeat("2", 64),
		ReleaseManifestSHA256: strings.Repeat("3", 64)}
	stage := captureTransition{Phase: captureStageIntent, Binding: capturePlacementBinding{
		PlanSHA256: plan.Digest, ObservingPlanSHA256: plan.ObservingPlanSHA256, ReleaseSHA256: plan.ReleaseManifestSHA256},
		BindingSHA256: strings.Repeat("4", 64), StagedPostgresID: strings.Repeat("5", 64)}
	prior := &CapturePlacement{BindingSHA256: stage.BindingSHA256}
	if got, err := stagedPostgresForRecheck(plan, prior, &stage); err != nil || got != stage.StagedPostgresID {
		t.Fatalf("durably recorded stage intent did not bind its live ID: %q %v", got, err)
	}
	if _, err := stagedPostgresForRecheck(plan, nil, &stage); err == nil {
		t.Fatal("accepted a stage without its earlier placement receipt")
	}
	stage.Phase = captureRollback
	if _, err := stagedPostgresForRecheck(plan, prior, &stage); err == nil {
		t.Fatal("accepted startup during rollback")
	}
}
