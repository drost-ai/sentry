package discovery

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/preview"
)

// readOnly are the only docker commands discovery may run.
var readOnly = map[string]bool{"info": true, "compose ls": true, "compose version": true, "ps": true, "inspect": true, "network inspect": true, "volume ls": true}

func fakeRunner(t *testing.T, calls *[]string, info string) Runner {
	return func(_ context.Context, args ...string) ([]byte, error) {
		key := args[0]
		if key == "compose" || key == "network" || key == "volume" {
			key += " " + args[1]
		}
		if !readOnly[key] {
			t.Fatalf("discovery ran docker %s", strings.Join(args, " "))
		}
		*calls = append(*calls, key)
		switch key {
		case "info":
			return []byte(info), nil
		case "compose version":
			return []byte("v2.29.1\n"), nil
		case "compose ls":
			return []byte(`[{"Name":"shop","Status":"running(2)","ConfigFiles":"/srv/shop/compose.yaml"}]`), nil
		case "ps":
			return []byte("c1\nc2\n"), nil
		case "inspect":
			return []byte(`[
{"Id":"c1","Image":"sha256:aa","Config":{"Image":"shop/web:1","ExposedPorts":{"8080/tcp":{}},"Labels":{"com.docker.compose.service":"web","com.docker.compose.project.working_dir":"/srv/shop"}},
 "State":{"Status":"running","Health":{"Status":"healthy"}},"HostConfig":{"NetworkMode":"shop_default"},
 "NetworkSettings":{"Ports":{"8080/tcp":[{"HostIp":"0.0.0.0","HostPort":"80"}]},"Networks":{"shop_default":{"Aliases":["web"]}}},
 "Mounts":[{"Type":"volume","Name":"shop_data","Destination":"/data","RW":true}]},
{"Id":"c2","Image":"sha256:bb","Config":{"Image":"redis:7","ExposedPorts":{"6379/tcp":{}},"Labels":{"com.docker.compose.service":"cache"}},
 "State":{"Status":"running"},"HostConfig":{"NetworkMode":"host"},"NetworkSettings":{"Ports":{},"Networks":{}},"Mounts":[]}]`), nil
		case "network inspect":
			return []byte(`[{"Name":"shop_default","Driver":"bridge","Internal":false,"IPAM":{"Config":[{"Subnet":"172.20.0.0/16"}]},"Labels":{"com.docker.compose.project":"shop"}}]`), nil
		case "volume ls":
			return []byte("shop_data local\n"), nil
		}
		return nil, errors.New("unexpected")
	}
}

const linuxInfo = `{"ServerVersion":"27.3.1","OperatingSystem":"Ubuntu 22.04.3 LTS","KernelVersion":"6.8.0-138-generic","Architecture":"x86_64","NCPU":8,"MemTotal":17179869184,"Driver":"overlay2","CgroupVersion":"2","DockerRootDir":"/nonexistent-docker-root","SecurityOptions":["name=seccomp,profile=builtin","name=cgroupns"]}`

// E04-A08/A10: discovery reads only and reports the application, its
// exposure and the unsupported pieces specifically.
func TestDiscoverReadsOnlyAndDiagnoses(t *testing.T) {
	var calls []string
	rep, err := Discover(context.Background(), Options{Project: "shop", Runner: fakeRunner(t, &calls, linuxInfo)})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Host.Arch != "amd64" || rep.Host.ComposeVersion != "2.29.1" || rep.Eligibility.Platform != "linux-amd64" {
		t.Fatalf("host %+v eligibility %+v", rep.Host, rep.Eligibility)
	}
	if rep.Eligibility.Status == StatusIneligible {
		t.Fatalf("eligible host reported ineligible: %v", rep.Eligibility.Reasons)
	}
	p := rep.Projects[0]
	if p.WorkingDir != "/srv/shop" || len(p.Services) != 2 || len(p.Networks) != 1 || p.Volumes[0].Name != "shop_data" {
		t.Fatalf("project %+v", p)
	}
	web := p.Services[1]
	if web.Name != "web" || web.Published[0].HostPort != "80" || web.Networks[0].Name != "shop_default" || web.Mounts[0].Name != "shop_data" {
		t.Fatalf("web %+v", web)
	}
	codes := map[string]bool{}
	for _, d := range rep.Diagnostics {
		codes[d.Code+"/"+d.Severity] = true
	}
	for _, want := range []string{"service.published_port/warning", "service.network_mode_host/unsupported", "capacity.disk_unknown/warning"} {
		if !codes[want] {
			t.Errorf("missing diagnostic %s in %v", want, codes)
		}
	}
	if len(rep.Blocking()) == 0 {
		t.Fatal("host networking must block")
	}
}

func TestEligibilityRefusesOutOfContractHosts(t *testing.T) {
	cases := map[string]struct{ info, code string }{
		"old docker": {strings.Replace(linuxInfo, "27.3.1", "24.0.7", 1), "platform.docker_version"},
		"rootless":   {strings.Replace(linuxInfo, `"name=cgroupns"`, `"name=rootless"`, 1), "platform.rootless"},
		"cgroup v1":  {strings.Replace(linuxInfo, `"CgroupVersion":"2"`, `"CgroupVersion":"1"`, 1), "platform.cgroup"},
		"riscv":      {strings.Replace(linuxInfo, "x86_64", "riscv64", 1), "platform.arch"},
		"small":      {strings.Replace(linuxInfo, `"MemTotal":17179869184`, `"MemTotal":1073741824`, 1), "capacity.memory"},
		"vfs":        {strings.Replace(linuxInfo, `"Driver":"overlay2"`, `"Driver":"vfs"`, 1), "platform.storage_driver"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var calls []string
			rep, err := Discover(context.Background(), Options{Runner: fakeRunner(t, &calls, tc.info)})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Eligibility.Status != StatusIneligible {
				t.Fatalf("status %s", rep.Eligibility.Status)
			}
			found := false
			for _, d := range rep.Diagnostics {
				found = found || (d.Code == tc.code && d.Severity == "unsupported" && d.Repair != "")
			}
			if !found {
				t.Fatalf("no %s diagnostic: %+v", tc.code, rep.Diagnostics)
			}
		})
	}
	var calls []string
	rep, _ := Discover(context.Background(), Options{Runner: fakeRunner(t, &calls, strings.Replace(linuxInfo, "Ubuntu 22.04.3 LTS", "Docker Desktop", 1))})
	if rep.Eligibility.Status != StatusDevelopmentOnly || rep.Host.HostClass != "docker_desktop_vm" {
		t.Fatalf("Docker Desktop: %+v", rep.Eligibility)
	}
}

// Docker Engine 29 uses the containerd image store by default, which
// reports its overlayfs snapshotter as the storage driver: a host with it
// is eligible like one with the classic overlay2 driver (contract
// 2026-11-16.1; first found on the deployed-topology host).
func TestEligibilityAcceptsTheContainerdImageStore(t *testing.T) {
	info := strings.Replace(strings.Replace(linuxInfo, `"Driver":"overlay2"`, `"Driver":"overlayfs"`, 1), "27.3.1", "29.1.3", 1)
	var calls []string
	rep, err := Discover(context.Background(), Options{Runner: fakeRunner(t, &calls, info)})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Eligibility.Status == StatusIneligible {
		t.Fatalf("containerd image store refused: %+v", rep.Eligibility)
	}
	for _, d := range rep.Diagnostics {
		if d.Code == "platform.storage_driver" {
			t.Fatalf("storage driver diagnosed: %+v", d)
		}
	}
}

func TestDiscoverySupportRequiresCurrentEligibility(t *testing.T) {
	const qualified = "linux-amd64/ubuntu-22.04.3/docker-27.3.1/compose-2.24.2"
	const development = "linux-arm64/docker-desktop/docker-20.10.14/compose-2.5.0"
	desktop := strings.NewReplacer("Ubuntu 22.04.3 LTS", "Docker Desktop",
		"27.3.1", "20.10.14", "x86_64", "aarch64").Replace(linuxInfo)
	for _, tc := range []struct {
		name, info, compose, status, support, tuple, diagnostic string
	}{
		{"qualified", linuxInfo, "2.24.2", StatusEligibleUnqualified, preview.LevelCustomerQualified, qualified, "platform.eligible"},
		{"same tuple with low memory", strings.Replace(linuxInfo, "17179869184", "1073741824", 1), "2.24.2",
			StatusIneligible, preview.LevelBuilt, "", "capacity.memory"},
		{"same tuple with low CPU", strings.Replace(linuxInfo, `"NCPU":8`, `"NCPU":1`, 1), "2.24.2",
			StatusIneligible, preview.LevelBuilt, "", "capacity.cpus"},
		{"same tuple with rootless engine", strings.Replace(linuxInfo, "name=cgroupns", "name=rootless", 1), "2.24.2",
			StatusIneligible, preview.LevelBuilt, "", "platform.rootless"},
		{"containerd storage", strings.Replace(linuxInfo, "overlay2", "overlayfs", 1), "2.24.2",
			StatusEligibleUnqualified, preview.LevelEligible, "", "platform.eligible"},
		{"development host", desktop, "2.5.0", StatusDevelopmentOnly, preview.LevelDevelopmentTested, development, "platform.docker_version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			base := fakeRunner(t, &calls, tc.info)
			runner := func(ctx context.Context, args ...string) ([]byte, error) {
				if len(args) > 1 && args[0] == "compose" && args[1] == "version" {
					return []byte(tc.compose), nil
				}
				return base(ctx, args...)
			}
			rep, err := Discover(context.Background(), Options{Runner: runner})
			if err != nil {
				t.Fatal(err)
			}
			support := rep.Eligibility.Support
			if rep.Eligibility.Status != tc.status || support == nil || support.Level != tc.support || support.MatchingTuple != tc.tuple {
				t.Fatalf("eligibility: %+v support: %+v", rep.Eligibility, support)
			}
			var explained, displayed bool
			for _, diagnostic := range rep.Diagnostics {
				explained = explained || diagnostic.Code == tc.diagnostic
				displayed = displayed || diagnostic.Code == "platform.support" && strings.Contains(diagnostic.Message, support.Statement)
			}
			if !explained || !displayed {
				t.Fatalf("missing status or support diagnostic: %+v", rep.Diagnostics)
			}
		})
	}
}

// E04-A08 against the real engine: nothing changes.
func TestDiscoverChangesNothingOnTheEngine(t *testing.T) {
	if testing.Short() {
		t.Skip("docker")
	}
	if exec.Command("docker", "info").Run() != nil {
		t.Skip("docker engine not available")
	}
	// Other workloads share this engine, so the comparison covers the
	// projects discovery inspects in detail (the repository's examples).
	owned := []string{"gitea-example", "ntfy-example"}
	snapshot := func() string {
		var b strings.Builder
		for _, proj := range owned {
			f := "label=com.docker.compose.project=" + proj
			for _, args := range [][]string{{"ps", "-a", "--no-trunc", "--filter", f, "--format", "{{.ID}} {{.State}} {{.Ports}}"}, {"network", "ls", "-q", "--filter", f}, {"volume", "ls", "-q", "--filter", f}} {
				out, _ := exec.Command("docker", args...).Output()
				b.Write(out)
			}
		}
		return b.String()
	}
	before := snapshot()
	rep, err := Discover(context.Background(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	// Probes send traffic, so only the repository's own example
	// applications are probed; other projects are only listed.
	for _, p := range rep.Projects {
		if p.Name != owned[0] && p.Name != owned[1] {
			continue
		}
		if _, err := Discover(context.Background(), Options{Project: p.Name, Probe: true}); err != nil {
			t.Fatal(err)
		}
	}
	if after := snapshot(); after != before {
		t.Fatalf("the engine changed during discovery\nbefore:\n%s\nafter:\n%s", before, after)
	}
}
