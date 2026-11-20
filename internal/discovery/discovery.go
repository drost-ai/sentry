// Package discovery inspects a Docker host and its Compose applications
// without changing anything (E04 CP-04). It reads the engine, Compose
// projects, containers, published ports, networks and volumes through the
// docker CLI, optionally probes the selected application's published
// ports with a TLS handshake or an HTTP HEAD request, and reports the
// host's eligibility against the frozen preview contract with specific
// diagnostics. It never reads environment values, file contents of
// volumes or anything that could hold a secret, and it never creates,
// starts, stops or connects a container, network or volume.
package discovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/preview"
)

// Format identifies a discovery report.
const Format = "drost.sentry.discovery.v1"

// InstallationLabel marks containers, networks and volumes that a Sentry
// customer installation owns.
const InstallationLabel = "ai.drost.sentry.installation"

// Report is the read-only discovery result.
type Report struct {
	Format        string         `json:"format"`
	At            time.Time      `json:"at"`
	Host          Host           `json:"host"`
	Eligibility   Eligibility    `json:"eligibility"`
	Projects      []Project      `json:"projects"`
	Installations []Installation `json:"sentry_installations"`
	Diagnostics   []Diagnostic   `json:"diagnostics"`
}

// Host describes the Docker engine and host.
type Host struct {
	DockerVersion  string  `json:"docker_version"`
	ComposeVersion string  `json:"compose_version"`
	OperatingSys   string  `json:"operating_system"`
	Kernel         string  `json:"kernel"`
	Arch           string  `json:"arch"`
	HostClass      string  `json:"host_class"`
	StorageDriver  string  `json:"storage_driver"`
	CgroupVersion  string  `json:"cgroup_version"`
	Rootless       bool    `json:"rootless"`
	CPUs           int     `json:"cpus"`
	MemoryMiB      int     `json:"memory_mib"`
	DockerRootDir  string  `json:"docker_root_dir"`
	FreeDiskGiB    float64 `json:"free_disk_gib"` // -1 when it cannot be measured from here
}

// Eligibility is the host's standing against the preview contract.
type Eligibility struct {
	ContractVersion string   `json:"contract_version"`
	Platform        string   `json:"platform"`
	Status          string   `json:"status"` // eligible_unqualified | development_only | ineligible
	Reasons         []string `json:"reasons"`
	// Support places the host in the release's support matrix: built,
	// eligible, development-tested or qualified on this exact tuple.
	Support *preview.HostSupport `json:"support,omitempty"`
}

// Eligibility statuses: whether the host meets the contract. What evidence
// covers it is Eligibility.Support, from the release's support matrix: a
// combination is qualified only on a tuple a recorded run used.
const (
	StatusEligibleUnqualified = "eligible_unqualified"
	StatusDevelopmentOnly     = "development_only"
	StatusIneligible          = "ineligible"
)

// Project is one Compose project.
type Project struct {
	Name         string            `json:"name"`
	Status       string            `json:"status"`
	WorkingDir   string            `json:"working_dir,omitempty"`
	ConfigFiles  []string          `json:"config_files"`
	ConfigSHA256 map[string]string `json:"config_sha256,omitempty"`
	Services     []Service         `json:"services"`
	Networks     []Network         `json:"networks"`
	Volumes      []Volume          `json:"volumes"`
	Installation string            `json:"sentry_installation,omitempty"`
}

// Service is a Compose service and its containers.
type Service struct {
	Name         string          `json:"name"`
	Image        string          `json:"image"`
	ImageID      string          `json:"image_id"`
	Containers   int             `json:"containers"`
	State        string          `json:"state"`
	Health       string          `json:"health,omitempty"`
	NetworkMode  string          `json:"network_mode"`
	ExposedPorts []string        `json:"exposed_ports"`
	Published    []PublishedPort `json:"published_ports"`
	Networks     []ServiceNet    `json:"networks"`
	Mounts       []Mount         `json:"mounts"`
	User         string          `json:"user,omitempty"`
	Probes       []Probe         `json:"probes,omitempty"`
}

// PublishedPort is a host port binding.
type PublishedPort struct {
	HostIP        string `json:"host_ip"`
	HostPort      string `json:"host_port"`
	ContainerPort string `json:"container_port"`
	Protocol      string `json:"protocol"`
}

// ServiceNet is a network a service's container is attached to.
type ServiceNet struct {
	Name    string   `json:"name"`
	Aliases []string `json:"aliases"`
}

// Mount is a mount point (never its contents).
type Mount struct {
	Type        string `json:"type"`
	Name        string `json:"name,omitempty"`
	Destination string `json:"destination"`
	ReadOnly    bool   `json:"read_only"`
}

// Network is a Docker network used by a project.
type Network struct {
	Name     string   `json:"name"`
	Driver   string   `json:"driver"`
	Internal bool     `json:"internal"`
	Subnets  []string `json:"subnets"`
	Owner    string   `json:"owner_project,omitempty"`
}

// Volume is a named volume of a project.
type Volume struct {
	Name   string `json:"name"`
	Driver string `json:"driver"`
}

// Probe is what a published port answered.
type Probe struct {
	Address    string `json:"address"`
	TLS        bool   `json:"tls"`
	TLSVersion string `json:"tls_version,omitempty"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Installation is an existing Sentry customer installation.
type Installation struct {
	Name     string   `json:"name"`
	Projects []string `json:"projects"`
}

// Diagnostic is one finding. Severity "unsupported" and "error" stop a
// plan; "warning" needs an explicit choice; "info" explains.
type Diagnostic struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Subject  string `json:"subject,omitempty"`
	Message  string `json:"message"`
	Repair   string `json:"repair,omitempty"`
}

// Options select what to inspect.
type Options struct {
	// Project limits service detail and probing to one project; empty
	// lists every project without probing.
	Project string
	// Probe sends a TLS handshake or HTTP HEAD to the project's published
	// ports from this host.
	Probe bool
	// Runner runs docker commands (tests replace it).
	Runner Runner
}

// Runner runs a docker CLI command and returns its standard output.
type Runner func(ctx context.Context, args ...string) ([]byte, error)

// DockerRunner runs the real docker CLI without inheriting Compose
// variables that would change what it reads.
func DockerRunner(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "COMPOSE_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("docker %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// HostEligibility inspects the engine and places the host against the
// contract and the support matrix, without looking at projects.
func HostEligibility(ctx context.Context) (*Eligibility, error) {
	return HostEligibilityWithRunner(ctx, DockerRunner)
}

// HostEligibilityWithRunner keeps the host and storage checks on the same engine.
func HostEligibilityWithRunner(ctx context.Context, run Runner) (*Eligibility, error) {
	r, err := HostReportWithRunner(ctx, run)
	if err != nil {
		return nil, err
	}
	return &r.Eligibility, nil
}

// HostReportWithRunner returns the measured host and contract eligibility
// from the same engine without inspecting applications or their services.
func HostReportWithRunner(ctx context.Context, run Runner) (*Report, error) {
	r := &Report{Format: Format, At: time.Now().UTC(), Diagnostics: []Diagnostic{}}
	if err := r.inspectHost(ctx, run); err != nil {
		return nil, err
	}
	r.evaluate()
	return r, nil
}

// Discover inspects the host. It returns an error only when the Docker
// engine cannot be read at all; everything else is a diagnostic.
func Discover(ctx context.Context, o Options) (*Report, error) {
	run := o.Runner
	if run == nil {
		run = DockerRunner
	}
	r := &Report{Format: Format, At: time.Now().UTC(), Projects: []Project{}, Installations: []Installation{}, Diagnostics: []Diagnostic{}}
	if err := r.inspectHost(ctx, run); err != nil {
		return nil, err
	}
	r.evaluate()
	out, err := run(ctx, "compose", "ls", "--all", "--format", "json")
	if err != nil {
		r.add("error", "compose.unavailable", "", "docker compose ls failed: "+err.Error(), "Install the Docker Compose v2 plugin in the supported range")
		return r, nil
	}
	var ls []struct {
		Name        string `json:"Name"`
		Status      string `json:"Status"`
		ConfigFiles string `json:"ConfigFiles"`
	}
	if err := json.Unmarshal(out, &ls); err != nil {
		return nil, fmt.Errorf("docker compose ls: %w", err)
	}
	installs := map[string][]string{}
	found := false
	for _, p := range ls {
		proj := Project{Name: p.Name, Status: p.Status, ConfigFiles: splitFiles(p.ConfigFiles), Services: []Service{}, Networks: []Network{}, Volumes: []Volume{}}
		if o.Project == "" || o.Project == p.Name {
			if err := r.inspectProject(ctx, run, &proj, o.Project != ""); err != nil {
				r.add("error", "project.inspect_failed", p.Name, err.Error(), "")
			}
		}
		if proj.Installation != "" {
			installs[proj.Installation] = append(installs[proj.Installation], proj.Name)
		}
		if o.Project == p.Name {
			found = true
			if o.Probe {
				probeProject(ctx, &proj)
			}
			r.diagnoseProject(&proj)
		}
		r.Projects = append(r.Projects, proj)
	}
	if o.Project != "" && !found {
		r.add("error", "project.not_found", o.Project, "no Compose project named "+o.Project+" on this engine", "Start the application with docker compose, or name the project shown by docker compose ls")
	}
	names := make([]string, 0, len(installs))
	for n := range installs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		r.Installations = append(r.Installations, Installation{Name: n, Projects: installs[n]})
		r.add("info", "installation.exists", n, "a Sentry installation named "+n+" exists (projects "+strings.Join(installs[n], ", ")+")", "Use drostctl install status or upgrade for it; a new installation needs a different name")
	}
	return r, nil
}

func (r *Report) add(sev, code, subject, msg, repair string) {
	r.Diagnostics = append(r.Diagnostics, Diagnostic{Severity: sev, Code: code, Subject: subject, Message: msg, Repair: repair})
}

// Blocking reports whether any diagnostic stops a plan.
func (r *Report) Blocking() []Diagnostic {
	var out []Diagnostic
	for _, d := range r.Diagnostics {
		if d.Severity == "error" || d.Severity == "unsupported" {
			out = append(out, d)
		}
	}
	return out
}

func splitFiles(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func (r *Report) inspectHost(ctx context.Context, run Runner) error {
	out, err := run(ctx, "info", "--format", "{{json .}}")
	if err != nil {
		return fmt.Errorf("cannot read the Docker engine (is it running, and may this user run docker?): %w", err)
	}
	var info struct {
		ServerVersion   string   `json:"ServerVersion"`
		OperatingSystem string   `json:"OperatingSystem"`
		KernelVersion   string   `json:"KernelVersion"`
		Architecture    string   `json:"Architecture"`
		NCPU            int      `json:"NCPU"`
		MemTotal        int64    `json:"MemTotal"`
		Driver          string   `json:"Driver"`
		CgroupVersion   string   `json:"CgroupVersion"`
		DockerRootDir   string   `json:"DockerRootDir"`
		SecurityOptions []string `json:"SecurityOptions"`
	}
	if err := json.Unmarshal(out, &info); err != nil {
		return fmt.Errorf("docker info: %w", err)
	}
	h := Host{DockerVersion: info.ServerVersion, OperatingSys: info.OperatingSystem, Kernel: info.KernelVersion, Arch: normArch(info.Architecture),
		StorageDriver: info.Driver, CgroupVersion: info.CgroupVersion, CPUs: info.NCPU, MemoryMiB: int(info.MemTotal >> 20), DockerRootDir: info.DockerRootDir, FreeDiskGiB: -1}
	for _, opt := range info.SecurityOptions {
		if strings.Contains(opt, "rootless") {
			h.Rootless = true
		}
	}
	if v, err := run(ctx, "compose", "version", "--short"); err == nil {
		h.ComposeVersion = strings.TrimPrefix(strings.TrimSpace(string(v)), "v")
	}
	h.HostClass = hostClass(info.OperatingSystem)
	if h.HostClass != "docker_desktop_vm" {
		if free, err := FreeGiB(info.DockerRootDir); err == nil {
			h.FreeDiskGiB = free
		}
	}
	r.Host = h
	return nil
}

func normArch(a string) string {
	switch a {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	}
	return a
}

// hostClass classifies the engine host: Docker Desktop's VM, a Linux VM
// (systemd-detect-virt or DMI says so) or a Linux host.
func hostClass(operatingSystem string) string {
	if strings.Contains(operatingSystem, "Docker Desktop") {
		return "docker_desktop_vm"
	}
	if out, err := exec.Command("systemd-detect-virt", "--vm").Output(); err == nil {
		if v := strings.TrimSpace(string(out)); v != "" && v != "none" {
			return "linux_vm"
		}
		return "linux_host"
	}
	if data, err := os.ReadFile("/sys/class/dmi/id/sys_vendor"); err == nil {
		v := strings.ToLower(string(data))
		for _, hv := range []string{"qemu", "kvm", "vmware", "microsoft", "xen", "parallels", "innotek", "amazon ec2", "google"} {
			if strings.Contains(v, hv) {
				return "linux_vm"
			}
		}
	}
	return "linux_host"
}

// evaluate compares the host with the preview contract.
func (r *Report) evaluate() {
	c, err := preview.Load()
	if err != nil {
		r.add("error", "contract.invalid", "", err.Error(), "")
		return
	}
	h := r.Host
	e := Eligibility{ContractVersion: c.ContractVersion, Platform: "linux-" + h.Arch, Status: StatusEligibleUnqualified, Reasons: []string{}}
	ineligible := func(code, msg, repair string) {
		e.Status = StatusIneligible
		e.Reasons = append(e.Reasons, msg)
		r.add("unsupported", code, "host", msg, repair)
	}
	plat, ok := c.Platform(h.Arch)
	if !ok {
		ineligible("platform.arch", "architecture "+h.Arch+" is not in the preview contract (linux/amd64, linux/arm64)", "Use a linux/amd64 or linux/arm64 host")
		r.Eligibility = e
		return
	}
	if h.HostClass == "docker_desktop_vm" {
		e.Status = StatusDevelopmentOnly
		e.Reasons = append(e.Reasons, "Docker Desktop is a development environment, not a supported customer host")
		r.add("warning", "host.docker_desktop", "host", "Docker Desktop: runs are labeled development evidence and never back a support claim", "Use a Linux host or Linux VM running Docker Engine for a supported installation")
	}
	if !plat.DockerEngine.InRange(h.DockerVersion) {
		msg := fmt.Sprintf("Docker Engine %s is outside the preview range [%s, %s)", h.DockerVersion, plat.DockerEngine.Min, plat.DockerEngine.Below)
		if e.Status == StatusDevelopmentOnly {
			e.Reasons = append(e.Reasons, msg)
			r.add("warning", "platform.docker_version", "host", msg+" (development only)", "Upgrade Docker Engine into the range for a supported installation")
		} else {
			ineligible("platform.docker_version", msg, "Upgrade Docker Engine into the range")
		}
	}
	if !plat.Compose.InRange(h.ComposeVersion) {
		msg := fmt.Sprintf("Docker Compose %s is outside the preview range [%s, %s)", h.ComposeVersion, plat.Compose.Min, plat.Compose.Below)
		if e.Status == StatusDevelopmentOnly {
			e.Reasons = append(e.Reasons, msg)
			r.add("warning", "platform.compose_version", "host", msg+" (development only)", "Upgrade the Compose plugin into the range for a supported installation")
		} else {
			ineligible("platform.compose_version", msg, "Install a Compose v2 plugin in the range")
		}
	}
	if h.Rootless {
		ineligible("platform.rootless", "rootless Docker is not supported by the preview", "Use rootful Docker Engine")
	}
	if h.CgroupVersion != "2" {
		ineligible("platform.cgroup", "cgroup "+h.CgroupVersion+" is not supported; the preview needs cgroup v2", "Use a distribution with cgroup v2 (unified hierarchy)")
	}
	okDriver := false
	for _, d := range plat.StorageDrivers {
		okDriver = okDriver || d == h.StorageDriver
	}
	if !okDriver {
		ineligible("platform.storage_driver", "storage driver "+h.StorageDriver+" is not supported", "Use the overlay2 storage driver or Docker's containerd image store (reported as overlayfs)")
	}
	if kv := kernelVersion(h.Kernel); h.HostClass != "docker_desktop_vm" && preview.CompareVersions(kv, plat.KernelMin) < 0 {
		ineligible("platform.kernel", "kernel "+h.Kernel+" is older than "+plat.KernelMin, "Use a kernel at or above "+plat.KernelMin)
	}
	capa := c.Capacity
	if h.CPUs < capa.MinCPUs {
		ineligible("capacity.cpus", fmt.Sprintf("%d CPUs available to Docker; the preview needs %d", h.CPUs, capa.MinCPUs), "Give the host more CPUs")
	}
	if h.MemoryMiB < capa.MinMemoryMiB {
		ineligible("capacity.memory", fmt.Sprintf("%d MiB memory available to Docker; the preview needs %d", h.MemoryMiB, capa.MinMemoryMiB), "Give the host more memory")
	}
	switch {
	case h.FreeDiskGiB < 0:
		r.add("warning", "capacity.disk_unknown", "host", "free disk under "+h.DockerRootDir+" could not be measured from here", fmt.Sprintf("Confirm at least %d GiB free for images and evidence", capa.MinFreeDiskGiB))
	case h.FreeDiskGiB < float64(capa.MinFreeDiskGiB):
		ineligible("capacity.disk", fmt.Sprintf("%.1f GiB free under %s; the preview needs %d", h.FreeDiskGiB, h.DockerRootDir, capa.MinFreeDiskGiB), "Free disk space or move the Docker root")
	}
	if e.Status == StatusEligibleUnqualified {
		r.add("info", "platform.eligible", "host", fmt.Sprintf("%s, Docker %s, Compose %s on a %s: meets the preview contract", e.Platform, h.DockerVersion, h.ComposeVersion, h.HostClass), "")
	}
	if m, err := preview.LoadSupport(); err == nil {
		s := m.ForHost(e.Platform, h.OperatingSys, h.DockerVersion, h.ComposeVersion, h.StorageDriver, h.HostClass, e.Status == StatusEligibleUnqualified)
		e.Support = &s
		r.add("info", "platform.support", "host", "support: "+s.Statement+" (docs/support-matrix.md)", "")
	}
	r.Eligibility = e
}

func kernelVersion(k string) string {
	if i := strings.IndexAny(k, "-+ "); i >= 0 {
		return k[:i]
	}
	return k
}

type containerInfo struct {
	ID     string `json:"Id"`
	Image  string `json:"Image"`
	Config struct {
		Image        string              `json:"Image"`
		User         string              `json:"User"`
		ExposedPorts map[string]struct{} `json:"ExposedPorts"`
		Labels       map[string]string   `json:"Labels"`
	} `json:"Config"`
	State struct {
		Status string `json:"Status"`
		Health *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
	HostConfig struct {
		NetworkMode string `json:"NetworkMode"`
	} `json:"HostConfig"`
	NetworkSettings struct {
		Ports    map[string][]struct{ HostIP, HostPort string } `json:"Ports"`
		Networks map[string]struct {
			Aliases []string `json:"Aliases"`
		} `json:"Networks"`
	} `json:"NetworkSettings"`
	Mounts []struct {
		Type        string `json:"Type"`
		Name        string `json:"Name"`
		Destination string `json:"Destination"`
		RW          bool   `json:"RW"`
	} `json:"Mounts"`
}

func (r *Report) inspectProject(ctx context.Context, run Runner, p *Project, detail bool) error {
	if detail {
		p.ConfigSHA256 = map[string]string{}
		for _, f := range p.ConfigFiles {
			if data, err := os.ReadFile(f); err == nil {
				sum := sha256.Sum256(data)
				p.ConfigSHA256[f] = hex.EncodeToString(sum[:])
			} else {
				r.add("warning", "compose.file_unreadable", p.Name, "cannot read "+f+" from here: "+err.Error(), "Run discovery as a user who can read the application's Compose file; changes to it need its digest")
			}
		}
	}
	out, err := run(ctx, "ps", "-a", "--no-trunc", "--filter", "label=com.docker.compose.project="+p.Name, "--format", "{{.ID}}")
	if err != nil {
		return err
	}
	ids := strings.Fields(string(out))
	if len(ids) == 0 {
		return nil
	}
	out, err = run(ctx, append([]string{"inspect"}, ids...)...)
	if err != nil {
		return err
	}
	var cs []containerInfo
	if err := json.Unmarshal(out, &cs); err != nil {
		return fmt.Errorf("docker inspect: %w", err)
	}
	svcs := map[string]*Service{}
	nets := map[string]bool{}
	for _, c := range cs {
		labels := c.Config.Labels
		if inst := labels[InstallationLabel]; inst != "" {
			p.Installation = inst
		}
		if wd := labels["com.docker.compose.project.working_dir"]; wd != "" {
			p.WorkingDir = wd
		}
		name := labels["com.docker.compose.service"]
		s := svcs[name]
		if s == nil {
			s = &Service{Name: name, Image: c.Config.Image, ImageID: c.Image, State: c.State.Status, NetworkMode: c.HostConfig.NetworkMode,
				ExposedPorts: []string{}, Published: []PublishedPort{}, Networks: []ServiceNet{}, Mounts: []Mount{}, User: c.Config.User}
			svcs[name] = s
		}
		s.Containers++
		if c.State.Status == "running" {
			s.State = "running"
		}
		if c.State.Health != nil {
			s.Health = c.State.Health.Status
		}
		if !detail {
			continue
		}
		for port := range c.Config.ExposedPorts {
			s.ExposedPorts = appendUnique(s.ExposedPorts, port)
		}
		for port, bindings := range c.NetworkSettings.Ports {
			cp, proto, _ := strings.Cut(port, "/")
			for _, b := range bindings {
				s.Published = append(s.Published, PublishedPort{HostIP: b.HostIP, HostPort: b.HostPort, ContainerPort: cp, Protocol: proto})
			}
		}
		for n, info := range c.NetworkSettings.Networks {
			nets[n] = true
			s.Networks = append(s.Networks, ServiceNet{Name: n, Aliases: info.Aliases})
		}
		for _, m := range c.Mounts {
			mt := Mount{Type: m.Type, Destination: m.Destination, ReadOnly: !m.RW}
			if m.Type == "volume" {
				mt.Name = m.Name
			}
			s.Mounts = append(s.Mounts, mt)
		}
	}
	names := make([]string, 0, len(svcs))
	for n := range svcs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		s := svcs[n]
		sort.Strings(s.ExposedPorts)
		sort.Slice(s.Published, func(i, j int) bool {
			return s.Published[i].HostIP+s.Published[i].HostPort < s.Published[j].HostIP+s.Published[j].HostPort
		})
		sort.Slice(s.Networks, func(i, j int) bool { return s.Networks[i].Name < s.Networks[j].Name })
		p.Services = append(p.Services, *s)
	}
	if !detail {
		return nil
	}
	netNames := make([]string, 0, len(nets))
	for n := range nets {
		netNames = append(netNames, n)
	}
	sort.Strings(netNames)
	for _, n := range netNames {
		out, err := run(ctx, "network", "inspect", n)
		if err != nil {
			continue
		}
		var ni []struct {
			Name     string `json:"Name"`
			Driver   string `json:"Driver"`
			Internal bool   `json:"Internal"`
			IPAM     struct {
				Config []struct {
					Subnet string `json:"Subnet"`
				} `json:"Config"`
			} `json:"IPAM"`
			Labels map[string]string `json:"Labels"`
		}
		if json.Unmarshal(out, &ni) != nil || len(ni) == 0 {
			continue
		}
		nw := Network{Name: ni[0].Name, Driver: ni[0].Driver, Internal: ni[0].Internal, Subnets: []string{}, Owner: ni[0].Labels["com.docker.compose.project"]}
		for _, c := range ni[0].IPAM.Config {
			nw.Subnets = append(nw.Subnets, c.Subnet)
		}
		p.Networks = append(p.Networks, nw)
	}
	if out, err := run(ctx, "volume", "ls", "--filter", "label=com.docker.compose.project="+p.Name, "--format", "{{.Name}} {{.Driver}}"); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if f := strings.Fields(line); len(f) == 2 {
				p.Volumes = append(p.Volumes, Volume{Name: f[0], Driver: f[1]})
			}
		}
	}
	return nil
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// probeProject checks each published TCP port from this host: a TLS
// handshake, and if the port does not speak TLS, an HTTP HEAD of /.
func probeProject(ctx context.Context, p *Project) {
	for i := range p.Services {
		s := &p.Services[i]
		for _, pp := range s.Published {
			if pp.Protocol != "tcp" {
				continue
			}
			host := pp.HostIP
			if host == "" || host == "0.0.0.0" || host == "::" {
				host = "127.0.0.1"
			}
			if strings.Contains(host, ":") {
				continue
			}
			s.Probes = append(s.Probes, probe(ctx, net.JoinHostPort(host, pp.HostPort)))
		}
	}
}

func probe(ctx context.Context, addr string) Probe {
	pr := Probe{Address: addr}
	d := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"}) //nolint:gosec // classification only
	if err == nil {
		pr.TLS, pr.TLSVersion = true, tls.VersionName(conn.ConnectionState().Version)
		conn.Close()
		return pr
	}
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequestWithContext(ctx, http.MethodHead, "http://"+addr+"/", nil)
	resp, err := client.Do(req)
	if err != nil {
		pr.Error = err.Error()
		return pr
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	pr.HTTPStatus = resp.StatusCode
	return pr
}

// diagnoseProject reports what matters for putting Sentry in front of the
// project's services.
func (r *Report) diagnoseProject(p *Project) {
	if p.Installation != "" {
		r.add("info", "project.is_sentry", p.Name, "this project belongs to Sentry installation "+p.Installation, "")
		return
	}
	if len(p.Services) == 0 {
		r.add("error", "project.no_containers", p.Name, "the project has no containers", "Start the application (docker compose up -d) before discovery")
	}
	for _, s := range p.Services {
		subj := p.Name + "/" + s.Name
		switch {
		case s.NetworkMode == "host":
			r.add("unsupported", "service.network_mode_host", subj, "the service uses the host network, so no listener can sit in front of it on a Compose network", "Run the service on a Compose network (remove network_mode: host) through a reviewed change, or keep it outside the preview")
		case strings.HasPrefix(s.NetworkMode, "container:"):
			r.add("unsupported", "service.network_mode_container", subj, "the service shares another container's network namespace", "Give the service its own Compose network")
		}
		if s.State != "running" {
			r.add("warning", "service.not_running", subj, "no running container ("+s.State+")", "Start it; Sentry forwards only to a running service")
		}
		if s.Health != "" && s.Health != "healthy" {
			r.add("warning", "service.unhealthy", subj, "container health is "+s.Health, "Fix the application's health before installing")
		}
		for _, pp := range s.Published {
			exposure := "host loopback only"
			if pp.HostIP == "" || pp.HostIP == "0.0.0.0" || pp.HostIP == "::" {
				exposure = "every host address"
			}
			r.add("warning", "service.published_port", subj, fmt.Sprintf("container port %s/%s is published on %s:%s (%s): a path around Sentry", pp.ContainerPort, pp.Protocol, pp.HostIP, pp.HostPort, exposure),
				"Cutover removes this published port through a reviewed change plan of the application's Compose file; the application keeps its port on its own network")
		}
		for _, pr := range s.Probes {
			switch {
			case pr.TLS:
				r.add("unsupported", "service.tls_terminated", subj, "the service terminates TLS itself on "+pr.Address+" ("+pr.TLSVersion+"); Sentry must be the first HTTP parser and TLS terminator",
					"Expose a plaintext HTTP port on the application's private network for Sentry to forward to, or propose an upstream-TLS adapter (unqualified in E04)")
			case pr.HTTPStatus > 0:
				r.add("info", "service.http", subj, fmt.Sprintf("%s answers plaintext HTTP (HEAD / -> %d)", pr.Address, pr.HTTPStatus), "")
			case pr.Error != "":
				r.add("warning", "service.probe_failed", subj, pr.Address+": "+pr.Error, "Check that the application answers on its published port")
			}
		}
		if len(s.Networks) > 1 {
			r.add("info", "service.multiple_networks", subj, fmt.Sprintf("attached to %d networks; the profile names the one Sentry joins", len(s.Networks)), "")
		}
	}
}

// ErrBlocking reports that discovery found a blocking diagnostic.
var ErrBlocking = errors.New("discovery found unsupported or failing conditions")
