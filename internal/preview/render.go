package preview

import (
	"fmt"
	"sort"
	"strings"
)

// GeneratedBegin and GeneratedEnd delimit the part of
// docs/preview-contract.md rendered from contract.json. A test keeps the
// two identical, so the document cannot claim what the data does not.
const (
	GeneratedBegin = "<!-- BEGIN GENERATED: internal/preview/contract.json -->"
	GeneratedEnd   = "<!-- END GENERATED -->"
)

// RenderMarkdown renders the contract's tables for the public document.
func (c *Contract) RenderMarkdown() string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	cell := func(s string) string { return strings.ReplaceAll(s, "|", `\|`) }

	p("Contract `%s`, version `%s`, frozen %s against published commit `%s`.\n\n", c.Format, c.ContractVersion, c.FrozenOn, c.Baseline.Commit)

	p("### Platforms\n\n")
	p("| Platform | Role | Docker Engine | Compose | Kernel | Docker mode | cgroup | Storage driver | Addresses | Eligible host classes |\n")
	p("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, pl := range c.Platforms {
		p("| `%s` | %s | >= %s, < %s | >= %s, < %s | >= %s | %s | %s | %s | %s | %s |\n", pl.ID, pl.Role,
			pl.DockerEngine.Min, pl.DockerEngine.Below, pl.Compose.Min, pl.Compose.Below, pl.KernelMin,
			pl.DockerMode, pl.Cgroup, strings.Join(pl.StorageDrivers, ", "), pl.AddressFamily, strings.Join(pl.EligibleHostClasses, ", "))
	}
	p("\nDistributions: %s.\n\n", c.Platforms[0].Distributions)

	p("### Host classes\n\n| Class | Description | Runtime evidence | Can back a support claim |\n| --- | --- | --- | --- |\n")
	for _, h := range c.HostClasses {
		p("| `%s` | %s | %s | %s |\n", h.ID, cell(h.Description), yesNo(h.RuntimeEvidence), yesNo(h.SupportClaim))
	}

	cp := c.Capacity
	p("\n### Capacity\n\nMinimum %d CPUs, %d MiB memory and %d GiB free disk; recommended %d CPUs and %d MiB. %s.\n\n",
		cp.MinCPUs, cp.MinMemoryMiB, cp.MinFreeDiskGiB, cp.RecommendedCPUs, cp.RecommendedMemoryMiB, cp.Note)

	p("### Capabilities\n\n| Capability | Scope | Ticket | Platform capability | Note |\n| --- | --- | --- | --- | --- |\n")
	caps := append([]Capability(nil), c.Capabilities...)
	order := map[string]int{ScopePreview: 0, ScopeEvaluation: 1, ScopeUnqualified: 2, ScopeUnavailable: 3}
	sort.SliceStable(caps, func(i, j int) bool { return order[caps[i].Scope] < order[caps[j].Scope] })
	for _, x := range caps {
		scope := x.Scope
		if x.Pending {
			scope += " (pending " + x.Ticket + ")"
		}
		p("| `%s` | %s | %s | %s | %s |\n", x.ID, scope, dash(x.Ticket), code(x.PlatformCapability), cell(x.Note))
	}

	p("\n### Topologies\n\n| Topology | Scope | Path | Client identity | Perimeter |\n| --- | --- | --- | --- | --- |\n")
	for _, t := range c.Topologies {
		p("| `%s` | %s | %s | %s | %s |\n", t.ID, t.Scope, cell(strings.Join(t.Path, " → ")), cell(t.ClientIdentity), cell(t.Perimeter))
	}

	p("\n### Protocols\n\nOffered to clients: %s.\n\nUnavailable: %s.\n\nTLS terminates at %s; minimum versions %s; client certificates %s. %s.\n\n",
		strings.Join(c.Protocols.ClientSide, "; "), strings.Join(c.Protocols.Unavailable, "; "),
		c.Protocols.TLS.Termination, strings.Join(c.Protocols.TLS.MinVersions, " or "), strings.Join(c.Protocols.TLS.ClientAuth, ", "), c.Protocols.TLS.Certificates)

	p("### Storage\n\n| Option | Scope | Owner | Note |\n| --- | --- | --- | --- |\n")
	for _, s := range c.Storage {
		note := s.Note
		if s.Image != "" {
			note = "`" + s.Image + "`. " + note
		}
		p("| `%s` | %s | %s | %s |\n", s.ID, s.Scope, s.Owner, cell(note))
	}
	p("\nCapture-failure policy: one of %s, chosen explicitly. %s.\n\n", code(strings.Join(c.CapturePolicy.Values, "` or `")), c.CapturePolicy.Note)

	p("### Ownership\n\n| Class | Examples | Method |\n| --- | --- | --- |\n")
	for _, o := range c.Ownership {
		p("| `%s` | %s | %s |\n", o.Class, cell(o.Examples), cell(o.Method))
	}

	p("\n### Qualification applications\n\n")
	for _, a := range c.Applications {
		p("**%s %s** (`%s`): %s. License: %s. %s.\n\n", a.Name, a.Release, a.ID, a.Project, a.License, a.LicenseReview)
		p("- Image: `%s` (released %s; acquired directly from upstream; unmodified)\n", a.ImageRef(), a.ReleasedOn)
		plats := make([]string, 0, len(a.PlatformDigests))
		for k := range a.PlatformDigests {
			plats = append(plats, k)
		}
		sort.Strings(plats)
		for _, k := range plats {
			p("- `%s`: `%s`\n", k, a.PlatformDigests[k])
		}
		p("- Service port %d; behaviors %s\n- Exercised: %s\n- Example project: `%s`\n\n", a.ServicePort, code(strings.Join(a.Behaviors, "`, `")), a.Exercise, a.Example)
	}
	p("Required combined behaviors: %s.\n\n", code(strings.Join(c.RequiredBehaviors, "`, `")))

	bu := c.Budgets
	p("### Budgets\n\n| Budget | Value |\n| --- | --- |\n")
	p("| Ready environment to verified scoped platform action | <= %d minutes |\n", bu.ReadyToVerifiedActionMaxSeconds/60)
	p("| Active human work | <= %d minutes |\n", bu.ActiveHumanMaxSeconds/60)
	p("| Independent fresh installations (lead qualification) | %d, covering %d applications |\n", bu.IndependentFreshInstallsRequired, bu.ApplicationsCoveredRequired)
	p("| Core source edits / undocumented privileged commands / builder interventions | %d / %d / %d |\n", bu.CoreSourceEditsAllowed, bu.UndocumentedPrivilegedCmdsAllowed, bu.BuilderInterventionsAllowed)
	p("| Clock starts | %s |\n| Clock stops | %s |\n| Relaxation | %s |\n| Builder rehearsals | %s |\n\n", cell(bu.ClockStarts), cell(bu.ClockStops), cell(bu.Relaxation), cell(bu.BuilderRehearsals))

	p("Declared prerequisites (the environment is ready when all hold):\n\n")
	for _, pr := range c.Prerequisites {
		p("- %s\n", pr)
	}

	l := c.Ledger
	p("\n### Evidence ledger\n\nEvery run records a `%s` document with: %s.\n\nRun classes %s; phase kinds %s; phases %s.\n\n",
		l.Format, code(strings.Join(l.RequiredFields, "`, `")), code(strings.Join(l.RunClasses, "`, `")),
		code(strings.Join(l.PhaseKinds, "`, `")), code(strings.Join(l.Phases, "`, `")))

	p("### Separate gates\n\n| Gate | Owner | Status | Note |\n| --- | --- | --- | --- |\n")
	for _, g := range c.SeparateGates {
		p("| `%s` | %s | %s | %s |\n", g.ID, g.Owner, g.Status, cell(g.Note))
	}
	return b.String()
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func dash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func code(s string) string {
	if s == "" {
		return "—"
	}
	return "`" + s + "`"
}
