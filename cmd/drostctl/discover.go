package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/discovery"
)

func discoverCmd(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("discover", flag.ContinueOnError)
	flags.SetOutput(stderr)
	project := flags.String("project", "", "the application's Compose project (omit to list projects)")
	probe := flags.Bool("probe", true, "with -project: TLS handshake or HTTP HEAD to its published ports from this host")
	asJSON := flags.Bool("json", false, "print the drost.sentry.discovery.v1 report")
	out := flags.String("out", "", "also write the JSON report to this file")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	rep, err := discovery.Discover(context.Background(), discovery.Options{Project: *project, Probe: *probe && *project != ""})
	if err != nil {
		return err
	}
	data, _ := json.MarshalIndent(rep, "", "  ")
	if *out != "" {
		if err := writeFileOwnerOnly(*out, append(data, '\n')); err != nil {
			return err
		}
	}
	if *asJSON {
		_, err = stdout.Write(append(data, '\n'))
	} else {
		printDiscovery(stdout, rep, *project)
	}
	if err == nil && len(rep.Blocking()) > 0 {
		return discovery.ErrBlocking
	}
	return err
}

func printDiscovery(w io.Writer, r *discovery.Report, project string) {
	h := r.Host
	fmt.Fprintf(w, "host: %s, Docker %s, Compose %s, %s (%s), %d CPUs, %d MiB", "linux/"+h.Arch, h.DockerVersion, h.ComposeVersion, h.HostClass, h.OperatingSys, h.CPUs, h.MemoryMiB)
	if h.FreeDiskGiB >= 0 {
		fmt.Fprintf(w, ", %.1f GiB free", h.FreeDiskGiB)
	}
	fmt.Fprintf(w, "\neligibility (contract %s): %s\n", r.Eligibility.ContractVersion, r.Eligibility.Status)
	if sup := r.Eligibility.Support; sup != nil {
		fmt.Fprintf(w, "support: %s (%s)\n", sup.Level, sup.Statement)
	}
	for _, p := range r.Projects {
		if project != "" && p.Name != project {
			continue
		}
		fmt.Fprintf(w, "project %s (%s)", p.Name, p.Status)
		if p.Installation != "" {
			fmt.Fprintf(w, " [Sentry installation %s]", p.Installation)
		}
		fmt.Fprintln(w)
		for _, s := range p.Services {
			fmt.Fprintf(w, "  service %s: %s, image %s", s.Name, s.State, s.Image)
			if len(s.ExposedPorts) > 0 {
				fmt.Fprintf(w, ", ports %s", strings.Join(s.ExposedPorts, " "))
			}
			fmt.Fprintln(w)
			for _, pp := range s.Published {
				fmt.Fprintf(w, "    published %s:%s -> %s/%s\n", pp.HostIP, pp.HostPort, pp.ContainerPort, pp.Protocol)
			}
			for _, n := range s.Networks {
				fmt.Fprintf(w, "    network %s (aliases %s)\n", n.Name, strings.Join(n.Aliases, ", "))
			}
			for _, m := range s.Mounts {
				fmt.Fprintf(w, "    mount %s %s -> %s\n", m.Type, m.Name, m.Destination)
			}
		}
	}
	for _, d := range r.Diagnostics {
		fmt.Fprintf(w, "%-11s %s", d.Severity, d.Code)
		if d.Subject != "" {
			fmt.Fprintf(w, " [%s]", d.Subject)
		}
		fmt.Fprintf(w, ": %s\n", d.Message)
		if d.Repair != "" {
			fmt.Fprintf(w, "            repair: %s\n", d.Repair)
		}
	}
}
