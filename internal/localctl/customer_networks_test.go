package localctl

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// fakeNetworks stands in for the engine's networks: inspect answers JSON
// as docker does, create assigns an ID (and an automatic subnet when none
// is given), rm takes an ID only.
type fakeNetworks struct {
	byName  map[string]*dockerNetwork
	calls   []string
	next    int
	fail    map[string]string // command and name -> the engine's error
	autoNet string
}

func newFakeNetworks(t *testing.T) *fakeNetworks {
	f := &fakeNetworks{byName: map[string]*dockerNetwork{}, fail: map[string]string{}, autoNet: "172.30.0.0/16"}
	old := edgeNetworkFunc
	edgeNetworkFunc = f.run
	t.Cleanup(func() { edgeNetworkFunc = old })
	return f
}

func (f *fakeNetworks) add(name, id, subnet string, labels map[string]string) *dockerNetwork {
	d := &dockerNetwork{ID: id, Name: name, Driver: "bridge", Labels: labels}
	d.IPAM.Config = append(d.IPAM.Config, struct {
		Subnet string `json:"Subnet"`
	}{subnet})
	f.byName[name] = d
	return d
}

// mutations are the create and rm commands run so far.
func (f *fakeNetworks) mutations() []string {
	var out []string
	for _, c := range f.calls {
		if strings.HasPrefix(c, "network create ") || strings.HasPrefix(c, "network rm ") {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeNetworks) run(args ...string) ([]byte, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	name := args[len(args)-1]
	if msg, ok := f.fail[args[1]+" "+name]; ok {
		delete(f.fail, args[1]+" "+name)
		return []byte(msg), errors.New("exit status 1")
	}
	switch args[1] {
	case "ls":
		var names []string
		for name := range f.byName {
			names = append(names, name)
		}
		sort.Strings(names)
		return []byte(strings.Join(names, "\n")), nil
	case "inspect":
		d, ok := f.byName[name]
		if !ok {
			return []byte("[]\nError response from daemon: network " + name + " not found\n"), errors.New("exit status 1")
		}
		return json.Marshal([]any{d})
	case "create":
		labels, subnet := map[string]string{}, f.autoNet
		for i := 2; i < len(args)-1; i += 2 {
			switch args[i] {
			case "--label":
				k, v, _ := strings.Cut(args[i+1], "=")
				labels[k] = v
			case "--subnet":
				subnet = args[i+1]
			}
		}
		f.next++
		id := fmt.Sprintf("%064x", f.next)
		f.add(name, id, subnet, labels)
		return []byte(id + "\n"), nil
	case "rm":
		for n, d := range f.byName {
			if d.ID == name {
				delete(f.byName, n)
				return []byte(name + "\n"), nil
			}
		}
		return []byte("Error response from daemon: network " + name + " not found\n"), errors.New("exit status 1")
	}
	return nil, fmt.Errorf("unexpected docker %v", args)
}

// legacyLabels are the labels Compose gave a network an earlier release
// declared as the project's own.
func legacyLabels(p *Profile, n installationNetwork) map[string]string {
	l := map[string]string{"ai.drost.sentry.release": "0.4.0-rc.3", "com.docker.compose.version": "2.24.2"}
	for _, lb := range p.ownerLabels(n) {
		l[lb[0]] = lb[1]
	}
	return l
}

// The networks Compose created for an earlier release carry the owner
// labels: prepare adopts them as they are, records their IDs, and creates
// nothing.
func TestNetworksOfEarlierReleasesAreAdoptedByTheirLabels(t *testing.T) {
	p, err := LoadProfile(writeCustomerProfile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeNetworks(t)
	nets := p.networks()
	edge := f.add(nets[0].name, "e"+strings.Repeat("1", 63), p.Customer.FrontDoor.Subnet, legacyLabels(p, nets[0]))
	runtime := f.add(nets[1].name, "r"+strings.Repeat("2", 63), "172.18.0.0/16", legacyLabels(p, nets[1]))
	detail, err := p.ensureNetworks()
	if err != nil || strings.Count(detail, "adopted") != 2 || len(f.mutations()) != 0 {
		t.Fatalf("%q %v %q", detail, err, f.mutations())
	}
	if ids, _ := loadNetworkIDs(p.Layout()); ids[edge.Name] != edge.ID || ids[runtime.Name] != runtime.ID {
		t.Fatalf("recorded %v", ids)
	}
	if detail, err := p.ensureNetworks(); err != nil || strings.Contains(detail, "adopted") || strings.Count(detail, "present") != 2 {
		t.Fatalf("again: %q %v", detail, err)
	}
}

// A prepare interrupted after creating the edge network, before the record
// was written, or failing to create the runtime network, is completed by
// running the step again: the edge network is adopted by its labels and
// only the missing network is created.
func TestInterruptedNetworkCreationIsReconciled(t *testing.T) {
	p, err := LoadProfile(writeCustomerProfile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeNetworks(t)
	nets := p.networks()
	f.fail["create "+nets[1].name] = "Error response from daemon: all predefined address pools have been fully subnetted"
	if _, err := p.ensureNetworks(); err == nil || !strings.Contains(err.Error(), "fully subnetted") {
		t.Fatalf("runtime create failure: %v", err)
	}
	edgeID := f.byName[nets[0].name].ID
	if ids, _ := loadNetworkIDs(p.Layout()); ids[nets[0].name] != edgeID {
		t.Fatalf("the edge network was not recorded at once: %v", ids)
	}
	// The record never made it to disk (an interruption right after create).
	if err := saveNetworkIDs(p.Layout(), map[string]string{}); err != nil {
		t.Fatal(err)
	}
	detail, err := p.ensureNetworks()
	if err != nil || !strings.Contains(detail, nets[0].name+" "+shortID(edgeID)+" present, adopted") || !strings.Contains(detail, nets[1].name) || !strings.Contains(detail, "created") {
		t.Fatalf("%q %v", detail, err)
	}
	if creates := f.mutations(); len(creates) != 3 || !strings.HasSuffix(creates[2], " "+nets[1].name) {
		t.Fatalf("creates %q", creates)
	}
	if ids, _ := loadNetworkIDs(p.Layout()); ids[nets[0].name] != edgeID || ids[nets[1].name] != f.byName[nets[1].name].ID {
		t.Fatalf("recorded %v", ids)
	}
}

// A network of either name that another owner holds, that replaced the one
// recorded, or that the engine cannot report is refused before anything is
// created, and nothing is changed.
func TestNetworksNotOwnedAreRefusedUnchanged(t *testing.T) {
	p, err := LoadProfile(writeCustomerProfile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	nets := p.networks()
	for _, c := range []struct {
		name  string
		setup func(f *fakeNetworks)
		want  string
	}{
		{"another installation's runtime network", func(f *fakeNetworks) {
			l := legacyLabels(p, nets[1])
			l["ai.drost.sentry.installation"] = "other"
			f.add(nets[1].name, "x"+strings.Repeat("3", 63), "172.18.0.0/16", l)
		}, `label ai.drost.sentry.installation is "other"`},
		{"an unlabelled edge network", func(f *fakeNetworks) {
			f.add(nets[0].name, "x"+strings.Repeat("4", 63), p.Customer.FrontDoor.Subnet, map[string]string{"customer.owner": "shop"})
		}, "has no label ai.drost.sentry.installation="},
		{"a network that replaced the recorded one", func(f *fakeNetworks) {
			f.add(nets[0].name, "x"+strings.Repeat("5", 63), p.Customer.FrontDoor.Subnet, legacyLabels(p, nets[0]))
			saveNetworkIDs(p.Layout(), map[string]string{nets[0].name: "e" + strings.Repeat("6", 63)})
		}, "not e66666666666, which this installation"},
		{"an engine error", func(f *fakeNetworks) {
			f.fail["inspect "+nets[1].name] = "Error response from daemon: permission denied"
		}, "inspect network " + nets[1].name + ": Error response from daemon: permission denied"},
		{"another driver", func(f *fakeNetworks) {
			f.add(nets[1].name, "x"+strings.Repeat("7", 63), "172.18.0.0/16", legacyLabels(p, nets[1])).Driver = "macvlan"
		}, `driver "macvlan"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			saveNetworkIDs(p.Layout(), map[string]string{})
			f := newFakeNetworks(t)
			c.setup(f)
			before, _ := json.Marshal(f.byName)
			if _, err := p.ensureNetworks(); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
			if after, _ := json.Marshal(f.byName); len(f.mutations()) != 0 || !bytes.Equal(before, after) {
				t.Fatalf("changed: %q", f.mutations())
			}
		})
	}
}

// Remove inspects each network again and deletes it by ID only when it is
// still this installation's: the recorded network, or an earlier release's
// network by its labels. Another owner's network of that name, or one that
// replaced the recorded object, is left in place and reported; the record
// is cleared.
func TestRemovalDeletesOnlyOwnedNetworksByID(t *testing.T) {
	p, err := LoadProfile(writeCustomerProfile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	oldRun := composeProjectRun
	composeProjectRun = func(string, string, io.Writer, ...string) error { return nil }
	t.Cleanup(func() { composeProjectRun = oldRun })
	nets := p.networks()
	prepared := func() {
		if err := (&Checkpoints{Format: CheckpointsFormat, Installation: p.Installation, Phase: PhasePrepared,
			Release: &AppliedRelease{Version: "0.4.0-test.1"}}).save(p); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("recorded networks, one taken over by another owner", func(t *testing.T) {
		f := newFakeNetworks(t)
		if _, err := p.ensureNetworks(); err != nil {
			t.Fatal(err)
		}
		edgeID := f.byName[nets[0].name].ID
		delete(f.byName, nets[1].name)
		foreign := f.add(nets[1].name, "c"+strings.Repeat("8", 63), "172.31.0.0/16", map[string]string{"customer.owner": "shop"})
		prepared()
		var out bytes.Buffer
		if err := RemoveCustomer(p, false, &out); err != nil {
			t.Fatal(err)
		}
		if rms := f.mutations()[2:]; len(rms) != 1 || rms[0] != "network rm "+edgeID {
			t.Fatalf("removals %q", rms)
		}
		if f.byName[nets[1].name] != foreign || !strings.Contains(out.String(), "left network "+nets[1].name) {
			t.Fatalf("the other owner's network: %v %q", f.byName[nets[1].name], out.String())
		}
		if ids, _ := loadNetworkIDs(p.Layout()); len(ids) != 0 {
			t.Fatalf("record kept %v", ids)
		}
		cp, _ := LoadCheckpoints(p)
		if last := cp.Steps[len(cp.Steps)-1]; cp.Phase != PhaseRemoved || !strings.Contains(last.Detail, "left in place") {
			t.Fatalf("checkpoint %s %+v", cp.Phase, last)
		}
	})

	t.Run("earlier release's networks, one replaced after it was recorded", func(t *testing.T) {
		f := newFakeNetworks(t)
		edge := f.add(nets[0].name, "e"+strings.Repeat("1", 63), p.Customer.FrontDoor.Subnet, legacyLabels(p, nets[0]))
		runtime := f.add(nets[1].name, "r"+strings.Repeat("2", 63), "172.18.0.0/16", legacyLabels(p, nets[1]))
		if err := saveNetworkIDs(p.Layout(), map[string]string{nets[1].name: "r" + strings.Repeat("9", 63)}); err != nil {
			t.Fatal(err)
		}
		prepared()
		var out bytes.Buffer
		if err := RemoveCustomer(p, false, &out); err != nil {
			t.Fatal(err)
		}
		if rms := f.mutations(); len(rms) != 1 || rms[0] != "network rm "+edge.ID {
			t.Fatalf("removals %q", rms)
		}
		if f.byName[nets[1].name] != runtime || !strings.Contains(out.String(), "which this installation created or adopted") {
			t.Fatalf("the replaced network: %q", out.String())
		}
	})

	t.Run("an engine error stops the removal", func(t *testing.T) {
		f := newFakeNetworks(t)
		f.add(nets[0].name, "e"+strings.Repeat("1", 63), p.Customer.FrontDoor.Subnet, legacyLabels(p, nets[0]))
		f.fail["inspect "+nets[0].name] = "Cannot connect to the Docker daemon"
		saveNetworkIDs(p.Layout(), map[string]string{})
		prepared()
		if err := RemoveCustomer(p, false, io.Discard); err == nil || !strings.Contains(err.Error(), "Cannot connect") || len(f.mutations()) != 0 {
			t.Fatalf("%v %q", err, f.mutations())
		}
		if cp, _ := LoadCheckpoints(p); cp.Phase == PhaseRemoved {
			t.Fatal("recorded as removed")
		}
	})
}

// The edge subnet must not overlap a route of the host: the routing table
// of the Docker-in-Docker engine where an edge subnet on the engine's own
// uplink (172.17.0.0/16 on eth0) left the platform unreachable, and the
// qualification VM's. Without verified metadata, all non-default routes
// count, including interfaces whose names look like Docker's.
func TestEdgeSubnetMustNotOverlapAHostRoute(t *testing.T) {
	const header = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
	dind := header +
		"eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" +
		"br-e41132714fad\t005FD50A\t00000000\t0001\t0\t0\t0\tF0FFFFFF\t0\t0\t0\n" +
		"eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n" +
		"docker0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
	vm := header +
		"enp3s0\t00000000\t0156A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"br-734d916c819e\t005CD50A\t00000000\t0001\t0\t0\t0\tF0FFFFFF\t0\t0\t0\n" +
		"enp3s0\t0000FEA9\t00000000\t0001\t0\t0\t1000\t0000FFFF\t0\t0\t0\n" +
		"docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n" +
		"enp3s0\t0056A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
	old := procNetRoute
	t.Cleanup(func() { procNetRoute = old })
	for _, c := range []struct{ table, subnet, want string }{
		{dind, "172.17.0.0/16", "172.17.0.0/16 on eth0"},
		{dind, "172.17.8.0/28", "172.17.0.0/16 on eth0"},
		{dind, "10.213.95.0/28", "10.213.95.0/28 on br-e41132714fad"}, // the edge network's own bridge
		{dind, "172.18.0.0/16", "172.18.0.0/16 on docker0"},           // docker0: a Docker network, checked by name
		{vm, "192.168.86.0/28", "192.168.86.0/24 on enp3s0"},
		{vm, "10.213.90.0/28", ""},
		{"", "172.17.0.0/16", ""}, // no table (not Linux)
	} {
		procNetRoute = filepath.Join(t.TempDir(), "route")
		if c.table != "" {
			if err := os.WriteFile(procNetRoute, []byte(c.table), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got := hostRouteOverlap(netip.MustParsePrefix(c.subnet)); got != c.want {
			t.Errorf("%s: got %q, want %q", c.subnet, got, c.want)
		}
	}
}

// Whatever docker network inspect answers, inspectNetwork does not panic
// and reports a network only when it is exactly the one asked for.
func FuzzInspectNetwork(f *testing.F) {
	f.Add([]byte(`[{"Id":"abc","Name":"drost-sentry-x-edge","Driver":"bridge","Labels":{"a":"b"},"IPAM":{"Config":[{"Subnet":"10.213.90.0/28"}]}}]`), false)
	f.Add([]byte("[]\nError response from daemon: network drost-sentry-x-edge not found\n"), true)
	f.Add([]byte(`[{"Id":"","Name":"drost-sentry-x-edge"},{"Id":"b","Name":"y"}]`), false)
	old := edgeNetworkFunc
	f.Cleanup(func() { edgeNetworkFunc = old })
	f.Fuzz(func(t *testing.T, answer []byte, failed bool) {
		edgeNetworkFunc = func(...string) ([]byte, error) {
			if failed {
				return answer, errors.New("exit status 1")
			}
			return answer, nil
		}
		d, err := inspectNetwork("drost-sentry-x-edge")
		if d != nil && (err != nil || d.Name != "drost-sentry-x-edge" || d.ID == "") {
			t.Fatalf("%+v %v", d, err)
		}
	})
}

// Whatever the route table holds, hostRouteOverlap does not panic and
// names an overlapping route by prefix and interface.
func FuzzHostRouteOverlap(f *testing.F) {
	f.Add("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n", "172.17.8.0/28")
	f.Add("x\neth0\tZZ\t0\t0\t0\t0\t0\tFFFFFFFFF\n", "10.0.0.0/8")
	old := procNetRoute
	f.Cleanup(func() { procNetRoute = old })
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, table, subnet string) {
		want, err := netip.ParsePrefix(subnet)
		if err != nil || !want.Addr().Is4() {
			return
		}
		procNetRoute = filepath.Join(dir, "route")
		if err := os.WriteFile(procNetRoute, []byte(table), 0o600); err != nil {
			t.Fatal(err)
		}
		got := hostRouteOverlap(want)
		if got == "" {
			return
		}
		pfx, iface, ok := strings.Cut(got, " on ")
		if r, err := netip.ParsePrefix(pfx); !ok || iface == "" || err != nil || !r.Overlaps(want) {
			t.Fatalf("%q for %s", got, want)
		}
	})
}
