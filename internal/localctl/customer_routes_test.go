package localctl

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func routeFixture(t *testing.T, iface, subnet string) {
	t.Helper()
	prefix := netip.MustParsePrefix(subnet)
	a := prefix.Addr().As4()
	data := fmt.Sprintf("Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n%s %08X 00000000 0001 0 0 100 %08X 0 0 0\n",
		iface, binary.LittleEndian.Uint32(a[:]), binary.LittleEndian.Uint32(net.CIDRMask(prefix.Bits(), 32)))
	old := procNetRoute
	procNetRoute = filepath.Join(t.TempDir(), "route")
	t.Cleanup(func() { procNetRoute = old })
	if err := os.WriteFile(procNetRoute, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestSubnetPreflightPreservesUnverifiedHostRoutes(t *testing.T) {
	for _, iface := range []string{"enp3s0", "br-lan", "docker0", "br-aaaaaaaaaaaa"} {
		t.Run(iface, func(t *testing.T) {
			p, err := LoadProfile(writeCustomerProfile(t, nil))
			if err != nil {
				t.Fatal(err)
			}
			f := newFakeNetworks(t)
			routeFixture(t, iface, p.Customer.FrontDoor.Subnet)
			if err := p.customerSubnetPreflight(); err == nil || !strings.Contains(err.Error(), "overlaps the host's route") {
				t.Fatalf("unverified route: %v", err)
			}
			if len(f.mutations()) != 0 {
				t.Fatalf("preflight mutated networks: %v", f.mutations())
			}
		})
	}
}

func TestSubnetPreflightUsesVerifiedEdgeBridgeMetadata(t *testing.T) {
	for _, custom := range []string{"", "sentry-lan"} {
		t.Run("bridge="+custom, func(t *testing.T) {
			p, err := LoadProfile(writeCustomerProfile(t, nil))
			if err != nil {
				t.Fatal(err)
			}
			f := newFakeNetworks(t)
			n := p.networks()[0]
			d := f.add(n.name, strings.Repeat("a", 64), n.subnet, legacyLabels(p, n))
			iface := "br-" + d.ID[:12]
			if custom != "" {
				d.Options = map[string]string{"com.docker.network.bridge.name": custom}
				iface = custom
			}
			if err := saveNetworkIDs(p.Layout(), map[string]string{n.name: d.ID}); err != nil {
				t.Fatal(err)
			}
			routeFixture(t, iface, n.subnet)
			for i := 0; i < 2; i++ {
				if err := p.customerSubnetPreflight(); err != nil {
					t.Fatal(err)
				}
			}
			if len(f.mutations()) != 0 {
				t.Fatal("preflight changed the verified network")
			}
			// A second, narrower route on that interface is not Docker's
			// verified connected prefix and must still be considered.
			prefix := netip.MustParsePrefix(n.subnet)
			narrower := netip.PrefixFrom(prefix.Addr(), prefix.Bits()+1)
			routeFixture(t, iface, narrower.String())
			if err := p.customerSubnetPreflight(); err == nil || !strings.Contains(err.Error(), "host's route") {
				t.Fatalf("unrecorded route on a verified interface: %v", err)
			}
		})
	}
}

func TestSubnetPreflightRejectsNetworkConflictsAndUnknownInventory(t *testing.T) {
	for _, kind := range []string{"other-network", "foreign-edge", "inspect-error", "replaced-edge"} {
		t.Run(kind, func(t *testing.T) {
			p, err := LoadProfile(writeCustomerProfile(t, nil))
			if err != nil {
				t.Fatal(err)
			}
			f := newFakeNetworks(t)
			n := p.networks()[0]
			routeFixture(t, "unrelated", "192.168.0.0/24")
			want := ""
			switch kind {
			case "other-network":
				f.add("customer-network", strings.Repeat("b", 64), n.subnet, nil)
				want = "overlaps Docker network customer-network"
			case "foreign-edge":
				f.add(n.name, strings.Repeat("b", 64), n.subnet, map[string]string{"customer.owner": "shop"})
				want = "not this installation's"
			case "inspect-error":
				f.add("customer-network", strings.Repeat("b", 64), "172.18.0.0/16", nil)
				f.fail["inspect customer-network"] = "permission denied"
				want = "permission denied"
			case "replaced-edge":
				f.add(n.name, strings.Repeat("b", 64), n.subnet, legacyLabels(p, n))
				if err := saveNetworkIDs(p.Layout(), map[string]string{n.name: strings.Repeat("c", 64)}); err != nil {
					t.Fatal(err)
				}
				want = "not this installation's"
			}
			if err := p.customerSubnetPreflight(); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("%s: %v", kind, err)
			}
			if len(f.mutations()) != 0 {
				t.Fatalf("preflight mutated networks: %v", f.mutations())
			}
		})
	}
}
