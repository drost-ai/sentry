package localctl

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// This test reads only a temporary route-table fixture. It never changes
// a host route, bridge, Docker network, or application.
func TestReviewCustomerBridgeRouteIsNotAssumedToBeDocker(t *testing.T) {
	const header = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
	old := procNetRoute
	t.Cleanup(func() { procNetRoute = old })
	for _, iface := range []string{"enp3s0", "br-lan"} {
		t.Run(iface, func(t *testing.T) {
			procNetRoute = filepath.Join(t.TempDir(), "route")
			table := header + fmt.Sprintf("%s 0056A8C0 00000000 0001 0 0 100 00FFFFFF 0 0 0\n", iface)
			if err := os.WriteFile(procNetRoute, []byte(table), 0600); err != nil {
				t.Fatal(err)
			}
			if got := hostRouteOverlap(netip.MustParsePrefix("192.168.86.0/28")); got == "" {
				t.Fatal("customer LAN route was ignored solely because of its bridge name")
			}
		})
	}
}
