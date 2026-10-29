package localctl

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

// All Docker calls in these tests use an in-memory stand-in. No daemon,
// customer project or network is touched.
func TestReviewExistingNetworksNeedOwnership(t *testing.T) {
	p, err := LoadProfile(writeCustomerProfile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	old := edgeNetworkFunc
	edgeNetworkFunc = func(args ...string) ([]byte, error) {
		name := args[len(args)-1]
		subnet := "172.30.0.0/16"
		if name == p.edgeNetworkName() {
			subnet = p.Customer.FrontDoor.Subnet
		}
		if len(args) > 1 && args[1] == "inspect" {
			if strings.Contains(strings.Join(args, " "), ".IPAM.Config") {
				return []byte(subnet + " "), nil
			}
			b, _ := json.Marshal([]any{map[string]any{
				"Id": "customer-network-id", "Name": name, "Driver": "bridge",
				"Labels": map[string]string{"customer.owner": "other-project"},
				"IPAM":   map[string]any{"Config": []any{map[string]string{"Subnet": subnet}}},
			}})
			return b, nil
		}
		t.Fatalf("unexpected network mutation: %v", args)
		return nil, errors.New("unexpected mutation")
	}
	t.Cleanup(func() { edgeNetworkFunc = old })
	if _, err := p.ensureNetworks(); err == nil {
		t.Fatal("accepted existing networks without establishing installation ownership")
	}
}

func TestReviewRemovalPreservesUnownedNetworks(t *testing.T) {
	p, err := LoadProfile(writeCustomerProfile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	// Model a previously prepared installation whose former network
	// names are now occupied by another project's networks.
	if err := (&Checkpoints{Format: CheckpointsFormat, Installation: p.Installation,
		Phase: PhasePrepared, Release: &AppliedRelease{Version: "0.4.0-rc.15"}}).save(p); err != nil {
		t.Fatal(err)
	}
	oldRun, oldNetwork := composeProjectRun, edgeNetworkFunc
	composeProjectRun = func(string, string, io.Writer, ...string) error { return nil }
	var removals []string
	edgeNetworkFunc = func(args ...string) ([]byte, error) {
		if len(args) > 1 && args[1] == "rm" {
			removals = append(removals, args[len(args)-1])
			return nil, nil
		}
		b, _ := json.Marshal([]any{map[string]any{
			"Id": "customer-network-id", "Name": args[len(args)-1],
			"Driver": "bridge", "Labels": map[string]string{"customer.owner": "other-project"},
		}})
		return b, nil
	}
	t.Cleanup(func() { composeProjectRun, edgeNetworkFunc = oldRun, oldNetwork })
	_ = RemoveCustomer(p, false, io.Discard)
	if len(removals) > 0 {
		t.Fatalf("issued removal without checking ownership: %v", removals)
	}
}

func TestReviewExplicitEdgeSubnetReservedBeforeAutomaticNetwork(t *testing.T) {
	p, err := LoadProfile(writeCustomerProfile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	p.Customer.FrontDoor.Subnet = "172.19.0.0/16"
	// The explicit edge prefix is free at preflight. A fresh engine's
	// automatic address pool can choose that same prefix.
	old := edgeNetworkFunc
	allocated := map[string]string{}
	edgeNetworkFunc = func(args ...string) ([]byte, error) {
		name := args[len(args)-1]
		switch args[1] {
		case "inspect":
			if s, ok := allocated[name]; ok {
				return []byte(s + " "), nil
			}
			return []byte("No such network"), errors.New("not found")
		case "create":
			requested := ""
			for i, a := range args {
				if a == "--subnet" {
					requested = args[i+1]
				}
			}
			if requested == "" {
				requested = p.Customer.FrontDoor.Subnet
				for _, used := range allocated {
					if used == requested {
						requested = "172.31.0.0/16"
						break
					}
				}
			} else {
				for _, used := range allocated {
					if used == requested {
						return []byte("Pool overlaps with other one on this address space"), errors.New("overlap")
					}
				}
			}
			allocated[name] = requested
			return []byte(name), nil
		}
		return nil, errors.New("unexpected command")
	}
	t.Cleanup(func() { edgeNetworkFunc = old })
	if _, err := p.ensureNetworks(); err != nil {
		t.Fatalf("automatic runtime allocation consumed the explicitly requested edge prefix: %v", err)
	}
}
