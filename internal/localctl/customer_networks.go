package localctl

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// edgeNetworkFunc runs docker for the installation's networks (tests
// replace it).
var edgeNetworkFunc = func(args ...string) ([]byte, error) {
	return exec.Command("docker", args...).CombinedOutput()
}

// installationNetwork is one of the installation's two networks: its name,
// its key in the Compose manifests, the project that declares it, and the
// subnet it must have ("" for an automatic one).
type installationNetwork struct{ name, key, project, subnet string }

// networks lists them edge first: its subnet is explicit, so it is created
// before the runtime network takes one from Docker's automatic pools (which
// could otherwise hand out the edge prefix).
func (p *Profile) networks() []installationNetwork {
	nets := []installationNetwork{{p.edgeNetworkName(), "edge", p.edgeComposeProject(), p.Customer.FrontDoor.Subnet}}
	if !p.observing() {
		nets = append(nets, installationNetwork{p.runtimeNetworkName(), "runtime", p.composeProject(), ""})
	}
	return nets
}

// ownerLabels mark a network as this installation's. Prepare creates the
// networks with them; the networks Compose created for earlier releases
// carry them as well (next to a release label), so those are adopted.
func (p *Profile) ownerLabels(n installationNetwork) [][2]string {
	return [][2]string{
		{"ai.drost.sentry.installation", p.Installation},
		{"ai.drost.sentry.component", n.key + "-network"},
		{"com.docker.compose.project", n.project},
		{"com.docker.compose.network", n.key},
	}
}

// dockerNetwork is what docker network inspect reports about a network.
type dockerNetwork struct {
	ID      string            `json:"Id"`
	Name    string            `json:"Name"`
	Driver  string            `json:"Driver"`
	Labels  map[string]string `json:"Labels"`
	Options map[string]string `json:"Options"`
	IPAM    struct {
		Config []struct {
			Subnet string `json:"Subnet"`
		} `json:"Config"`
	} `json:"IPAM"`
}

// inspectNetwork reports the network called name, or nil when there is
// none. Any other failure is an error: an engine that does not answer does
// not show that the network is absent.
func inspectNetwork(name string) (*dockerNetwork, error) {
	out, err := edgeNetworkFunc("network", "inspect", name)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(msg, "No such network") || strings.Contains(msg, "network "+name+" not found") {
			return nil, nil
		}
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("inspect network %s: %s", name, msg)
	}
	var found []dockerNetwork
	if err := json.Unmarshal(out, &found); err != nil {
		return nil, fmt.Errorf("inspect network %s: unreadable answer: %w", name, err)
	}
	if len(found) != 1 || found[0].Name != name || found[0].ID == "" {
		return nil, fmt.Errorf("inspect network %s: Docker reported %d networks, not the one of that name", name, len(found))
	}
	return &found[0], nil
}

// notOwned says why network d is not this installation's network n ("" when
// it is): it must carry every owner label and, when this installation
// recorded an ID under that name, be that object.
func (p *Profile) notOwned(n installationNetwork, d *dockerNetwork, recorded string) string {
	for _, l := range p.ownerLabels(n) {
		if v, ok := d.Labels[l[0]]; !ok {
			return fmt.Sprintf("it has no label %s=%s", l[0], l[1])
		} else if v != l[1] {
			return fmt.Sprintf("its label %s is %q, not %q", l[0], v, l[1])
		}
	}
	if recorded != "" && recorded != d.ID {
		return fmt.Sprintf("it is network %s, not %s, which this installation created or adopted", shortID(d.ID), shortID(recorded))
	}
	return ""
}

// validateNetwork checks ownership and configuration before reuse or a
// route exemption for this installation's existing edge network.
func (p *Profile) validateNetwork(n installationNetwork, d *dockerNetwork, recorded string) error {
	if why := p.notOwned(n, d, recorded); why != "" {
		return fmt.Errorf("network %s exists and is not this installation's: %s. It was left unchanged and nothing was started; remove it if nothing uses it, or choose another installation name", n.name, why)
	}
	if d.Driver != "bridge" {
		return fmt.Errorf("network %s exists with driver %q, not bridge; remove the installation (drostctl install remove) and prepare again", n.name, d.Driver)
	}
	if n.subnet != "" {
		var have []string
		for _, c := range d.IPAM.Config {
			have = append(have, c.Subnet)
		}
		if len(have) != 1 || have[0] != n.subnet {
			return fmt.Errorf("network %s exists with subnet %v, the profile names %s; remove the installation (drostctl install remove) before changing front_door.subnet", n.name, have, n.subnet)
		}
	}
	return nil
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// networksFile records the Docker IDs, by name, of the runtime and edge
// networks this installation created or adopted; remove deletes only those
// objects.
func (l Layout) networksFile() string { return filepath.Join(l.Root, "networks.json") }

func loadNetworkIDs(l Layout) (map[string]string, error) {
	ids := map[string]string{}
	data, err := os.ReadFile(l.networksFile())
	if os.IsNotExist(err) {
		return ids, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &ids); err != nil {
		return nil, fmt.Errorf("network record %s is unreadable; inspect it before continuing", l.networksFile())
	}
	return ids, nil
}

func saveNetworkIDs(l Layout, ids map[string]string) error {
	if err := os.MkdirAll(l.Root, 0o700); err != nil {
		return err
	}
	return writeFile(l.networksFile(), renderJSON(ids), 0o600, true)
}

// ensureNetworks creates the installation's edge and runtime networks when
// they are absent: the edge network first, with the profile's subnet, both
// with the owner labels (Compose's own project and network labels among
// them, so a CLI that still declares a network as its own accepts it). The
// projects join them as external networks, so no Compose version compares
// or recreates them; Compose 2.25 and later otherwise try to recreate a
// project network whose configuration changed and fail while containers
// are attached.
//
// Every existing network of those names is checked before anything is
// created: it must carry the owner labels (an installation from an earlier
// release keeps the networks Compose created, which do), be the object
// recorded for it, if any, and be a bridge; the edge network must have the
// profile's subnet. Another owner's network is refused and left unchanged.
// Each ID is recorded as soon as it is known, and a network created before
// an interruption kept its record from being written is adopted by its
// labels when the step runs again.
func (p *Profile) ensureNetworks() (string, error) {
	l := p.Layout()
	ids, err := loadNetworkIDs(l)
	if err != nil {
		return "", err
	}
	nets := p.networks()
	found := make([]*dockerNetwork, len(nets))
	for i, n := range nets {
		d, err := inspectNetwork(n.name)
		if err != nil {
			return "", err
		}
		if d == nil {
			continue
		}
		if err := p.validateNetwork(n, d, ids[n.name]); err != nil {
			return "", err
		}
		found[i] = d
	}
	var done []string
	for i, n := range nets {
		if d := found[i]; d != nil {
			if ids[n.name] != d.ID {
				ids[n.name] = d.ID
				if err := saveNetworkIDs(l, ids); err != nil {
					return "", err
				}
				done = append(done, n.name+" "+shortID(d.ID)+" present, adopted")
				continue
			}
			done = append(done, n.name+" "+shortID(d.ID)+" present")
			continue
		}
		args := []string{"network", "create", "--driver", "bridge"}
		if n.subnet != "" {
			args = append(args, "--subnet", n.subnet)
		}
		for _, lb := range p.ownerLabels(n) {
			args = append(args, "--label", lb[0]+"="+lb[1])
		}
		out, err := edgeNetworkFunc(append(args, n.name)...)
		if err != nil {
			return "", fmt.Errorf("create network %s: %s", n.name, strings.TrimSpace(string(out)))
		}
		words := strings.Fields(string(out))
		if len(words) == 0 {
			return "", fmt.Errorf("create network %s: Docker reported no network ID", n.name)
		}
		ids[n.name] = words[len(words)-1]
		if err := saveNetworkIDs(l, ids); err != nil {
			return "", err
		}
		done = append(done, n.name+" "+shortID(ids[n.name])+" created")
	}
	return strings.Join(done, ", "), nil
}

// removeNetworks deletes the installation's networks after its projects
// are down. Each is inspected again first and removed by ID only when it is
// still this installation's (owner labels, and the recorded object when
// there is a record); another owner's network of that name is left in
// place and reported. The record is cleared once neither network is left
// to this installation.
func (p *Profile) removeNetworks(out io.Writer) (string, error) {
	l := p.Layout()
	ids, err := loadNetworkIDs(l)
	if err != nil {
		return "", err
	}
	var done []string
	for _, n := range p.networks() {
		d, err := inspectNetwork(n.name)
		if err != nil {
			return "", err
		}
		if d == nil {
			done = append(done, n.name+" absent")
			continue
		}
		if why := p.notOwned(n, d, ids[n.name]); why != "" {
			fmt.Fprintf(out, "  left network %s (%s) in place: it is not this installation's: %s\n", n.name, shortID(d.ID), why)
			done = append(done, n.name+" left in place (not this installation's)")
			continue
		}
		if b, err := edgeNetworkFunc("network", "rm", d.ID); err != nil && !strings.Contains(string(b), "not found") && !strings.Contains(string(b), "No such network") {
			return "", fmt.Errorf("remove network %s: %s", n.name, strings.TrimSpace(string(b)))
		}
		done = append(done, n.name+" "+shortID(d.ID)+" removed")
	}
	if err := saveNetworkIDs(l, map[string]string{}); err != nil {
		return "", err
	}
	return strings.Join(done, ", "), nil
}
