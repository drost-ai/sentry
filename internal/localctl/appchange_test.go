package localctl

import (
	"errors"
	"strings"
	"testing"
)

func TestRemoveServicePorts(t *testing.T) {
	cases := []struct {
		name, in, want string
		removed        int
		err            string
	}{
		{"short syntax, only entry", `services:
  gitea:
    image: gitea
    ports:
      - "127.0.0.1:3000:3000"
    volumes:
      - data:/data
`, `services:
  gitea:
    image: gitea
    volumes:
      - data:/data
`, 1, ""},
		{"keeps other ports and services", `name: x
services:
  web:
    ports:
      - 2222:22   # ssh stays
      - "8080:3000"
  db:
    ports:
      - "3000:3000"
`, `name: x
services:
  web:
    ports:
      - 2222:22   # ssh stays
  db:
    ports:
      - "3000:3000"
`, 1, ""},
		{"long syntax", `services:
  web:
    image: x
    ports:
      - target: 3000
        published: "8080"
        host_ip: 127.0.0.1
      - target: 22
        published: "2222"
`, `services:
  web:
    image: x
    ports:
      - target: 22
        published: "2222"
`, 1, ""},
		{"sequence at key indent", `services:
  web:
    ports:
    - 3000:3000
    environment:
      A: b
`, `services:
  web:
    environment:
      A: b
`, 1, ""},
		{"no ports", "services:\n  web:\n    image: x\n", "services:\n  web:\n    image: x\n", 0, ""},
		{"other service only", "services:\n  other:\n    ports:\n      - 3000:3000\n", "services:\n  other:\n    ports:\n      - 3000:3000\n", 0, ""},
		{"flow sequence refused", "services:\n  web:\n    ports: [\"3000:3000\"]\n", "", 0, "flow sequence"},
		{"variable refused", "services:\n  web:\n    ports:\n      - \"${PORT}:3000\"\n", "", 0, "variable"},
		{"range refused", "services:\n  web:\n    ports:\n      - 3000-3005:3000-3005\n", "", 0, "range"},
		{"tabs refused", "services:\n\tweb:\n", "", 0, "tab"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, removed, err := removeServicePorts([]byte(tc.in), map[bool]string{true: "gitea", false: "web"}[strings.Contains(tc.in, "gitea:")], 3000)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want || len(removed) != tc.removed {
				t.Fatalf("got\n%s\nremoved %v", got, removed)
			}
		})
	}
}

// E04-A16: the change plan is bound to the files and verified with Compose's
// own normalization; anything beyond the port removal is refused.
func TestPlanAppChangeVerifiesWithCompose(t *testing.T) {
	path := writeCustomerProfile(t, nil)
	p, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := func(ports []any, extra map[string]any) map[string]any {
		svc := map[string]any{"image": "gitea"}
		if ports != nil {
			svc["ports"] = ports
		}
		for k, v := range extra {
			svc[k] = v
		}
		return map[string]any{"name": "gitea-example", "services": map[string]any{"gitea": svc}}
	}
	published := []any{map[string]any{"mode": "ingress", "host_ip": "127.0.0.1", "target": float64(3000), "published": "3000", "protocol": "tcp"}}
	defer func() { ComposeConfigFunc = composeConfigJSON }()
	call := 0
	ComposeConfigFunc = func(_, _ string, files []string) (map[string]any, error) {
		call++
		if call == 1 {
			return cfg(published, nil), nil
		}
		return cfg(nil, nil), nil
	}
	plan, err := PlanAppChange(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Removed) != 1 || len(plan.Files) != 1 || plan.Files[0].BeforeSHA256 == plan.Files[0].AfterSHA256 || !strings.Contains(plan.Files[0].Diff, `-      - "127.0.0.1:3000:3000"`) {
		t.Fatalf("plan %+v", plan)
	}
	// Compose sees another difference: refused, owner makes the change.
	call = 0
	ComposeConfigFunc = func(_, _ string, files []string) (map[string]any, error) {
		call++
		if call == 1 {
			return cfg(published, nil), nil
		}
		return cfg(nil, map[string]any{"restart": "always"}), nil
	}
	if _, err := PlanAppChange(p); !errors.Is(err, ErrManualChange) {
		t.Fatalf("extra difference: %v", err)
	}
	// A published port Compose reports but no file declares is the owner's
	// to remove.
	ComposeConfigFunc = func(_, _ string, _ []string) (map[string]any, error) {
		c := cfg(published, nil)
		c["services"] = map[string]any{"web": c["services"].(map[string]any)["gitea"]}
		return c, nil
	}
	p.Customer.Application.Service = "web"
	if _, err := PlanAppChange(p); !errors.Is(err, ErrManualChange) {
		t.Fatalf("undeclared port: %v", err)
	}
}
