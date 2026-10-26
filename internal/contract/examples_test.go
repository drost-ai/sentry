package contract

import (
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// exampleTypes maps example file name prefixes to the contract type each
// example must satisfy (schema and semantic validation).
var exampleTypes = map[string]func() any{
	"action-request":     func() any { return &ActionRequest{} },
	"preview-request":    func() any { return &PreviewRequest{} },
	"grant-spec":         func() any { return &GrantSpec{} },
	"target-config":      func() any { return &TargetConfig{} },
	"assessment-request": func() any { return &AssessmentRequest{} },
	"producer-record":    func() any { return &ProducerRecord{} },
	"policy-set":         func() any { return &PolicySet{} },
	"gateway-membership": func() any { return &GatewayMembership{} },
	"executor-ack":       func() any { return &ExecutorAck{} },
}

var (
	ipv4RE = regexp.MustCompile(`\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b`)
	hostRE = regexp.MustCompile(`"host":\s*"([^"]+)"|https?://([^/:"]+)`)
)

// synthetic address ranges: RFC 5737 documentation networks and loopback.
var syntheticNets = []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8"}

func isSyntheticIP(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		return true // not an address (for example a version number)
	}
	for _, cidr := range syntheticNets {
		_, network, _ := net.ParseCIDR(cidr)
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func TestExamplesValidateAndAreSynthetic(t *testing.T) {
	dir := filepath.Join(repoRoot(t), "api", "examples")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("no examples")
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		prefix := strings.SplitN(strings.TrimSuffix(e.Name(), ".json"), ".", 2)[0]
		newValue, ok := exampleTypes[prefix]
		if !ok {
			t.Errorf("%s: no contract type registered for prefix %q", e.Name(), prefix)
			continue
		}
		value := newValue()
		if err := DecodeBytes(data, value); err != nil {
			t.Errorf("%s: %v", e.Name(), err)
		}
		if v, ok := value.(interface{ Validate(string) error }); ok {
			if err := v.Validate(RoleDefender); err != nil {
				t.Errorf("%s: %v", e.Name(), err)
			}
		}
		for _, m := range ipv4RE.FindAllStringSubmatch(string(data), -1) {
			if !isSyntheticIP(m[1]) {
				t.Errorf("%s: address %s is outside documentation/loopback ranges", e.Name(), m[1])
			}
		}
		for _, m := range hostRE.FindAllStringSubmatch(string(data), -1) {
			host := m[1] + m[2]
			if !(strings.HasSuffix(host, ".example") || strings.HasSuffix(host, ".invalid") || host == "localhost" || isSyntheticIP(host) && net.ParseIP(host) != nil) {
				t.Errorf("%s: host %q is not a reserved example name", e.Name(), host)
			}
		}
	}
}
