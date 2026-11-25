// Package architecture enforces repository-wide dependency and authority
// boundaries. These tests inspect the real build graph with `go list`, so a
// new import that crosses a boundary fails the ordinary test suite.
package architecture

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

const modulePath = "github.com/drost-ai/sentry"

// allowedModules are the only non-standard-library modules that may be linked
// into a shipped binary. Each entry is reviewed in docs/dependencies.md; adding
// one requires updating that inventory.
var allowedModules = map[string]bool{
	modulePath:         true,
	"go.etcd.io/bbolt": true,
	"golang.org/x/sys": true,
	// PostgreSQL catalog (E03 SC-03): pgx and its own dependencies.
	"github.com/jackc/pgx/v5":        true,
	"github.com/jackc/pgpassfile":    true,
	"github.com/jackc/pgservicefile": true,
	"github.com/jackc/puddle/v2":     true,
	"golang.org/x/sync":              true,
	"golang.org/x/text":              true,
	// S3 archive and KMS key adapters (E03 SC-06/SC-07): the AWS SDK for
	// Go v2 modules and smithy-go, all Apache-2.0 (docs/dependencies.md);
	// sentry-platform only.
	"github.com/aws/aws-sdk-go-v2":                                  true,
	"github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream":         true,
	"github.com/aws/aws-sdk-go-v2/config":                           true,
	"github.com/aws/aws-sdk-go-v2/credentials":                      true,
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds":                 true,
	"github.com/aws/aws-sdk-go-v2/internal/configsources":           true,
	"github.com/aws/aws-sdk-go-v2/internal/endpoints/v2":            true,
	"github.com/aws/aws-sdk-go-v2/internal/v4a":                     true,
	"github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding": true,
	"github.com/aws/aws-sdk-go-v2/service/internal/checksum":        true,
	"github.com/aws/aws-sdk-go-v2/service/internal/presigned-url":   true,
	"github.com/aws/aws-sdk-go-v2/service/internal/s3shared":        true,
	"github.com/aws/aws-sdk-go-v2/service/kms":                      true,
	"github.com/aws/aws-sdk-go-v2/service/s3":                       true,
	"github.com/aws/aws-sdk-go-v2/service/signin":                   true,
	"github.com/aws/aws-sdk-go-v2/service/sso":                      true,
	"github.com/aws/aws-sdk-go-v2/service/ssooidc":                  true,
	"github.com/aws/aws-sdk-go-v2/service/sts":                      true,
	"github.com/aws/smithy-go":                                      true,
	// MCP stdio bridge (E04 CP-10): the official MCP Go SDK and the modules
	// it links (docs/dependencies.md); sentry-mcp only.
	"github.com/modelcontextprotocol/go-sdk": true,
	"github.com/google/jsonschema-go":        true,
	"github.com/segmentio/encoding":          true,
	"github.com/segmentio/asm":               true,
	"github.com/yosida95/uritemplate/v3":     true,
	"golang.org/x/oauth2":                    true,
	"golang.org/x/time":                      true,
}

// mcpOnlyModules may be linked by sentry-mcp and nothing else.
var mcpOnlyModules = []string{"github.com/modelcontextprotocol/go-sdk", "github.com/google/jsonschema-go", "github.com/segmentio/encoding",
	"github.com/segmentio/asm", "github.com/yosida95/uritemplate/v3", "golang.org/x/oauth2", "golang.org/x/time"}

// mcpAllowed are the only Sentry packages the bridge links: the public API
// client and contract, never administration, deployment or storage code.
var mcpAllowed = []string{
	modulePath + "/cmd/sentry-mcp",
	modulePath + "/internal/mcpbridge",
	modulePath + "/internal/apiclient",
	modulePath + "/internal/contract",
	modulePath + "/internal/schema",
	modulePath + "/internal/cli",
	modulePath + "/internal/version",
}

func TestMCPBridgeBoundary(t *testing.T) {
	for _, dep := range listDeps(t, "./cmd/sentry-mcp") {
		if dep.module != modulePath {
			continue
		}
		ok := false
		for _, prefix := range mcpAllowed {
			ok = ok || dep.importPath == prefix || strings.HasPrefix(dep.importPath, prefix+"/")
		}
		if !ok {
			t.Errorf("sentry-mcp links %s, outside its boundary", dep.importPath)
		}
	}
	for _, binary := range []string{"./cmd/sentry-platform", "./cmd/sentry-gateway", "./cmd/drostctl", "./cmd/sentry-frontdoor", "./cmd/sentry-restoration", "./cmd/sentry-fixture"} {
		for _, dep := range listDeps(t, binary) {
			for _, m := range mcpOnlyModules {
				if dep.module == m {
					t.Errorf("%s links %s, which only the MCP bridge may link", binary, dep.importPath)
				}
			}
		}
	}
}

// forbiddenFragments catch model/provider SDKs, agent orchestration and the
// predecessor repository. The platform validates and executes authority; it
// never contains AI reasoning or a private agent-core dependency.
var forbiddenFragments = []string{
	"anthropic", "openai", "langchain", "genai", "generative-ai", "ollama",
	"mistral", "cohere", "huggingface", "bedrock", "vertexai", "agent-core",
	"agentcore", "security-gateway", "llm",
}

type pkg struct {
	importPath string
	module     string
}

func listDeps(t *testing.T, patterns ...string) []pkg {
	t.Helper()
	args := append([]string{"list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}\t{{with .Module}}{{.Path}}{{end}}{{end}}"}, patterns...)
	cmd := exec.Command(goTool(), args...)
	cmd.Dir = repoRoot(t)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
	}
	var deps []pkg
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		importPath, module, _ := strings.Cut(line, "\t")
		deps = append(deps, pkg{importPath: importPath, module: module})
	}
	return deps
}

func goTool() string {
	candidate := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(candidate); err == nil {
		return candidate
	}
	return "go"
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

func TestShippedBinariesLinkOnlyReviewedModules(t *testing.T) {
	var unexpected []string
	for _, dep := range listDeps(t, "./cmd/...") {
		if !allowedModules[dep.module] {
			unexpected = append(unexpected, dep.importPath+" ("+dep.module+")")
		}
	}
	sort.Strings(unexpected)
	if len(unexpected) > 0 {
		t.Fatalf("binaries link unreviewed modules; review and record them in docs/dependencies.md first:\n%s", strings.Join(unexpected, "\n"))
	}
}

func TestNoModelProviderOrPredecessorImports(t *testing.T) {
	for _, dep := range listDeps(t, "./...") {
		lower := strings.ToLower(dep.importPath)
		for _, fragment := range forbiddenFragments {
			if strings.Contains(lower, fragment) {
				t.Errorf("forbidden dependency %s matches %q", dep.importPath, fragment)
			}
		}
	}
}

// authorityBoundaries lists internal packages a binary must never link. The
// gateway holds producer and executor credentials only: it cannot open the
// platform catalog, mint grants or serve the public API. drostctl administers
// through the authenticated admin API, never by writing the catalog directly.
// The fixture is an ordinary application and links no Sentry runtime package.
var authorityBoundaries = map[string][]string{
	"./cmd/sentry-gateway": {
		modulePath + "/internal/store",
		modulePath + "/internal/auth",
		modulePath + "/internal/api",
		modulePath + "/internal/action",
		modulePath + "/internal/detect",
		modulePath + "/internal/platform",
		modulePath + "/internal/catalog",
		modulePath + "/internal/archive",
		"github.com/jackc/pgx/v5",
		"github.com/aws/aws-sdk-go-v2",
	},
	// The node and audit agents hold sensor credentials only: they cannot
	// open the catalog, serve the API, authorize or act.
	"./cmd/sentry-sensor": {
		modulePath + "/internal/store",
		modulePath + "/internal/auth",
		modulePath + "/internal/api",
		modulePath + "/internal/action",
		modulePath + "/internal/detect",
		modulePath + "/internal/platform",
		modulePath + "/internal/catalog",
		modulePath + "/internal/archive",
		modulePath + "/internal/gateway",
		"github.com/jackc/pgx/v5",
		"github.com/aws/aws-sdk-go-v2",
	},
	"./cmd/drostctl": {
		modulePath + "/internal/store",
		modulePath + "/internal/gateway",
		modulePath + "/internal/catalog",
		"go.etcd.io/bbolt",
		"github.com/jackc/pgx/v5",
		"github.com/aws/aws-sdk-go-v2",
		modulePath + "/internal/archive",
		modulePath + "/internal/keys",
	},
}

var fixtureAllowed = []string{
	modulePath + "/cmd/sentry-fixture",
	modulePath + "/internal/fixture",
	modulePath + "/internal/cli",
	modulePath + "/internal/version",
}

// consoleAllowed are the only Sentry packages the operator console links: the
// public API client and contract. It shows what a reader principal may read,
// so it never links administration, storage, gateway or deployment code, and
// it links no third-party module.
var consoleAllowed = []string{
	modulePath + "/cmd/sentry-console",
	modulePath + "/internal/console",
	modulePath + "/internal/apiclient",
	modulePath + "/internal/contract",
	modulePath + "/internal/schema",
	modulePath + "/internal/cli",
	modulePath + "/internal/version",
}

func TestConsoleBoundary(t *testing.T) {
	for _, dep := range listDeps(t, "./cmd/sentry-console") {
		if dep.module != modulePath {
			t.Errorf("sentry-console links non-module dependency %s", dep.importPath)
			continue
		}
		allowed := false
		for _, prefix := range consoleAllowed {
			if dep.importPath == prefix || strings.HasPrefix(dep.importPath, prefix+"/") {
				allowed = true
			}
		}
		if !allowed {
			t.Errorf("sentry-console links %s, outside its boundary", dep.importPath)
		}
	}
}

// edgeAllowed are the only Sentry packages the front door and the
// restoration path may link (E04 CP-05). They must keep working while the
// gateway or the platform is down or broken, so they share no gateway
// runtime, platform, catalog, API client or credential code, and they link
// no third-party module: only listener parsing (PROXY v2), certificate
// files and the restoration authority.
var edgeAllowed = map[string][]string{
	"./cmd/sentry-frontdoor": {
		modulePath + "/cmd/sentry-frontdoor",
		modulePath + "/internal/frontdoor",
		modulePath + "/internal/emergency",
		modulePath + "/internal/gateway/listener",
		modulePath + "/internal/contract",
		modulePath + "/internal/schema",
		modulePath + "/internal/cli",
		modulePath + "/internal/version",
	},
	"./cmd/sentry-restoration": {
		modulePath + "/cmd/sentry-restoration",
		modulePath + "/internal/restorepath",
		modulePath + "/internal/tlsfiles",
		modulePath + "/internal/cli",
		modulePath + "/internal/version",
	},
}

func TestEdgeBinariesStayIndependent(t *testing.T) {
	for binary, allowedPrefixes := range edgeAllowed {
		for _, dep := range listDeps(t, binary) {
			if dep.module != modulePath {
				t.Errorf("%s links non-module dependency %s", binary, dep.importPath)
				continue
			}
			allowed := false
			for _, prefix := range allowedPrefixes {
				if dep.importPath == prefix || strings.HasPrefix(dep.importPath, prefix+"/") {
					allowed = true
				}
			}
			if !allowed {
				t.Errorf("%s links %s, outside its independence boundary", binary, dep.importPath)
			}
		}
	}
}

func TestBinaryAuthorityBoundaries(t *testing.T) {
	for binary, forbidden := range authorityBoundaries {
		for _, dep := range listDeps(t, binary) {
			for _, prefix := range forbidden {
				if dep.importPath == prefix || strings.HasPrefix(dep.importPath, prefix+"/") {
					t.Errorf("%s links %s, which crosses its authority boundary", binary, dep.importPath)
				}
			}
		}
	}
	for _, dep := range listDeps(t, "./cmd/sentry-fixture") {
		if dep.module != modulePath {
			t.Errorf("fixture links non-module dependency %s", dep.importPath)
			continue
		}
		allowed := false
		for _, prefix := range fixtureAllowed {
			if dep.importPath == prefix || strings.HasPrefix(dep.importPath, prefix+"/") {
				allowed = true
			}
		}
		if !allowed {
			t.Errorf("fixture links Sentry runtime package %s", dep.importPath)
		}
	}
}

func TestPlanningDirectoryIsIgnoredAndUntracked(t *testing.T) {
	root := repoRoot(t)
	if _, err := os.Stat(filepath.Join(root, ".git")); err != nil {
		t.Skip("not a git checkout")
	}
	ignored := exec.Command("git", "check-ignore", "-q", "product-planning/README.md")
	ignored.Dir = root
	if err := ignored.Run(); err != nil {
		t.Fatalf("product-planning must stay ignored: %v", err)
	}
	tracked := exec.Command("git", "ls-files", "product-planning", ".sentry-local", "qualification-runs")
	tracked.Dir = root
	out, err := tracked.Output()
	if err != nil {
		t.Fatal(err)
	}
	if len(bytes.TrimSpace(out)) > 0 {
		t.Fatalf("private planning or runtime state is tracked:\n%s", out)
	}
}

func TestNoSecretMaterialIsTracked(t *testing.T) {
	root := repoRoot(t)
	if _, err := os.Stat(filepath.Join(root, ".git")); err != nil {
		t.Skip("not a git checkout")
	}
	list := exec.Command("git", "ls-files")
	list.Dir = root
	out, err := list.Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		base := filepath.Base(name)
		if base == "publisher-key.pem" && isEvaluationPublicKey(root, name) {
			continue
		}
		for _, suffix := range []string{".token", ".key", ".pem", ".db"} {
			if strings.HasSuffix(base, suffix) {
				t.Errorf("tracked file %s looks like key, credential or database material", name)
			}
		}
	}
}

// Only the public Ed25519 key in a sealed evaluation packet is eligible
// for tracking. The packet verifier also checks it against its trust policy.
func isEvaluationPublicKey(root, name string) bool {
	allowed, err := filepath.Match("docs/qualification/m4-deployed/release-*/publisher-key.pem", name)
	if err != nil || !allowed {
		return false
	}
	data, err := os.ReadFile(filepath.Join(root, name))
	if err != nil {
		return false
	}
	if !bytes.HasPrefix(data, []byte("-----BEGIN PUBLIC KEY-----\n")) {
		return false
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return false
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	_, pub := key.(ed25519.PublicKey)
	return err == nil && pub
}

// The ownership/publication experiment has its own prototype namespaces and
// incomplete GC/history contracts. Linking it from a shipped command would
// silently expose an unqualified storage path.
func TestPreparedPublicationPrototypeIsNotShipped(t *testing.T) {
	for _, dep := range listDeps(t, "./cmd/...") {
		if dep.importPath == modulePath+"/internal/preparedpublication" {
			t.Fatal("a shipped command links the unqualified publication prototype")
		}
	}
}
