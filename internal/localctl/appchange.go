package localctl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// AppChangeFormat identifies an application change plan.
const AppChangeFormat = "drost.sentry.app-change-plan.v1"

// AppChangePlan is the only change drostctl makes to a customer's
// application: removing the published ports of the application's HTTP
// port, so the front door and Sentry are the only way in. It is computed
// against the exact bytes of the customer's Compose files, verified with
// Compose itself (the normalized configuration differs in nothing but the
// removed port entries), shown in full and applied only when the customer
// passes this plan back, unchanged, to cutover.
type AppChangePlan struct {
	Format       string          `json:"format"`
	Installation string          `json:"installation"`
	Project      string          `json:"compose_project"`
	Service      string          `json:"service"`
	Port         int             `json:"port"`
	WorkingDir   string          `json:"working_dir"`
	Files        []AppChangeFile `json:"files"`
	Recreate     []string        `json:"recreate_command"`
	Removed      []string        `json:"removed_ports"`
	Remaining    []string        `json:"remaining_published_ports"`
	// Inputs binds, by digest only (resolved values can be secrets), what
	// the recreated service depends on besides the Compose files: the
	// project's .env file and the service's resolved configuration.
	Inputs    map[string]string `json:"inputs,omitempty"`
	Verified  string            `json:"semantic_check"`
	CreatedAt time.Time         `json:"created_at"`
	Digest    string            `json:"digest"`
}

// AppChangeFile is one Compose file's change.
type AppChangeFile struct {
	Path         string `json:"path"`
	BeforeSHA256 string `json:"before_sha256"`
	AfterSHA256  string `json:"after_sha256"`
	Diff         string `json:"diff"`
	after        []byte
}

// ErrManualChange means the change cannot be computed safely; the plan
// explains the exact change the owner must make instead.
var ErrManualChange = errors.New("the application change must be made by its owner")

func digestBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func appChangeDigest(c *AppChangePlan) string {
	cp := *c
	cp.Digest, cp.CreatedAt = "", time.Time{}
	data, _ := json.Marshal(cp)
	return digestBytes(data)
}

// ComposeConfigFunc returns Compose's normalized configuration (tests
// replace it).
var ComposeConfigFunc = composeConfigJSON

func composeConfigJSON(workingDir, project string, files []string) (map[string]any, error) {
	args := []string{"compose", "--project-directory", workingDir, "-p", project}
	for _, f := range files {
		args = append(args, "-f", f)
	}
	args = append(args, "config", "--format", "json")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Dir = workingDir
	cmd.Env = composeEnviron(os.Environ())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		// Compose's message may quote configuration values; report only
		// that it failed and where.
		return nil, fmt.Errorf("docker compose config failed for %s (run it yourself to see why)", strings.Join(files, ", "))
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// appInputDigests binds the inputs of the application service beyond its
// Compose files: the project directory's .env file (which Compose reads
// for interpolation) and the service's resolved configuration as docker
// compose config reports it, with the project's networks and volumes.
// The resolved configuration already reflects .env, env_file contents and
// the variables of the environment drostctl runs Compose with (the same
// for planning, cutover and recreation), so any change to what docker
// compose up would apply changes this digest. Only digests are recorded.
func appInputDigests(workingDir string, cfg map[string]any, service string) (map[string]string, error) {
	out := map[string]string{"dotenv": "absent"}
	if d, err := fileDigest(filepath.Join(workingDir, ".env")); err == nil {
		out["dotenv"] = d
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("application .env: %w", err)
	}
	svcs, _ := cfg["services"].(map[string]any)
	if svcs[service] == nil {
		return nil, fmt.Errorf("docker compose config has no service %q", service)
	}
	data, err := json.Marshal(map[string]any{"service": svcs[service], "networks": cfg["networks"], "volumes": cfg["volumes"]})
	if err != nil {
		return nil, err
	}
	out["resolved_service_config"] = digestBytes(data)
	return out, nil
}

// PlanAppChange computes the application change plan for a customer
// profile. It reads the customer's files and runs Compose's configuration
// check; it writes nothing.
func PlanAppChange(p *Profile) (*AppChangePlan, error) {
	if !p.customer() {
		return nil, errors.New("application change plans exist for customer profiles only")
	}
	a := p.Customer.Application
	c := &AppChangePlan{Format: AppChangeFormat, Installation: p.Installation, Project: a.Project, Service: a.Service, Port: a.Port, WorkingDir: a.WorkingDir,
		Recreate: []string{"docker", "compose", "--project-directory", a.WorkingDir, "-p", a.Project}, Removed: []string{}, Remaining: []string{}, CreatedAt: time.Now().UTC()}
	for _, f := range a.ComposeFiles {
		c.Recreate = append(c.Recreate, "-f", f)
	}
	c.Recreate = append(c.Recreate, "up", "-d", "--no-deps", a.Service)
	manual := func(reason string) error {
		return fmt.Errorf("%w: %s. Remove from service %q every ports entry that publishes container port %d (keep the service on network %s), then run drostctl install cutover with -app-change manual; cutover verifies that no such port remains", ErrManualChange, reason, a.Service, a.Port, a.Network)
	}
	changed := false
	for _, path := range a.ComposeFiles {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("application compose file: %w", err)
		}
		after, removed, err := removeServicePorts(data, a.Service, a.Port)
		if err != nil {
			return nil, manual(fmt.Sprintf("%s: %v", path, err))
		}
		f := AppChangeFile{Path: path, BeforeSHA256: digestBytes(data), AfterSHA256: digestBytes(after), after: after}
		if len(removed) > 0 {
			changed = true
			f.Diff = lineDiff(path, data, after)
			c.Removed = append(c.Removed, removed...)
		}
		c.Files = append(c.Files, f)
	}
	before, err := ComposeConfigFunc(a.WorkingDir, a.Project, a.ComposeFiles)
	if err != nil {
		return nil, err
	}
	if c.Inputs, err = appInputDigests(a.WorkingDir, before, a.Service); err != nil {
		return nil, err
	}
	for _, port := range servicePorts(before, a.Service) {
		if portTarget(port) != a.Port {
			c.Remaining = append(c.Remaining, describePort(port))
		}
	}
	if !changed {
		if len(servicePortsFor(before, a.Service, a.Port)) == 0 {
			c.Verified = "nothing to change: Compose publishes no port for container port " + strconv.Itoa(a.Port)
			c.Digest = appChangeDigest(c)
			return c, nil
		}
		return nil, manual("the published port is not declared in a form drostctl edits (or comes from another file)")
	}
	// Check the edited files with Compose itself, from a private copy.
	tmp, err := os.MkdirTemp("", "drostctl-app-change-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	var patched []string
	for i, f := range c.Files {
		dst := filepath.Join(tmp, fmt.Sprintf("%d-%s", i, filepath.Base(f.Path)))
		if err := os.WriteFile(dst, f.after, 0o600); err != nil {
			return nil, err
		}
		patched = append(patched, dst)
	}
	afterCfg, err := ComposeConfigFunc(a.WorkingDir, a.Project, patched)
	if err != nil {
		return nil, manual("Compose cannot read the edited files")
	}
	if err := sameExceptPorts(before, afterCfg, a.Service, a.Port); err != nil {
		return nil, manual(err.Error())
	}
	c.Verified = "docker compose config of the edited files equals the original except the removed ports of container port " + strconv.Itoa(a.Port)
	c.Digest = appChangeDigest(c)
	return c, nil
}

func servicePorts(cfg map[string]any, service string) []map[string]any {
	svcs, _ := cfg["services"].(map[string]any)
	svc, _ := svcs[service].(map[string]any)
	list, _ := svc["ports"].([]any)
	var out []map[string]any
	for _, p := range list {
		if m, ok := p.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func servicePortsFor(cfg map[string]any, service string, port int) []map[string]any {
	var out []map[string]any
	for _, p := range servicePorts(cfg, service) {
		if portTarget(p) == port {
			out = append(out, p)
		}
	}
	return out
}

func portTarget(p map[string]any) int {
	switch v := p["target"].(type) {
	case float64:
		return int(v)
	case string:
		n, _ := strconv.Atoi(v)
		return n
	}
	return 0
}

func describePort(p map[string]any) string {
	return fmt.Sprintf("%v:%v->%v/%v", p["host_ip"], p["published"], p["target"], p["protocol"])
}

// sameExceptPorts compares two normalized configurations: they must be
// equal once the given service's entries for container port are removed.
func sameExceptPorts(before, after map[string]any, service string, port int) error {
	strip := func(cfg map[string]any) map[string]any {
		data, _ := json.Marshal(cfg)
		var c map[string]any
		json.Unmarshal(data, &c)
		svcs, _ := c["services"].(map[string]any)
		svc, _ := svcs[service].(map[string]any)
		if svc == nil {
			return c
		}
		var keep []any
		list, _ := svc["ports"].([]any)
		for _, p := range list {
			if m, ok := p.(map[string]any); ok && portTarget(m) == port {
				continue
			}
			keep = append(keep, p)
		}
		if len(keep) == 0 {
			delete(svc, "ports")
		} else {
			svc["ports"] = keep
		}
		return c
	}
	if len(servicePortsFor(after, service, port)) > 0 {
		return errors.New("the edited files still publish the port")
	}
	if !reflect.DeepEqual(strip(before), strip(after)) {
		return errors.New("the edit would change more than the published ports")
	}
	return nil
}

var (
	reServices = regexp.MustCompile(`^services:\s*(#.*)?$`)
	reKey      = regexp.MustCompile(`^(\s+)(["']?)([A-Za-z0-9._-]+)(["']?):\s*(#.*)?$`)
	rePorts    = regexp.MustCompile(`^(\s+)ports:\s*(.*)$`)
	reItem     = regexp.MustCompile(`^(\s*)-\s*(.*)$`)
	reTarget   = regexp.MustCompile(`^\s*(?:-\s*)?target:\s*["']?(\d+)["']?\s*(#.*)?$`)
)

func indentOf(line string) int { return len(line) - len(strings.TrimLeft(line, " ")) }

func blankOrComment(line string) bool {
	t := strings.TrimSpace(line)
	return t == "" || strings.HasPrefix(t, "#")
}

// removeServicePorts edits a Compose file's text to drop the service's
// ports entries that publish container port. It handles block sequences
// of short ("8080:3000") and long (target:/published:) entries; anything
// else (flow sequences, anchors, tabs, ranges) is refused rather than
// guessed. The result is checked again by Compose before it is offered.
func removeServicePorts(data []byte, service string, port int) ([]byte, []string, error) {
	text := string(data)
	if strings.Contains(text, "\t") {
		return nil, nil, errors.New("the file contains tab characters")
	}
	lines := strings.SplitAfter(text, "\n")
	svcStart, svcIndent := -1, 0
	inServices := false
	for i, l := range lines {
		raw := strings.TrimRight(l, "\n")
		if reServices.MatchString(raw) {
			inServices = true
			continue
		}
		if inServices && !blankOrComment(raw) && indentOf(raw) == 0 {
			inServices = false
		}
		if m := reKey.FindStringSubmatch(raw); inServices && m != nil && m[3] == service && m[2] == m[4] {
			svcStart, svcIndent = i, len(m[1])
			break
		}
	}
	if svcStart < 0 {
		return data, nil, nil
	}
	svcEnd := len(lines)
	childIndent := -1
	for i := svcStart + 1; i < len(lines); i++ {
		raw := strings.TrimRight(lines[i], "\n")
		if blankOrComment(raw) {
			continue
		}
		if indentOf(raw) <= svcIndent {
			svcEnd = i
			break
		}
		if childIndent < 0 {
			childIndent = indentOf(raw)
		}
	}
	portsLine := -1
	for i := svcStart + 1; i < svcEnd; i++ {
		raw := strings.TrimRight(lines[i], "\n")
		if m := rePorts.FindStringSubmatch(raw); m != nil && len(m[1]) == childIndent {
			if rest := strings.TrimSpace(m[2]); rest != "" && !strings.HasPrefix(rest, "#") {
				return nil, nil, errors.New("ports is written as a flow sequence or anchor")
			}
			portsLine = i
			break
		}
	}
	if portsLine < 0 {
		return data, nil, nil
	}
	// Collect the items of the block sequence.
	type item struct{ start, end int }
	var items []item
	end := svcEnd
	for i := portsLine + 1; i < svcEnd; i++ {
		raw := strings.TrimRight(lines[i], "\n")
		if blankOrComment(raw) {
			continue
		}
		ind := indentOf(raw)
		if m := reItem.FindStringSubmatch(raw); m != nil && ind >= childIndent {
			if len(items) > 0 && ind != indentOf(strings.TrimRight(lines[items[0].start], "\n")) {
				return nil, nil, errors.New("ports items are not evenly indented")
			}
			items = append(items, item{start: i, end: i + 1})
			continue
		}
		if len(items) > 0 && ind > indentOf(strings.TrimRight(lines[items[len(items)-1].start], "\n")) {
			items[len(items)-1].end = i + 1
			continue
		}
		end = i
		break
	}
	_ = end
	var removed []string
	drop := map[int]bool{}
	for _, it := range items {
		target, desc, err := itemTarget(lines[it.start:it.end])
		if err != nil {
			return nil, nil, err
		}
		if target == port {
			for i := it.start; i < it.end; i++ {
				drop[i] = true
			}
			removed = append(removed, desc)
		}
	}
	if len(removed) == 0 {
		return data, nil, nil
	}
	if len(removed) == len(items) {
		drop[portsLine] = true
	}
	var out strings.Builder
	for i, l := range lines {
		if !drop[i] {
			out.WriteString(l)
		}
	}
	return []byte(out.String()), removed, nil
}

// itemTarget returns the container port of one ports entry.
func itemTarget(lines []string) (int, string, error) {
	first := strings.TrimRight(lines[0], "\n")
	m := reItem.FindStringSubmatch(first)
	value := strings.TrimSpace(m[2])
	if i := strings.Index(value, " #"); i >= 0 {
		value = strings.TrimSpace(value[:i])
	}
	if strings.Contains(value, ":") && (strings.HasPrefix(value, "target:") || strings.Contains(value, ": ")) || len(lines) > 1 {
		for _, l := range lines {
			if t := reTarget.FindStringSubmatch(strings.TrimRight(l, "\n")); t != nil {
				n, _ := strconv.Atoi(t[1])
				return n, strings.TrimSpace(strings.Join(lines, "")), nil
			}
		}
		return 0, "", errors.New("a long-syntax ports entry has no target")
	}
	v := strings.Trim(value, `"'`)
	if strings.HasPrefix(v, "&") || strings.HasPrefix(v, "*") || strings.Contains(v, "$") {
		return 0, "", errors.New("a ports entry uses an anchor, alias or variable")
	}
	v = strings.TrimSuffix(strings.TrimSuffix(v, "/tcp"), "/udp")
	parts := strings.Split(v, ":")
	last := parts[len(parts)-1]
	if strings.Contains(last, "-") {
		return 0, "", errors.New("a ports entry uses a port range")
	}
	n, err := strconv.Atoi(last)
	if err != nil {
		return 0, "", fmt.Errorf("ports entry %q is not understood", value)
	}
	return n, value, nil
}

// lineDiff renders a minimal unified-style diff of removed lines.
func lineDiff(path string, before, after []byte) string {
	b := strings.SplitAfter(string(before), "\n")
	a := strings.SplitAfter(string(after), "\n")
	var out strings.Builder
	fmt.Fprintf(&out, "--- %s (before)\n+++ %s (after)\n", path, path)
	j := 0
	for i := 0; i < len(b); i++ {
		if j < len(a) && b[i] == a[j] {
			j++
			continue
		}
		fmt.Fprintf(&out, "@@ line %d @@\n-%s", i+1, strings.TrimSuffix(b[i], "\n")+"\n")
	}
	return out.String()
}

// appChangeJournal is the write-ahead record of an application change:
// the reviewed plan, where each changed file's preimage is kept, and the
// application's published bindings before the change. It is synced
// before the first customer file is written, so RevertAppChange can undo
// the change from whatever point it reached. applied.json, written once
// the change is complete, has the same content (older releases wrote
// only that file, after the change).
type appChangeJournal struct {
	AppChangePlan
	// State: "intent" (preimages kept, files about to be written),
	// "files_written", "applied" (service recreated).
	State string `json:"journal_state,omitempty"`
	// Backups are the preimage copies, by file index ("" for a file the
	// change leaves alone).
	Backups []string `json:"backups,omitempty"`
	// BeforeBindings are the host bindings of the application's HTTP port
	// before the change; a revert is complete when they are back.
	BeforeBindings []string `json:"before_bindings,omitempty"`
	// ListenerConflict: the front door's client listener takes one of
	// those bindings, so a revert closes the listener first.
	ListenerConflict bool      `json:"listener_conflict,omitempty"`
	UpdatedAt        time.Time `json:"updated_at,omitempty"`
}

func (l Layout) appChangeJournalFile() string { return filepath.Join(l.appChangeDir(), "journal.json") }
func (l Layout) appChangeAppliedFile() string { return filepath.Join(l.appChangeDir(), "applied.json") }

// backup returns where file i's preimage is kept.
func (j *appChangeJournal) backup(l Layout, i int) string {
	if i < len(j.Backups) && j.Backups[i] != "" {
		return j.Backups[i]
	}
	f := j.Files[i]
	return filepath.Join(l.appChangeDir(), fmt.Sprintf("%d-%s.%s.orig", i+1, filepath.Base(f.Path), prefix12(f.BeforeSHA256)))
}

// prefix12 shortens a digest for names and messages; a journal is read
// back from disk, so a short value must not panic.
func prefix12(d string) string {
	if len(d) > 12 {
		return d[:12]
	}
	return d
}

// loadAppJournal returns the recorded application change, nil when none
// is recorded (never applied, or reverted).
func loadAppJournal(l Layout) (*appChangeJournal, error) {
	for _, f := range []string{l.appChangeJournalFile(), l.appChangeAppliedFile()} {
		data, err := os.ReadFile(f)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var j appChangeJournal
		if err := json.Unmarshal(data, &j); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		return &j, nil
	}
	return nil, nil
}

func (j *appChangeJournal) save(l Layout, state string) error {
	j.State, j.UpdatedAt = state, time.Now().UTC()
	if err := writeFile(l.appChangeJournalFile(), renderJSON(j), 0o600, true); err != nil {
		return fmt.Errorf("application change journal: %w", err)
	}
	return syncDir(l.appChangeDir())
}

// Application service hooks (tests replace them): recreate the service
// from its Compose files, and list the host bindings of its HTTP port.
var (
	recreateAppServiceFunc = recreateAppService
	appBindingsFunc        = func(p *Profile) ([]string, error) { return p.publishedAppPorts() }
	appAnswersFunc         = appAnswers
	// appAnswerWait bounds the wait for the restored application.
	appAnswerWait = 60 * time.Second
)

// appAnswers reports whether the application answers HTTP on a host
// binding it publishes (a wildcard binding is tried on loopback). A
// published port accepts connections before the application listens
// behind it; only an HTTP answer, whatever its status, shows the service
// is back.
func appAnswers(p *Profile, binding string) error {
	host, port, err := net.SplitHostPort(binding)
	if err != nil {
		return err
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	c := &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get("http://" + net.JoinHostPort(host, port) + p.adapterHealth())
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// ApplyAppChange writes the approved edit (each file only if it still has
// the reviewed bytes) and recreates only the application service. Before
// the first file is written, every preimage is kept and the journal
// synced, so a failure or interruption at any later point is reverted by
// RevertAppChange. A plan whose digest no longer matches a fresh
// computation is refused.
func ApplyAppChange(p *Profile, approved *AppChangePlan, out bytesWriter) error {
	fresh, err := PlanAppChange(p)
	if err != nil {
		return err
	}
	if approved == nil || approved.Digest != fresh.Digest {
		return errors.New("the application change plan does not match the application's files now; review a fresh plan (drostctl install app-change)")
	}
	l := p.Layout()
	if err := os.MkdirAll(l.appChangeDir(), 0o700); err != nil {
		return err
	}
	if prev, err := loadAppJournal(l); err != nil {
		return err
	} else if prev != nil && prev.Digest != fresh.Digest {
		return fmt.Errorf("an earlier application change is recorded in %s; revert it first (drostctl install revert-cutover)", l.appChangeDir())
	}
	bindings, _ := appBindingsFunc(p)
	j := &appChangeJournal{AppChangePlan: *fresh, Backups: make([]string, len(fresh.Files)), BeforeBindings: bindings, ListenerConflict: p.conflictsWithListen(bindings)}
	for i, f := range fresh.Files {
		if f.BeforeSHA256 == f.AfterSHA256 {
			continue
		}
		orig, err := os.ReadFile(f.Path)
		if err != nil {
			return err
		}
		if digestBytes(orig) != f.BeforeSHA256 {
			return fmt.Errorf("%s changed during cutover; nothing written", f.Path)
		}
		j.Backups[i] = j.backup(l, i)
		if kept, err := os.ReadFile(j.Backups[i]); err == nil {
			if digestBytes(kept) != f.BeforeSHA256 {
				return fmt.Errorf("%s holds another preimage of %s; nothing written", j.Backups[i], f.Path)
			}
		} else if err := writeFile(j.Backups[i], orig, 0o600, false); err != nil {
			return err
		}
	}
	if err := j.save(l, "intent"); err != nil {
		return err
	}
	for i, f := range fresh.Files {
		if f.BeforeSHA256 == f.AfterSHA256 {
			continue
		}
		info, err := os.Stat(f.Path)
		if err != nil {
			return err
		}
		if err := writeFile(f.Path, f.after, info.Mode().Perm(), true); err != nil {
			return err
		}
		fmt.Fprintf(out, "  application change: %s (%s -> %s), backup %s\n", f.Path, f.BeforeSHA256[:12], f.AfterSHA256[:12], j.Backups[i])
	}
	if err := j.save(l, "files_written"); err != nil {
		return err
	}
	if err := recreateAppServiceFunc(p, out); err != nil {
		return err
	}
	if err := j.save(l, "applied"); err != nil {
		return err
	}
	return writeFile(l.appChangeAppliedFile(), renderJSON(j), 0o600, true)
}

type bytesWriter interface {
	Write(p []byte) (int, error)
}

func recreateAppService(p *Profile, out bytesWriter) error {
	a := p.Customer.Application
	args := []string{"compose", "--project-directory", a.WorkingDir, "-p", a.Project}
	for _, f := range a.ComposeFiles {
		args = append(args, "-f", f)
	}
	args = append(args, "up", "-d", "--no-deps", a.Service)
	cmd := exec.Command("docker", args...)
	cmd.Dir = a.WorkingDir
	cmd.Env = composeEnviron(os.Environ())
	cmd.Stdout, cmd.Stderr = out, out
	return cmd.Run()
}

// RevertAppChange restores the application's files from their preimages,
// but only files that still hold exactly the bytes drostctl wrote (or
// already hold their preimage), then recreates the service unless it
// already publishes its port as before the change. It succeeds only when
// the files and the published bindings are back; otherwise the journal is
// kept and the revert can be repeated. A file changed since is left alone
// and reported.
func RevertAppChange(p *Profile, out bytesWriter) error {
	l := p.Layout()
	j, err := loadAppJournal(l)
	if err != nil || j == nil {
		return err
	}
	var problems []string
	for i, f := range j.Files {
		if f.BeforeSHA256 == f.AfterSHA256 {
			continue
		}
		cur, err := os.ReadFile(f.Path)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		switch digestBytes(cur) {
		case f.BeforeSHA256:
			continue
		case f.AfterSHA256:
		default:
			problems = append(problems, f.Path+" changed after cutover; restore it from "+l.appChangeDir()+" yourself")
			continue
		}
		orig, err := os.ReadFile(j.backup(l, i))
		if err != nil || digestBytes(orig) != f.BeforeSHA256 {
			problems = append(problems, "backup of "+f.Path+" is missing or altered")
			continue
		}
		info, _ := os.Stat(f.Path)
		if err := writeFile(f.Path, orig, info.Mode().Perm(), true); err != nil {
			return err
		}
		fmt.Fprintf(out, "  restored %s (%s)\n", f.Path, prefix12(f.BeforeSHA256))
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return errors.New(strings.Join(problems, "; "))
	}
	if err := restoreAppExposure(p, j, out); err != nil {
		return err
	}
	stamp := time.Now().Unix()
	if err := os.Rename(l.appChangeJournalFile(), filepath.Join(l.appChangeDir(), fmt.Sprintf("reverted-%d.json", stamp))); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(l.appChangeAppliedFile(), filepath.Join(l.appChangeDir(), fmt.Sprintf("reverted-%d-applied.json", stamp))); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(l.appChangeDir())
}

// restoreAppExposure recreates the application service (its files hold
// their preimage) unless it already publishes its HTTP port as before the
// change, and waits until it does.
func restoreAppExposure(p *Profile, j *appChangeJournal, out bytesWriter) error {
	a := p.Customer.Application
	back := func(cur []string) bool {
		if len(j.BeforeBindings) == 0 {
			// Recorded by an older release: any published binding.
			return len(cur) > 0
		}
		return sameStrings(cur, j.BeforeBindings)
	}
	if cur, err := appBindingsFunc(p); err == nil && back(cur) {
		return waitAppAnswers(p, cur, out)
	}
	if err := recreateAppServiceFunc(p, out); err != nil {
		return fmt.Errorf("recreate %s/%s with its prior exposure: %w", a.Project, a.Service, err)
	}
	var cur []string
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		var err error
		if cur, err = appBindingsFunc(p); err == nil && back(cur) {
			fmt.Fprintf(out, "  %s/%s publishes %s again\n", a.Project, a.Service, strings.Join(cur, ", "))
			return waitAppAnswers(p, cur, out)
		}
		if time.Now().After(deadline) {
			break
		}
	}
	return fmt.Errorf("%s/%s was recreated but publishes %q, not %q as before the change", a.Project, a.Service, cur, j.BeforeBindings)
}

// waitAppAnswers waits until the application answers HTTP on every
// restored binding: a revert is complete when clients reach the service
// as before, not when its port is merely published.
func waitAppAnswers(p *Profile, bindings []string, out bytesWriter) error {
	a := p.Customer.Application
	for _, b := range bindings {
		var last error
		deadline := time.Now().Add(appAnswerWait)
		for {
			if last = appAnswersFunc(p, b); last == nil {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("%s/%s publishes %s again but does not answer HTTP there within %s: %v (repeat the revert once it does)", a.Project, a.Service, b, appAnswerWait, last)
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	fmt.Fprintf(out, "  %s/%s answers on %s\n", a.Project, a.Service, strings.Join(bindings, ", "))
	return nil
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x, y := append([]string(nil), a...), append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	return reflect.DeepEqual(x, y)
}
