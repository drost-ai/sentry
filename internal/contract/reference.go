package contract

import (
	"fmt"
	"sort"
	"strings"
)

// ReferenceMarkdown renders the generated API reference: routes, roles,
// error codes and the capability table. It is written to
// docs/api-reference.md and checked for drift by tests.
func ReferenceMarkdown() string {
	var b strings.Builder
	b.WriteString("# API v1 reference (generated)\n\n")
	b.WriteString("Generated from `internal/contract`; do not edit by hand. Semantics are described in [api.md](api.md); the machine-readable contract is [`api/openapi.json`](../api/openapi.json).\n\n")
	b.WriteString("## Routes\n\n| Method | Path | Roles | Success | Summary |\n| --- | --- | --- | --- | --- |\n")
	for _, r := range Routes {
		status := fmt.Sprint(r.Status)
		if r.Unavailable {
			status = "501 (unavailable)"
		}
		roles := strings.Join(r.Roles, ", ")
		if r.Credential != "" {
			roles = "(" + strings.ReplaceAll(r.Credential, "_", " ") + ")"
		}
		fmt.Fprintf(&b, "| %s | `%s` | %s | %s | %s |\n", r.Method, r.Path, roles, status, r.Summary)
	}
	b.WriteString("\n## Error codes\n\nEvery error response is `{\"error\": {\"code\", \"message\", \"request_id\", \"violations\"?, \"details\"?}}`.\n\n| Code | HTTP status |\n| --- | --- |\n")
	codes := AllErrorCodes()
	sort.Slice(codes, func(i, j int) bool { return codes[i] < codes[j] })
	for _, c := range codes {
		fmt.Fprintf(&b, "| `%s` | %d |\n", c, StatusFor(c))
	}
	b.WriteString("\n## Capabilities reported by `GET /v1/capabilities`\n\n| ID | Area | Status | Note |\n| --- | --- | --- | --- |\n")
	for _, c := range LocalFoundationCapabilities {
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", c.ID, c.Area, c.Status, c.Note)
	}
	b.WriteString("\n## Schema formats\n\n")
	for _, f := range SchemaFormats {
		fmt.Fprintf(&b, "- `%s`\n", f)
	}
	return b.String()
}
