// Command sentry-platform runs the Sentry state owner: encrypted evidence store,
// catalog, deterministic detection, public API and action authorization.
package main

import "github.com/drost-ai/sentry/internal/cli"

func main() {
	cli.Main("sentry-platform", nil)
}
