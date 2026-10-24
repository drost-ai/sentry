// Command sentry-gateway runs the capture gateway: it forwards HTTP to a configured
// upstream, records encrypted evidence into its producer spool and enforces
// policies received through the executor boundary. It never opens the platform
// catalog and holds no admin or defender credentials.
package main

import "github.com/drost-ai/sentry/internal/cli"

func main() {
	cli.Main("sentry-gateway", nil)
}
