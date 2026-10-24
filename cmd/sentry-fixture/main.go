// Command sentry-fixture runs the harmless synthetic upstream application used
// by local demos and tests. It holds no Sentry state or keys.
package main

import "github.com/drost-ai/sentry/internal/cli"

func main() {
	cli.Main("sentry-fixture", nil)
}
