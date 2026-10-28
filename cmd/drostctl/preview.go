package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/drost-ai/sentry/internal/cli"
	"github.com/drost-ai/sentry/internal/preview"
)

const previewUsage = `usage: drostctl preview contract [-json]

  contract   print the frozen customer Compose preview contract: platforms,
             capabilities, qualification applications, budgets and the
             evidence ledger format (docs/preview-contract.md); -json prints
             the machine-readable document unchanged
`

func previewCmd(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "contract" {
		fmt.Fprint(stderr, previewUsage)
		return cli.ErrUsage
	}
	flags := flag.NewFlagSet("preview contract", flag.ContinueOnError)
	flags.SetOutput(stderr)
	asJSON := flags.Bool("json", false, "print the machine-readable contract")
	if err := flags.Parse(args[1:]); err != nil {
		return fmt.Errorf("%w: %v", cli.ErrUsage, err)
	}
	c, err := preview.Load()
	if err != nil {
		return err
	}
	if *asJSON {
		_, err := stdout.Write(preview.Raw())
		return err
	}
	_, err = io.WriteString(stdout, c.RenderMarkdown())
	return err
}

// writeFileOwnerOnly writes data to path readable only by its owner.
func writeFileOwnerOnly(path string, data []byte) error {
	return os.WriteFile(path, data, 0o600)
}
