package cli

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"time"
)

// HealthCommand probes a local health URL and exits non-zero unless it
// answers 200. Scratch images have no shell or HTTP client, so Compose
// health checks run the binary itself.
func HealthCommand(defaultURL string) Command {
	return Command{
		Name:    "health",
		Summary: "probe the local health endpoint (exit 0 when healthy)",
		Run: func(args []string, stdout, _ io.Writer) error {
			flags := flag.NewFlagSet("health", flag.ContinueOnError)
			url := flags.String("url", defaultURL, "health URL")
			if err := flags.Parse(args); err != nil {
				return fmt.Errorf("%w: %v", ErrUsage, err)
			}
			client := &http.Client{Timeout: 3 * time.Second}
			resp, err := client.Get(*url)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("health answered %s", resp.Status)
			}
			_, err = fmt.Fprintln(stdout, "healthy")
			return err
		},
	}
}
