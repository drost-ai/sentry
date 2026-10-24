// Package cli holds the small subcommand dispatcher shared by Sentry binaries.
package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/drost-ai/sentry/internal/version"
)

// ErrUsage marks an invalid invocation; Main exits with status 2 for it.
var ErrUsage = errors.New("usage error")

// Command is one subcommand of a binary.
type Command struct {
	Name    string
	Summary string
	Run     func(args []string, stdout, stderr io.Writer) error
}

// Main dispatches os.Args to commands and exits the process.
func Main(component string, commands []Command) {
	os.Exit(Run(component, commands, os.Args[1:], os.Stdout, os.Stderr))
}

// Run dispatches args and returns the process exit status.
func Run(component string, commands []Command, args []string, stdout, stderr io.Writer) int {
	all := append([]Command{versionCommand(component)}, commands...)
	sort.Slice(all, func(i, j int) bool { return all[i].Name < all[j].Name })
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage(component, all, stderr)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	for _, command := range all {
		if command.Name == args[0] {
			if err := command.Run(args[1:], stdout, stderr); err != nil {
				if errors.Is(err, flag.ErrHelp) {
					return 0
				}
				fmt.Fprintf(stderr, "%s %s: %v\n", component, command.Name, err)
				if errors.Is(err, ErrUsage) {
					return 2
				}
				return 1
			}
			return 0
		}
	}
	fmt.Fprintf(stderr, "%s: unknown command %q\n", component, args[0])
	usage(component, all, stderr)
	return 2
}

func usage(component string, commands []Command, w io.Writer) {
	fmt.Fprintf(w, "usage: %s <command> [flags]\n\ncommands:\n", component)
	for _, command := range commands {
		fmt.Fprintf(w, "  %-12s %s\n", command.Name, command.Summary)
	}
}

func versionCommand(component string) Command {
	return Command{
		Name:    "version",
		Summary: "print build identity",
		Run: func(args []string, stdout, _ io.Writer) error {
			flags := flag.NewFlagSet("version", flag.ContinueOnError)
			asJSON := flags.Bool("json", false, "print JSON")
			if err := flags.Parse(args); err != nil {
				return fmt.Errorf("%w: %v", ErrUsage, err)
			}
			info := version.Get(component)
			if *asJSON {
				return json.NewEncoder(stdout).Encode(info)
			}
			_, err := fmt.Fprintln(stdout, info.String())
			return err
		},
	}
}
