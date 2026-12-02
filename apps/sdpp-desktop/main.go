// Command sdpp is the SDPP desktop app: a command-line tool and, when started without arguments
// (for example by double-clicking it), a local graphical app that runs in the default browser.
package main

import (
	"io"
	"os"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "0.1.0-dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run dispatches to the GUI (no arguments or "app") or to a CLI subcommand and returns the exit code.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	c := &cli{stdin: stdin, stdout: stdout, stderr: stderr}
	if len(args) == 0 {
		if !guiAvailable {
			c.printUsage()
			return 0
		}
		return c.app(nil)
	}
	return c.dispatch(args[0], args[1:])
}
