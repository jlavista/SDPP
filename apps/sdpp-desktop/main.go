// Command sdpp is the SDPP desktop app: a command-line tool and, when started without arguments
// (for example by double-clicking it), a graphical app shown in its own window.
package main

import (
	"io"
	"os"
	"strings"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "0.1.0-dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run dispatches to the GUI (no arguments or "app") or to a CLI subcommand and returns the exit code.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	c := &cli{stdin: stdin, stdout: stdout, stderr: stderr}
	// Older macOS versions pass a process serial number to apps opened from Finder.
	if len(args) == 1 && strings.HasPrefix(args[0], "-psn_") {
		args = nil
	}
	if len(args) == 0 {
		if !guiAvailable {
			c.printUsage()
			return 0
		}
		return c.app(nil)
	}
	return c.dispatch(args[0], args[1:])
}
