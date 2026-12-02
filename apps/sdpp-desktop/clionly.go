//go:build cli

package main

import "fmt"

// This is the command-line-only build (go build -tags cli): no local web UI is compiled in.
const guiAvailable = false

func (c *cli) app(args []string) int {
	fmt.Fprintln(c.stderr, "sdpp: this is the command-line-only build; the app window is in SDPP Desktop (https://sdpp.net/downloads.html)")
	return 2
}
