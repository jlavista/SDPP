//go:build !cli

package main

import (
	"errors"
	"sync/atomic"
)

var errNoWindow = errors.New("no app window is available on this system")

// windowDialogs are file dialogs provided by the app window itself (macOS), used instead of
// the helper-process dialogs in nativePick and nativeSave while the window is open.
type windowDialogs struct {
	pick func(title string, folder bool) (string, error)
	save func(name string) (string, error)
}

var activeDialogs atomic.Pointer[windowDialogs]
