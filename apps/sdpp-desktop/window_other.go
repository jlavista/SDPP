//go:build !cli && !windows && !(darwin && cgo)

package main

// Linux (and macOS builds without cgo) have no built-in web view here: the app opens in a
// Chrome, Chromium or Edge app window instead, or in the default browser.
func windowAvailable() bool { return false }

func openWindow(string, <-chan struct{}) error { return errNoWindow }
