//go:build !windows && !cli

package main

import (
	"os/exec"
	"path/filepath"
	"runtime"
)

// revealPath shows the file in Finder (macOS) or opens its folder (Linux and others).
func revealPath(path string) error {
	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" {
		cmd = exec.Command("open", "-R", path)
	} else {
		cmd = exec.Command("xdg-open", filepath.Dir(path))
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}
