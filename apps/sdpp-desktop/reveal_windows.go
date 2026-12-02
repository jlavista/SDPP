//go:build windows && !cli

package main

import (
	"os/exec"
	"syscall"
)

// revealPath opens Explorer with the file selected.
func revealPath(path string) error {
	cmd := exec.Command("explorer.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `explorer.exe /select,"` + path + `"`}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}
