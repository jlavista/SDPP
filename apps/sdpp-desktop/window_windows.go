//go:build windows && !cli

package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"
	"github.com/jchv/go-webview2/webviewloader"
)

// The WebView2 window and its message loop must stay on the process's main thread.
func init() { runtime.LockOSThread() }

// windowAvailable reports whether the Microsoft Edge WebView2 runtime is installed.
func windowAvailable() bool {
	v, err := webviewloader.GetInstalledVersion()
	return err == nil && v != ""
}

var (
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleWindow   = kernel32.NewProc("GetConsoleWindow")
	procGetConsoleProcList = kernel32.NewProc("GetConsoleProcessList")
	user32                 = syscall.NewLazyDLL("user32.dll")
	procShowWindow         = user32.NewProc("ShowWindow")
	procGetDpiForSystem    = user32.NewProc("GetDpiForSystem")
	procGetSystemMetrics   = user32.NewProc("GetSystemMetrics")
)

// hideOwnConsole hides the console window when it was created just for this process
// (the app was double-clicked), but leaves a terminal the user started sdpp from alone.
func hideOwnConsole() {
	if procGetConsoleWindow.Find() != nil || procGetConsoleProcList.Find() != nil {
		return
	}
	hwnd, _, _ := procGetConsoleWindow.Call()
	if hwnd == 0 {
		return
	}
	var pids [4]uint32
	n, _, _ := procGetConsoleProcList.Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)))
	if n == 1 {
		procShowWindow.Call(hwnd, 0) // SW_HIDE
	}
}

// windowSize returns a 1200x880 (at 100% scaling) window size in physical pixels, scaled for the
// display's DPI and kept within 90% of the screen.
func windowSize() (uint, uint) {
	scale := 1.0
	if procGetDpiForSystem.Find() == nil {
		if dpi, _, _ := procGetDpiForSystem.Call(); dpi >= 96 {
			scale = float64(dpi) / 96
		}
	}
	w, h := 1200*scale, 880*scale
	if procGetSystemMetrics.Find() == nil {
		sw, _, _ := procGetSystemMetrics.Call(0) // SM_CXSCREEN
		sh, _, _ := procGetSystemMetrics.Call(1) // SM_CYSCREEN
		if sw > 0 && w > float64(sw)*0.9 {
			w = float64(sw) * 0.9
		}
		if sh > 0 && h > float64(sh)*0.9 {
			h = float64(sh) * 0.9
		}
	}
	return uint(w), uint(h)
}

// openWindow shows url in a WebView2 window and returns when the window is closed or done is closed.
func openWindow(url string, done <-chan struct{}) error {
	dataDir := ""
	if base, err := os.UserCacheDir(); err == nil {
		dataDir = filepath.Join(base, "SDPP", "WebView2")
	}
	width, height := windowSize()
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		DataPath:  dataDir,
		AutoFocus: true,
		WindowOptions: webview2.WindowOptions{
			Title:  "SDPP Desktop",
			Width:  width,
			Height: height,
			IconId: 1,
			Center: true,
		},
	})
	if w == nil {
		return errors.New("WebView2 could not start")
	}
	defer w.Destroy()
	closed := make(chan struct{})
	defer close(closed)
	go func() {
		select {
		case <-done:
			w.Dispatch(w.Terminate)
		case <-closed:
		}
	}()
	w.Navigate(url)
	hideOwnConsole()
	w.Run()
	return nil
}
