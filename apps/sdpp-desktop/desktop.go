//go:build !cli

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// guiAvailable reports whether this build includes the desktop app (builds without -tags cli).
const guiAvailable = true

// app starts the GUI: a local server on 127.0.0.1 opened in the default browser.
func (c *cli) app(args []string) int {
	fs := c.flags("app")
	noBrowser := fs.Bool("no-browser", false, "")
	port := fs.Int("port", 0, "")
	noNative := fs.Bool("no-native-dialogs", false, "")
	if _, err := c.parse(fs, args); err != nil {
		if err.Error() == "flag: help requested" {
			return 0
		}
		fmt.Fprintf(c.stderr, "sdpp: %s\n\n%s\n", err, commandHelp["app"])
		return 2
	}
	if *port < 0 || *port > 65535 {
		fmt.Fprintln(c.stderr, "sdpp: --port must be between 0 and 65535")
		return 2
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(*port)))
	if err != nil {
		fmt.Fprintf(c.stderr, "sdpp: cannot start the local server: %s\n", err)
		return 2
	}
	s := newServer(ln.Addr().String())
	s.native = !*noNative && nativeDialogsAvailable()
	fmt.Fprintf(c.stdout, "SDPP desktop %s is running at:\n\n  %s\n\n", version, s.URL())
	if !*noBrowser {
		if err := openBrowser(s.URL()); err != nil {
			fmt.Fprintf(c.stdout, "Could not open your browser (%s). Copy the address above into it.\n", err)
		} else {
			fmt.Fprintln(c.stdout, "Your browser should open now. If it does not, copy the address above into it.")
		}
	}
	fmt.Fprintln(c.stdout, "Keep this window open while you use the app. Press Ctrl+C or click Quit in the app to stop.")
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)
	if err := s.serve(ln, stop); err != nil && !errors.Is(err, net.ErrClosed) && err.Error() != "http: Server closed" {
		fmt.Fprintf(c.stderr, "sdpp: %s\n", err)
		return 2
	}
	fmt.Fprintln(c.stdout, "SDPP desktop stopped.")
	return 0
}

func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}

func have(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func nativeDialogsAvailable() bool {
	switch runtime.GOOS {
	case "windows":
		return have("powershell")
	case "darwin":
		return have("osascript")
	default:
		return os.Getenv("DISPLAY")+os.Getenv("WAYLAND_DISPLAY") != "" && (have("zenity") || have("kdialog"))
	}
}

var pickTitles = map[string]string{
	"file":    "Choose a file",
	"key":     "Choose your private key file",
	"sidecar": "Choose the .sdpp signature file",
	"folder":  "Choose a folder to sign",
}

func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// nativePick shows an OS file or folder chooser and returns the chosen path ("" when cancelled).
func nativePick(purpose string) (string, error) {
	title, ok := pickTitles[purpose]
	if !ok {
		return "", errors.New("unknown picker")
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		var script string
		if purpose == "folder" {
			script = `$d = New-Object System.Windows.Forms.FolderBrowserDialog; $d.Description = ` + psQuote(title) + `; $d.ShowNewFolderButton = $false;` +
				`if ($d.ShowDialog($o) -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($d.SelectedPath) }`
		} else {
			filter := "All files (*.*)|*.*"
			switch purpose {
			case "key":
				filter = "Key files (*.pem;*.seed;*.key)|*.pem;*.seed;*.key|All files (*.*)|*.*"
			case "sidecar":
				filter = "SDPP signatures (*.sdpp)|*.sdpp|All files (*.*)|*.*"
			}
			script = `$d = New-Object System.Windows.Forms.OpenFileDialog; $d.Title = ` + psQuote(title) + `; $d.Filter = ` + psQuote(filter) + `;` +
				`if ($d.ShowDialog($o) -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($d.FileName) }`
		}
		script = `Add-Type -AssemblyName System.Windows.Forms; [Console]::OutputEncoding = [Text.Encoding]::UTF8;` +
			`$o = New-Object System.Windows.Forms.Form; $o.TopMost = $true; ` + script
		cmd = exec.Command("powershell", "-NoProfile", "-NonInteractive", "-STA", "-ExecutionPolicy", "Bypass", "-Command", script)
	case "darwin":
		what := "file"
		if purpose == "folder" {
			what = "folder"
		}
		cmd = exec.Command("osascript", "-e",
			`tell application (path to frontmost application as text) to POSIX path of (choose `+what+` with prompt "`+title+`")`)
	default:
		if have("zenity") {
			args := []string{"--file-selection", "--title=" + title}
			if purpose == "folder" {
				args = append(args, "--directory")
			}
			cmd = exec.Command("zenity", args...)
		} else {
			home, _ := os.UserHomeDir()
			if purpose == "folder" {
				cmd = exec.Command("kdialog", "--title", title, "--getexistingdirectory", home)
			} else {
				cmd = exec.Command("kdialog", "--title", title, "--getopenfilename", home)
			}
		}
	}
	out, err := cmd.Output()
	path := strings.TrimRight(string(out), "\r\n")
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && path == "" {
			return "", nil
		}
		return "", fmt.Errorf("the file dialog failed: %w", err)
	}
	if runtime.GOOS == "darwin" && purpose == "folder" {
		path = strings.TrimSuffix(path, "/")
	}
	return path, nil
}
