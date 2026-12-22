//go:build !cli

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// guiAvailable reports whether this build includes the desktop app (builds without -tags cli).
const guiAvailable = true

// app starts the GUI: a local server on 127.0.0.1 shown in its own window (WebView2 on Windows,
// WebKit on macOS, a Chromium-family app window elsewhere) or, as a fallback, the default browser.
func (c *cli) app(args []string) int {
	fs := c.flags("app")
	noBrowser := fs.Bool("no-browser", false, "")
	inBrowser := fs.Bool("browser", false, "")
	port := fs.Int("port", 0, "")
	noNative := fs.Bool("no-native-dialogs", false, "")
	if _, err := c.parse(fs, args, nil); err != nil {
		return c.fail("app", err)
	}
	if *port < 0 || *port > 65535 {
		return c.fail("app", usageError{"--port must be between 0 and 65535"})
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(*port)))
	if err != nil {
		fmt.Fprintf(c.stderr, "sdpp: cannot start the local server: %s\n", err)
		return 2
	}
	s := newServer(ln.Addr().String())
	s.native = !*noNative && nativeDialogsAvailable()
	useWindow := !*noBrowser && !*inBrowser && windowAvailable()
	s.window.Store(useWindow)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)
	done := make(chan struct{})
	var serveErr error
	go func() {
		serveErr = s.serve(ln, stop)
		close(done)
	}()

	fmt.Fprintf(c.stdout, "SDPP desktop %s is running at:\n\n  %s\n\n", version, s.URL())
	opened := false
	if useWindow {
		fmt.Fprintln(c.stdout, "The app opens in its own window. Close the window or click Quit to stop it.")
		if err := openWindow(s.URL(), done); err == nil {
			opened = true
			s.Quit()
		} else {
			s.window.Store(false)
			fmt.Fprintf(c.stdout, "Could not open the app window (%s); using a browser instead.\n", err)
		}
	}
	if !opened && !*noBrowser {
		how := "browser"
		if *inBrowser {
			err = openBrowser(s.URL())
		} else if err = openAppWindow(s.URL()); err == nil {
			how = "app window"
		} else {
			err = openBrowser(s.URL())
		}
		if err != nil {
			fmt.Fprintf(c.stdout, "Could not open your browser (%s). Copy the address above into it.\n", err)
		} else {
			fmt.Fprintf(c.stdout, "Your %s should open now. If it does not, copy the address above into your browser.\n", how)
		}
	}
	if !opened {
		fmt.Fprintln(c.stdout, "Keep this window open while you use the app. Press Ctrl+C or click Quit in the app to stop.")
	}
	<-done
	if serveErr != nil && !errors.Is(serveErr, net.ErrClosed) && serveErr.Error() != "http: Server closed" {
		fmt.Fprintf(c.stderr, "sdpp: %s\n", serveErr)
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

// appBrowsers lists Chromium-family browsers that can show a page as a standalone app window.
func appBrowsers() []string {
	switch runtime.GOOS {
	case "windows":
		var list []string
		for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"} {
			if dir := os.Getenv(env); dir != "" {
				list = append(list, filepath.Join(dir, `Microsoft\Edge\Application\msedge.exe`), filepath.Join(dir, `Google\Chrome\Application\chrome.exe`))
			}
		}
		return list
	case "darwin":
		return []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
		}
	default:
		return []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "microsoft-edge-stable", "brave-browser"}
	}
}

// openAppWindow opens url in a Chromium-family browser's app mode (a window without tabs or an address bar).
func openAppWindow(url string) error {
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" && os.Getenv("DISPLAY")+os.Getenv("WAYLAND_DISPLAY") == "" {
		return errors.New("no display")
	}
	for _, name := range appBrowsers() {
		path := name
		if !filepath.IsAbs(name) {
			p, err := exec.LookPath(name)
			if err != nil {
				continue
			}
			path = p
		} else if _, err := os.Stat(name); err != nil {
			continue
		}
		cmd := exec.Command(path, "--app="+url, "--new-window")
		if err := cmd.Start(); err != nil {
			continue
		}
		go cmd.Wait()
		return nil
	}
	return errors.New("no Chrome, Chromium or Edge found")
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
	"file":      "Choose a file",
	"key":       "Choose your private key file",
	"sidecar":   "Choose the .sdpp signature file",
	"history":   "Choose the key history file (entries.txt)",
	"submitter": "Choose the dedicated private Sigsum submitter key",
	"folder":    "Choose a folder to sign",
}

func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// nativePick shows an OS file or folder chooser and returns the chosen path ("" when cancelled).
func nativePick(purpose string) (string, error) {
	title, ok := pickTitles[purpose]
	if !ok {
		return "", errors.New("unknown picker")
	}
	if d := activeDialogs.Load(); d != nil {
		return d.pick(title, purpose == "folder")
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
				filter = "Key files (*.pem;*.key)|*.pem;*.key|All files (*.*)|*.*"
			case "sidecar":
				filter = "SDPP signatures (*.sdpp)|*.sdpp|All files (*.*)|*.*"
			case "history":
				filter = "Key histories (*.txt)|*.txt|All files (*.*)|*.*"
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

// nativeSave shows an OS Save dialog suggesting name and returns the chosen path ("" when cancelled).
func nativeSave(name string) (string, error) {
	if d := activeDialogs.Load(); d != nil {
		return d.save(name)
	}
	const title = "Save a copy"
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		script := `Add-Type -AssemblyName System.Windows.Forms; [Console]::OutputEncoding = [Text.Encoding]::UTF8;` +
			`$o = New-Object System.Windows.Forms.Form; $o.TopMost = $true;` +
			`$d = New-Object System.Windows.Forms.SaveFileDialog; $d.Title = ` + psQuote(title) + `; $d.FileName = $env:SDPP_SAVE_NAME;` +
			`$d.Filter = 'All files (*.*)|*.*'; $d.OverwritePrompt = $true;` +
			`if ($d.ShowDialog($o) -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($d.FileName) }`
		cmd = exec.Command("powershell", "-NoProfile", "-NonInteractive", "-STA", "-ExecutionPolicy", "Bypass", "-Command", script)
		cmd.Env = append(cmd.Environ(), "SDPP_SAVE_NAME="+name)
	case "darwin":
		cmd = exec.Command("osascript", "-e", "on run argv",
			"-e", `tell application (path to frontmost application as text) to POSIX path of (choose file name with prompt "`+title+`" default name (item 1 of argv))`,
			"-e", "end run", name)
	default:
		if have("zenity") {
			cmd = exec.Command("zenity", "--file-selection", "--save", "--confirm-overwrite", "--title="+title, "--filename="+name)
		} else {
			home, _ := os.UserHomeDir()
			cmd = exec.Command("kdialog", "--title", title, "--getsavefilename", filepath.Join(home, name))
		}
	}
	out, err := cmd.Output()
	path := strings.TrimRight(string(out), "\r\n")
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && path == "" {
			return "", nil
		}
		return "", fmt.Errorf("the save dialog failed: %w", err)
	}
	return path, nil
}
