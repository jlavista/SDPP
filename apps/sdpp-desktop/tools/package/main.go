// Command package turns the cross-compiled sdpp binaries into release archives.
//
//	go run ./tools/package -version 0.1.0 -bin build -out dist
//
// It expects -bin to hold <goos>-<goarch>/sdpp[.exe] for every target, checks that each binary
// has the right executable format (PE, Mach-O or ELF) and architecture, writes one .zip (Windows)
// or .tar.gz (macOS, Linux) per target with the binary, README.txt, LICENSE and NOTICES.txt, and a SHA256SUMS file.
// -flavor cli packages the command-line-only build (go build -tags cli) as sdpp-cli-* archives.
// For macOS desktop targets, a signed `SDPP Desktop.app` bundle in <goos>-<goarch>/ (built on a Mac by
// build.sh) is packaged instead of the bare binary.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	_ "embed"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

//go:embed README.txt
var readmeTemplate string

//go:embed README-cli.txt
var readmeCLITemplate string

type target struct {
	goos, goarch, platform string
}

var targets = []target{
	{"windows", "amd64", "windows-amd64"},
	{"windows", "arm64", "windows-arm64"},
	{"darwin", "arm64", "macos-arm64"},
	{"darwin", "amd64", "macos-amd64"},
	{"linux", "amd64", "linux-amd64"},
	{"linux", "arm64", "linux-arm64"},
}

var firstRun = map[string]string{
	"windows": `First run on Windows
--------------------
Unzip the folder, then double-click sdpp.exe. The app opens in its own
window (it uses Microsoft Edge WebView2, which is part of Windows 10 and
11). This build is not code-signed. Do not bypass SmartScreen warnings.
If blocked, use the web verifier or build from reviewed source.`,
	"darwin-app": `First run on macOS
------------------
Drag "SDPP Desktop.app" into Applications, then open it. This build is
not notarized by Apple. Do not bypass macOS warnings. If blocked, use
the web verifier or build from reviewed source.

The command-line tool is inside the app:

    "/Applications/SDPP Desktop.app/Contents/MacOS/sdpp" help

(or download the smaller sdpp-cli build for the terminal). Use the
macos-arm64 download on Apple silicon (M1 and later) and macos-amd64 on
Intel Macs.`,
	"darwin": `First run on macOS
------------------
This build is not notarized by Apple. Do not bypass macOS warnings.
If blocked, use the web verifier or build from reviewed source.

    ./sdpp

Use the macos-arm64 download on Apple silicon (M1 and later) and
macos-amd64 on Intel Macs.`,
	"linux": `First run on Linux
------------------
Make the program executable, then start it:

    chmod +x ./sdpp
    ./sdpp            # opens the app window
    ./sdpp help       # command-line use

The app opens as a standalone window in Google Chrome, Chromium or
Microsoft Edge when one is installed, otherwise in your default browser.
Native file pickers use zenity or kdialog when installed; otherwise
choose files inside the app.`,
}

// firstRunCLI holds the per-OS notes for the command-line-only archives.
var firstRunCLI = map[string]string{
	"windows": `Install on Windows
------------------
Unzip, then open PowerShell or Command Prompt in the folder and run
.\sdpp.exe help. To use it anywhere, copy sdpp.exe into a folder on your
PATH (for example %LOCALAPPDATA%\Programs\sdpp, then add that folder to
PATH). Windows SmartScreen may warn the first time because this build is
not code-signed. Do not bypass SmartScreen warnings.`,
	"darwin": `Install on macOS
----------------
This build is not notarized by Apple. Do not bypass macOS warnings.
Install it on your PATH only if your system permits it:

    sudo install -m 755 ./sdpp /usr/local/bin/sdpp
    sdpp help

Use the macos-arm64 download on Apple silicon (M1 and later) and
macos-amd64 on Intel Macs.`,
	"linux": `Install on Linux
----------------
    chmod +x ./sdpp
    sudo install -m 755 ./sdpp /usr/local/bin/sdpp    # or ~/.local/bin
    sdpp help

The binary is statically linked and runs on any distribution.`,
}

func main() {
	version := flag.String("version", "", "release version, e.g. 0.1.0")
	bin := flag.String("bin", "build", "folder with <goos>-<goarch>/sdpp[.exe]")
	out := flag.String("out", "dist", "output folder")
	license := flag.String("license", "LICENSE", "license file to include")
	dataDir := flag.String("data", ".", "folder with the data files built into sdpp (public_suffix_list.dat, sigsum_policies)")
	flavor := flag.String("flavor", "desktop", "desktop (app + CLI) or cli (command-line-only build)")
	flag.Parse()
	if *version == "" {
		fail(fmt.Errorf("-version is required"))
	}
	prefix, template, notes := "sdpp-desktop", readmeTemplate, firstRun
	switch *flavor {
	case "desktop":
	case "cli":
		prefix, template, notes = "sdpp-cli", readmeCLITemplate, firstRunCLI
	default:
		fail(fmt.Errorf("-flavor must be desktop or cli"))
	}
	lic, err := os.ReadFile(*license)
	if err != nil {
		fail(err)
	}
	notices, err := bundledNotices(*dataDir)
	if err != nil {
		fail(err)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fail(err)
	}
	var sums []string
	for _, t := range targets {
		exe := "sdpp"
		if t.goos == "windows" {
			exe = "sdpp.exe"
		}
		dir := filepath.Join(*bin, t.goos+"-"+t.goarch)
		var files []file
		note, contents := notes[t.goos], exe+" (the program)"
		appDir := filepath.Join(dir, appBundle)
		if st, err := os.Stat(appDir); err == nil && st.IsDir() && t.goos == "darwin" && *flavor == "desktop" {
			if files, err = readBundle(appDir); err != nil {
				fail(err)
			}
			exe = appBundle + "/Contents/MacOS/sdpp"
			note, contents = notes["darwin-app"], appBundle+" (the app; the command-line tool is Contents/MacOS/sdpp)"
		} else {
			data, err := os.ReadFile(filepath.Join(dir, exe))
			if err != nil {
				fail(err)
			}
			files = []file{{exe, data, 0o755}}
		}
		var data []byte
		for _, f := range files {
			if f.name == exe {
				data = f.data
			}
		}
		kind, err := checkBinary(data, t)
		if err != nil {
			fail(fmt.Errorf("%s: %w", t.platform, err))
		}
		readme := strings.NewReplacer("{{VERSION}}", *version, "{{PLATFORM}}", t.platform,
			"{{FIRST_RUN}}", note, "{{BINARY}}", exe, "{{CONTENTS}}", contents).Replace(strings.ReplaceAll(template, "\r\n", "\n"))
		notice := notices
		if t.goos == "windows" {
			readme = strings.ReplaceAll(readme, "\n", "\r\n")
			notice = strings.ReplaceAll(notice, "\n", "\r\n")
		}
		base := fmt.Sprintf("%s-%s-%s", prefix, *version, t.platform)
		files = append(files, file{"README.txt", []byte(readme), 0o644}, file{"LICENSE", lic, 0o644},
			file{"NOTICES.txt", []byte(notice), 0o644})
		var archive []byte
		name := base + ".tar.gz"
		if t.goos == "windows" {
			name = base + ".zip"
			archive, err = zipFiles(base, files)
		} else {
			archive, err = tarFiles(base, files)
		}
		if err != nil {
			fail(err)
		}
		if err := os.WriteFile(filepath.Join(*out, name), archive, 0o644); err != nil {
			fail(err)
		}
		sum := sha256.Sum256(archive)
		sums = append(sums, hex.EncodeToString(sum[:])+"  "+name)
		fmt.Printf("%-44s %9d bytes  (%s)\n", name, len(archive), kind)
	}
	sumsName := fmt.Sprintf("%s-%s-SHA256SUMS.txt", prefix, *version)
	if err := os.WriteFile(filepath.Join(*out, sumsName), []byte(strings.Join(sums, "\n")+"\n"), 0o644); err != nil {
		fail(err)
	}
	fmt.Println(sumsName)
}

const appBundle = "SDPP Desktop.app"

// Read the notices from the data files and the modules selected by go.mod.
func bundledNotices(dir string) (string, error) {
	psl, err := os.ReadFile(filepath.Join(dir, "public_suffix_list.dat"))
	if err != nil {
		return "", err
	}
	m := regexp.MustCompile(`(?m)^// VERSION: (\S+)\r?$`).FindSubmatch(psl)
	if m == nil {
		return "", fmt.Errorf("public_suffix_list.dat has no VERSION line")
	}
	license, err := os.ReadFile(filepath.Join(dir, "sigsum_policies", "LICENSE"))
	if err != nil {
		return "", err
	}
	parts := []string{
		"Bundled data and software",
		"=========================",
		"",
		"Public Suffix List " + string(m[1]) + " (MPL-2.0)",
		"",
		"The Public Suffix List (https://publicsuffix.org/list/public_suffix_list.dat), used to find the",
		"registrable domain whose registration date is looked up. This Source Code Form is subject to the",
		"terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not distributed with this",
		"file, You can obtain one at https://mozilla.org/MPL/2.0/. Its source is",
		"apps/sdpp-desktop/public_suffix_list.dat in the SDPP source repository (https://github.com/jlavista/SDPP).",
		"",
		"Sigsum trust policies and submission client - sigsum-go (BSD-2-Clause)",
		"",
		"sigsum-go (https://git.glasklar.is/sigsum/core/sigsum-go), used to submit signed key history",
		"hashes and check proofs under the built-in Sigsum trust policies.",
		"",
		strings.TrimSpace(strings.ReplaceAll(string(license), "\r\n", "\n")),
		"",
	}
	for _, module := range []string{"filippo.io/edwards25519", "golang.org/x/crypto"} {
		root, err := exec.Command("go", "list", "-mod=readonly", "-m", "-f", "{{.Dir}}", module).Output()
		if err != nil {
			return "", fmt.Errorf("locate %s for NOTICES.txt: %w", module, err)
		}
		if len(bytes.TrimSpace(root)) == 0 {
			return "", fmt.Errorf("no module directory for %s", module)
		}
		license, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(root)), "LICENSE"))
		if err != nil {
			return "", err
		}
		parts = append(parts, module+" (BSD-3-Clause)", "", strings.TrimSpace(strings.ReplaceAll(string(license), "\r\n", "\n")), "")
	}
	return strings.Join(parts, "\n"), nil
}

// readBundle reads every file of a macOS .app bundle, keeping Contents/MacOS executables at 0755.
func readBundle(appDir string) ([]file, error) {
	var files []file
	err := filepath.WalkDir(appDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(filepath.Dir(appDir), path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if strings.HasPrefix(rel, appBundle+"/Contents/MacOS/") {
			mode = 0o755
		}
		files = append(files, file{rel, data, mode})
		return nil
	})
	return files, err
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "package:", err)
	os.Exit(1)
}

// checkBinary confirms the executable format and CPU architecture match the target.
func checkBinary(data []byte, t target) (string, error) {
	r := bytes.NewReader(data)
	switch t.goos {
	case "windows":
		if !bytes.HasPrefix(data, []byte("MZ")) {
			return "", fmt.Errorf("not a PE file (missing MZ)")
		}
		f, err := pe.NewFile(r)
		if err != nil {
			return "", err
		}
		want := map[string]uint16{"amd64": pe.IMAGE_FILE_MACHINE_AMD64, "arm64": pe.IMAGE_FILE_MACHINE_ARM64}[t.goarch]
		if f.Machine != want {
			return "", fmt.Errorf("PE machine 0x%x, want 0x%x", f.Machine, want)
		}
		oh, ok := f.OptionalHeader.(*pe.OptionalHeader64)
		if !ok || oh.Subsystem != pe.IMAGE_SUBSYSTEM_WINDOWS_CUI {
			return "", fmt.Errorf("not a 64-bit console executable")
		}
		return "PE32+ console, " + t.goarch, nil
	case "darwin":
		if !bytes.HasPrefix(data, []byte{0xcf, 0xfa, 0xed, 0xfe}) {
			return "", fmt.Errorf("not a 64-bit Mach-O file")
		}
		f, err := macho.NewFile(r)
		if err != nil {
			return "", err
		}
		want := map[string]macho.Cpu{"amd64": macho.CpuAmd64, "arm64": macho.CpuArm64}[t.goarch]
		if f.Cpu != want || f.Type != macho.TypeExec {
			return "", fmt.Errorf("Mach-O cpu %v type %v, want %v executable", f.Cpu, f.Type, want)
		}
		return "Mach-O 64-bit executable, " + t.goarch, nil
	default:
		if !bytes.HasPrefix(data, []byte("\x7fELF")) {
			return "", fmt.Errorf("not an ELF file")
		}
		f, err := elf.NewFile(r)
		if err != nil {
			return "", err
		}
		want := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[t.goarch]
		if f.Machine != want || f.Class != elf.ELFCLASS64 || f.Type != elf.ET_EXEC {
			return "", fmt.Errorf("ELF machine %v class %v type %v, want %v", f.Machine, f.Class, f.Type, want)
		}
		for _, p := range f.Progs {
			if p.Type == elf.PT_INTERP {
				return "", fmt.Errorf("dynamically linked; build with CGO_ENABLED=0")
			}
		}
		return "ELF 64-bit static executable, " + t.goarch, nil
	}
}

type file struct {
	name string
	data []byte
	mode os.FileMode
}

var stamp = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func zipFiles(dir string, files []file) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range files {
		h := &zip.FileHeader{Name: dir + "/" + f.name, Method: zip.Deflate, Modified: stamp}
		h.SetMode(f.mode)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(f.data); err != nil {
			return nil, err
		}
	}
	err := zw.Close()
	return buf.Bytes(), err
}

func tarFiles(dir string, files []file) ([]byte, error) {
	var buf bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: dir + "/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: stamp, Format: tar.FormatPAX}); err != nil {
		return nil, err
	}
	for _, f := range files {
		h := &tar.Header{Name: dir + "/" + f.name, Mode: int64(f.mode), Size: int64(len(f.data)), ModTime: stamp, Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := io.Copy(tw, bytes.NewReader(f.data)); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	err := gz.Close()
	return buf.Bytes(), err
}
