//go:build cli

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLIOnlyBuild(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(nil, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("no arguments: exit %d, want 0", code)
	}
	help := out.String()
	if !strings.Contains(help, "verify") || strings.Contains(help, "desktop app") {
		t.Fatalf("no arguments should print CLI help without the app lines:\n%s", help)
	}
	out.Reset()
	if code := run([]string{"app"}, strings.NewReader(""), &out, &errOut); code != 2 {
		t.Fatalf("app: exit %d, want 2", code)
	}
	if !strings.Contains(errOut.String(), "command-line-only build") {
		t.Fatalf("app: unexpected message %q", errOut.String())
	}
}
