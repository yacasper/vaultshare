package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A double-click makes Explorer the parent process. Here a copy of cmd.exe
// named explorer.exe plays that role.
func TestStartFromExplorer(t *testing.T) {
	shell, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"))
	if err != nil {
		t.Fatal(err)
	}
	explorer := filepath.Join(t.TempDir(), "explorer.exe")
	if err := os.WriteFile(explorer, shell, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), explorer, "/d", "/c", os.Args[0], "version")
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.HasPrefix(string(out), "vaultshare ") {
		t.Errorf("%v, output %q", err, out)
	}
}
