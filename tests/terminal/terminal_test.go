//go:build unix

// Package terminal tests the program in a real pseudo-terminal.
package terminal

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestTerminal(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal(err)
		}
		t.Skip("python3 is not installed")
	}
	dir := t.TempDir()
	program := filepath.Join(dir, "vaultshare")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", program, "../../cmd/vaultshare").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	work := t.TempDir()
	out, err := exec.CommandContext(t.Context(), python, "terminal.py", program, work).CombinedOutput()
	if err != nil {
		t.Errorf("%v\n%s", err, out)
	}
	t.Logf("%s", out)
}
