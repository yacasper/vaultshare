package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const runMainEnv = "VAULTSHARE_TEST_RUN_MAIN"

// TestMain lets the test binary act as the real program, so that the tests
// below use separate processes with genuine exit codes.
func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

func vaultshare(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], args...)
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	cmd.Stdin = strings.NewReader(stdin)
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, out.String(), errOut.String()
}

func TestProcessExitCode(t *testing.T) {
	if code, out, _ := vaultshare(t, "", "version"); code != 0 || !strings.HasPrefix(out, "vaultshare ") {
		t.Errorf("version: exit code %d, output %q", code, out)
	}
	if code, _, out := vaultshare(t, "", "bogus"); code != 2 || !strings.Contains(out, "unknown command") {
		t.Errorf("bogus: exit code %d, output %q", code, out)
	}
}

// The main scenario of the specification: every step is a new process.
func TestCreateAndRecoverInSeparateProcesses(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bundle")
	code, secret, stderr := vaultshare(t, "", "generate", "--stdout")
	if code != 0 {
		t.Fatal(stderr)
	}
	if code, _, stderr = vaultshare(t, secret, "split", "--stdin", "--output", dir); code != 0 {
		t.Fatal(stderr)
	}
	code, got, stderr := vaultshare(t, "", "combine", "--stdout",
		"--payload", filepath.Join(dir, "payload.vsb"),
		"--share", filepath.Join(dir, "share-1.vss"),
		"--share", filepath.Join(dir, "share-3.vss"))
	if code != 0 || got != strings.TrimSuffix(secret, "\n") {
		t.Errorf("exit code %d, recovered %q, want %q: %s", code, got, secret, stderr)
	}
}
