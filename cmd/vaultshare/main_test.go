package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

const runMainEnv = "VAULTSHARE_TEST_RUN_MAIN"

// TestMain lets the test binary act as the real program, so that the tests
// below observe a genuine process exit code.
func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

func TestProcessExitCode(t *testing.T) {
	tests := []struct {
		arg    string
		code   int
		output string
	}{
		{"version", 0, "vaultshare "},
		{"bogus", 2, "unknown command"},
	}
	for _, tt := range tests {
		t.Run(tt.arg, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), os.Args[0], tt.arg)
			cmd.Env = append(os.Environ(), runMainEnv+"=1")
			out, err := cmd.CombinedOutput()

			code := 0
			if exit, ok := errors.AsType[*exec.ExitError](err); ok {
				code = exit.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != tt.code {
				t.Errorf("exit code = %d, want %d", code, tt.code)
			}
			if !strings.Contains(string(out), tt.output) {
				t.Errorf("output = %q, want it to contain %q", out, tt.output)
			}
		})
	}
}
