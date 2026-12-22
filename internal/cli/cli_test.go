package cli

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
)

func run(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = Run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		code       int
		wantStdout string
		wantStderr string
	}{
		{"no arguments shows help", nil, ExitOK, "Usage:", ""},
		{"help flag", []string{"--help"}, ExitOK, "Usage:", ""},
		{"help command", []string{"help", "version"}, ExitOK, "Show the application version", ""},
		{"version", []string{"version"}, ExitOK, runtime.GOOS + "/" + runtime.GOARCH, ""},
		{"unknown command", []string{"bogus"}, ExitUsage, "", `unknown command "bogus"`},
		{"unknown root flag", []string{"--bogus"}, ExitUsage, "", "unknown flag: --bogus"},
		{"unknown subcommand flag", []string{"version", "--bogus"}, ExitUsage, "", "unknown flag: --bogus"},
		{"extra argument", []string{"version", "extra"}, ExitUsage, "", "extra"},
		{"completion is disabled", []string{"completion"}, ExitUsage, "", "unknown command"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := run(tt.args...)
			if code != tt.code {
				t.Errorf("exit code = %d, want %d", code, tt.code)
			}
			check := func(stream, got, want string) {
				if want == "" && got != "" {
					t.Errorf("unexpected %s: %q", stream, got)
				}
				if !strings.Contains(got, want) {
					t.Errorf("%s = %q, want it to contain %q", stream, got, want)
				}
			}
			check("stdout", stdout, tt.wantStdout)
			check("stderr", stderr, tt.wantStderr)
		})
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestRunReportsOutputFailure(t *testing.T) {
	var stderr bytes.Buffer
	if code := Run([]string{"version"}, brokenWriter{}, &stderr); code != ExitGeneral {
		t.Errorf("exit code = %d, want %d", code, ExitGeneral)
	}
	if !strings.Contains(stderr.String(), "broken pipe") {
		t.Errorf("stderr = %q", stderr.String())
	}
}

func TestExitCode(t *testing.T) {
	cause := errors.New("cause")
	tests := []struct {
		name string
		err  error
		want int
	}{
		{"nil", nil, ExitOK},
		{"nil with code", withCode(ExitMismatch, nil), ExitOK},
		{"plain error", cause, ExitGeneral},
		{"coded", withCode(ExitMismatch, cause), ExitMismatch},
		{"wrapped coded", fmt.Errorf("context: %w", withCode(ExitFileSystem, cause)), ExitFileSystem},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := exitCode(tt.err); got != tt.want {
				t.Errorf("exitCode() = %d, want %d", got, tt.want)
			}
		})
	}
	if !errors.Is(withCode(ExitUsage, cause), cause) {
		t.Error("withCode must preserve the error chain")
	}
}

// The numeric values are documented, so changing one is a breaking change.
func TestExitCodesAreStable(t *testing.T) {
	got := []int{
		ExitOK, ExitGeneral, ExitUsage, ExitInvalidFile, ExitNotEnough, ExitMismatch,
		ExitReconstruction, ExitAuthentication, ExitFileSystem, ExitCancelled,
	}
	for want, code := range got {
		if code != want {
			t.Errorf("exit code at position %d is %d", want, code)
		}
	}
}

func TestResolveVersion(t *testing.T) {
	module := func(v string) *debug.BuildInfo {
		return &debug.BuildInfo{Main: debug.Module{Version: v}}
	}
	tests := []struct {
		name    string
		release string
		info    *debug.BuildInfo
		want    string
	}{
		{"release wins", "v1.2.3", module("v9.9.9"), "v1.2.3"},
		{"module version", "", module("v1.0.0"), "v1.0.0"},
		{"development build", "", module("(devel)"), "dev"},
		{"empty module version", "", module(""), "dev"},
		{"no build info", "", nil, "dev"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := resolveVersion(tt.release, tt.info); got != tt.want {
				t.Errorf("resolveVersion() = %q, want %q", got, tt.want)
			}
		})
	}
}
