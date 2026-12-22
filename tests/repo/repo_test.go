// Package repo checks project-wide rules that no single package can enforce.
package repo

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode"
)

const root = "../.."

func command(t *testing.T, name string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), name, args...)
	cmd.Dir = root
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, stderr.String())
	}
	return string(out)
}

// VaultShare must work offline. The plain "net" package is linked through the
// flag library, but nothing that speaks a network protocol may be.
func TestBinaryHasNoNetworkProtocols(t *testing.T) {
	deps := strings.Fields(command(t, "go", "list", "-deps", "./cmd/vaultshare"))
	if !slices.Contains(deps, "github.com/yacasper/vaultshare/internal/cli") {
		t.Fatal("dependency list looks incomplete")
	}
	for _, banned := range []string{"net/http", "net/rpc", "net/smtp", "crypto/tls"} {
		if slices.Contains(deps, banned) {
			t.Errorf("the binary must not depend on %s", banned)
		}
	}
}

// All project files are written in English.
func TestFilesHaveNoCyrillic(t *testing.T) {
	files := strings.Split(strings.TrimRight(
		command(t, "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"), "\x00"), "\x00")
	if len(files) < 5 {
		t.Fatalf("file list looks incomplete: %q", files)
	}
	for _, name := range files {
		data, err := os.ReadFile(filepath.Join(root, name))
		if os.IsNotExist(err) {
			continue // Deleted in the working tree but not yet staged.
		}
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(name+"\n"+string(data), "\n") {
			if strings.ContainsFunc(line, func(r rune) bool { return unicode.Is(unicode.Cyrillic, r) }) {
				t.Errorf("%s:%d contains Cyrillic text", name, i)
			}
		}
	}
}
