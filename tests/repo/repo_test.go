// Package repo checks project-wide rules that no single package can enforce.
package repo

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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

// The flag library refers to a few types of "net". The linker must have dropped
// everything that could open a connection or look up a name.
func TestBinaryCannotConnect(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "vaultshare")
	command(t, "go", "build", "-o", binary, "./cmd/vaultshare")
	symbols := command(t, "go", "tool", "nm", binary)
	if !strings.Contains(symbols, "internal/recovery.Restore") {
		t.Fatal("symbol list looks incomplete")
	}
	networking := regexp.MustCompile(`(?m) [Tt] (net\.\S*(Dial|Listen|Resolver|Conn\b|lookup)\S*|(syscall|golang\.org/x/sys/\w+)\.(connect|Connect|ConnectEx|socket|Socket|WSASocket|sendto|Sendto))$`)
	if found := networking.FindAllString(symbols, 10); found != nil {
		t.Errorf("the binary contains network code: %q", found)
	}
}

// Binary releases must carry the licenses of everything they include.
func TestAllLicensesAreIncluded(t *testing.T) {
	licenses, err := os.ReadFile(filepath.Join(root, "THIRD_PARTY_LICENSES.txt"))
	if err != nil {
		t.Fatal(err)
	}
	// Mousetrap is linked on Windows only, and the Shamir package is a copy.
	modules := []string{"github.com/inconshreveable/mousetrap", "github.com/hashicorp/vault/shamir"}
	modules = append(modules, strings.Fields(command(t, "go", "list", "-deps",
		"-f", "{{with .Module}}{{if not .Main}}{{.Path}}{{end}}{{end}}", "./cmd/vaultshare"))...)
	for _, module := range slices.Compact(slices.Sorted(slices.Values(modules))) {
		if !strings.Contains(string(licenses), "\n"+module) {
			t.Errorf("THIRD_PARTY_LICENSES.txt lacks %s", module)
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
		if filepath.Ext(name) == ".png" {
			data = nil // Random bytes can look like letters; check only the name.
		}
		for i, line := range strings.Split(name+"\n"+string(data), "\n") {
			if strings.ContainsFunc(line, func(r rune) bool { return unicode.Is(unicode.Cyrillic, r) }) {
				t.Errorf("%s:%d contains Cyrillic text", name, i)
			}
		}
	}
}
