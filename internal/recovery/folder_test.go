package recovery

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/yacasper/vaultshare/internal/bundle"
)

func mustWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestLoadFolder(t *testing.T) {
	t.Parallel()
	saved := mustSave(t, 4, 2)
	payload, share := mustRead(t, saved.Payload), func(i int) []byte { return mustRead(t, saved.Shares[i-1]) }
	dir := t.TempDir()
	for name, data := range map[string][]byte{
		"payload.vsb":           payload,
		"notes.txt":             []byte("x"),
		"share-1.vss":           share(1),
		"._share-1.vss":         []byte("x"), // Made by macOS.
		"damaged.vss":           []byte("x"),
		"usb-2/PAYLOAD (1).VSB": payload, // An identical copy is no conflict.
		"usb-2/share-2.VSS":     share(2),
		"usb-3/deep/share.vss":  share(3), // Too deep.
		".Trashes/share-4.vss":  share(4),
	} {
		mustWrite(t, filepath.Join(dir, name), data)
	}
	found, err := LoadFolder(dir)
	if err != nil {
		t.Fatal(err)
	}
	if found.Payload == nil || len(found.Conflicts) != 0 {
		t.Fatalf("payload %q, conflicts %q", found.PayloadPath, found.Conflicts)
	}
	var names []string
	for _, s := range found.Shares {
		names = append(names, s.Name)
	}
	if want := []string{filepath.Join(dir, "share-1.vss"), filepath.Join(dir, "usb-2", "share-2.VSS")}; !slices.Equal(names, want) {
		t.Errorf("shares = %q, want %q", names, want)
	}
	if len(found.Skipped) != 1 || !errors.Is(found.Skipped[0], bundle.ErrInvalid) {
		t.Errorf("skipped = %v", found.Skipped)
	}
	secretFound, err := Restore(*found.Payload, found.Shares)
	if err != nil || !bytes.Equal(secretFound.Data, secret) {
		t.Errorf("restored %v, %v", secretFound, err)
	}

	// A Payload that differs in the encrypted data alone is a conflict too.
	altered := *found.Payload
	altered.Ciphertext = bytes.Clone(altered.Ciphertext)
	altered.Ciphertext[0] ^= 1
	data, err := altered.Encode()
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "z.vsb"), data)
	found, err = LoadFolder(dir)
	if err != nil || !slices.Equal(found.Conflicts, []string{filepath.Join(dir, "z.vsb")}) {
		t.Errorf("conflicts = %+v, %v", found, err)
	}
}

func TestLoadFolderErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := LoadFolder(filepath.Join(dir, "none")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("err = %v", err)
	}
	if found, err := LoadFolder(dir); err != nil || found.Payload != nil || found.Shares != nil || found.Skipped != nil {
		t.Errorf("found = %+v, %v", found, err)
	}
	if runtime.GOOS == "windows" {
		return // Such names are not possible there.
	}
	mustWrite(t, filepath.Join(dir, "a\x1b[2J.vss"), nil)
	found, err := LoadFolder(dir)
	if err != nil || len(found.Skipped) != 1 || strings.Contains(found.Skipped[0].Error(), "\x1b") {
		t.Errorf("found = %+v, %v", found, err)
	}
}
