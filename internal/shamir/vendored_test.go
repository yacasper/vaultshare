package shamir

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// The checksums were computed from github.com/hashicorp/vault@v1.21.4, as
// verified by the Go checksum database. Update them only with a new upstream copy.
func TestVendoredCodeIsUnmodified(t *testing.T) {
	want := map[string]string{
		"LICENSE":        "710ea76b4cf769ad3436459e05cf18fbe652e3141760e28c215118d1d57688b6",
		"shamir.go":      "6e3a43a2f97a7219074c0c20846dc720ab1273f3ed21414bc2ab6e507915a30e",
		"shamir_test.go": "19bc8df7997528bb83c13bb28b79c9a27cb74bf13d063b278c3d4cda66d58b9f",
	}
	files, err := filepath.Glob("vault/*.go")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Errorf("unexpected Go files: %v", files)
	}
	for name, sum := range want {
		data, err := os.ReadFile(filepath.Join("vault", name))
		if err != nil {
			t.Fatal(err)
		}
		if got := sha256.Sum256(data); hex.EncodeToString(got[:]) != sum {
			t.Errorf("%s was modified: SHA-256 %x", name, got)
		}
	}
}
