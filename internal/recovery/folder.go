package recovery

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/yacasper/vaultshare/internal/bundle"
)

// Folder holds the bundle files that were found in a folder.
type Folder struct {
	Payload     *bundle.Payload // Nil if there is none.
	PayloadPath string
	Conflicts   []string     // Payloads that differ from the first one.
	Shares      []NamedShare // Not compared with the Payload; may repeat.
	Skipped     []error      // Files and folders that could not be used.
}

// LoadFolder reads all .vsb and .vss files in a folder and in the folders
// directly inside it, such as usb-1. It does not search any deeper. A file that
// cannot be used does not stop the search. Call WipeShares when the Shares are
// no longer needed.
func LoadFolder(dir string) (*Folder, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	found := &Folder{}
	for _, entry := range entries {
		if !entry.IsDir() {
			found.add(dir, entry.Name())
			continue
		}
		if hidden(entry.Name()) {
			continue
		}
		inner, err := os.ReadDir(filepath.Join(dir, entry.Name()))
		if err != nil {
			found.Skipped = append(found.Skipped, err)
			continue
		}
		for _, file := range inner {
			if !file.IsDir() {
				found.add(dir, filepath.Join(entry.Name(), file.Name()))
			}
		}
	}
	return found, nil
}

// hidden matches names that systems create on their own. macOS adds a file like
// ._share-1.vss next to share-1.vss on USB drives, and Windows adds a folder
// that nobody may read.
func hidden(name string) bool {
	return strings.HasPrefix(name, ".") || name == "System Volume Information"
}

func (f *Folder) add(dir, name string) {
	ext := strings.ToLower(filepath.Ext(name))
	if hidden(filepath.Base(name)) || ext != ".vsb" && ext != ".vss" {
		return
	}
	// The user did not type this name, and it could disturb the terminal.
	if strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		f.Skipped = append(f.Skipped, fmt.Errorf("%q: the name contains special characters", name))
		return
	}
	path := filepath.Join(dir, name)
	if ext == ".vss" {
		shares, err := LoadShares([]string{path})
		if err != nil {
			f.Skipped = append(f.Skipped, err)
		}
		f.Shares = append(f.Shares, shares...)
		return
	}
	payload, err := LoadPayload(path)
	switch {
	case err != nil:
		f.Skipped = append(f.Skipped, err)
	case f.Payload == nil:
		f.Payload, f.PayloadPath = &payload, path
	case !samePayload(*f.Payload, payload):
		f.Conflicts = append(f.Conflicts, path)
	}
}

func samePayload(a, b bundle.Payload) bool {
	return bytes.Equal(a.AAD(), b.AAD()) && bytes.Equal(a.Nonce, b.Nonce) && bytes.Equal(a.Ciphertext, b.Ciphertext)
}
