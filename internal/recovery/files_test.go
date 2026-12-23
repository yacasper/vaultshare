package recovery

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yacasper/vaultshare/internal/bundle"
	"github.com/yacasper/vaultshare/internal/crypto"
	"github.com/yacasper/vaultshare/internal/storage"
)

func restoreFiles(payload string, shares ...string) (*Secret, error) {
	p, err := LoadPayload(payload)
	if err != nil {
		return nil, err
	}
	s, err := LoadShares(shares)
	if err != nil {
		return nil, err
	}
	return Restore(p, s)
}

func mustSave(t *testing.T, n, k uint8) *Saved {
	t.Helper()
	saved, err := Save(filepath.Join(t.TempDir(), "bundle"), mustCreate(t, n, k), Layout{})
	if err != nil {
		t.Fatal(err)
	}
	return saved
}

func TestSaveAndRestore(t *testing.T) {
	t.Parallel()
	saved := mustSave(t, 3, 2)
	if filepath.Base(saved.Payload) != "payload.vsb" || len(saved.Shares) != 3 ||
		filepath.Base(saved.Shares[2]) != "share-3.vss" {
		t.Errorf("saved = %+v", saved)
	}
	got, err := restoreFiles(saved.Payload, saved.Shares[2], saved.Shares[0])
	if err != nil || !bytes.Equal(got.Data, secret) {
		t.Errorf("restored %v, %v", got, err)
	}
}

// Group sizes that do and do not divide the number of Shares.
func TestSaveVerifiesAllConfigurations(t *testing.T) {
	t.Parallel()
	for _, c := range [][2]uint8{{2, 2}, {4, 2}, {5, 2}, {5, 4}, {7, 3}, {255, 2}, {255, 254}, {255, 255}} {
		t.Run(fmt.Sprintf("%d-of-%d", c[1], c[0]), func(t *testing.T) {
			t.Parallel()
			if saved := mustSave(t, c[0], c[1]); len(saved.Shares) != int(c[0]) {
				t.Errorf("%d files", len(saved.Shares))
			}
		})
	}
}

func TestSaveForHolders(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "bundle")
	saved, err := Save(dir, mustCreate(t, 3, 2), Layout{Note: []byte("note")})
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	if err := fs.WalkDir(os.DirFS(dir), ".", func(path string, d fs.DirEntry, err error) error {
		if !d.IsDir() {
			files = append(files, path)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Exactly these: a Share outside of its folder would be easy to forget.
	want := []string{
		"payload.vsb", "usb-1/README.txt", "usb-1/payload.vsb", "usb-1/share-1.vss", "usb-2/README.txt", "usb-2/payload.vsb",
		"usb-2/share-2.vss", "usb-3/README.txt", "usb-3/payload.vsb", "usb-3/share-3.vss",
	}
	if !slices.Equal(files, want) || len(saved.Folders) != 3 {
		t.Errorf("files = %q\nwant    %q\nfolders = %q", files, want, saved.Folders)
	}
	// Two holders need nothing but their own folders.
	for _, pair := range [][2]int{{1, 2}, {1, 3}, {3, 2}} {
		got, err := restoreFiles(filepath.Join(dir, fmt.Sprintf("usb-%d", pair[0]), "payload.vsb"),
			saved.Shares[pair[0]-1], saved.Shares[pair[1]-1])
		if err != nil || !bytes.Equal(got.Data, secret) {
			t.Errorf("%v: %v", pair, err)
		}
	}
	if note, err := os.ReadFile(filepath.Join(dir, "usb-2", "README.txt")); err != nil || string(note) != "note" {
		t.Errorf("note = %q, %v", note, err)
	}
}

func TestVerifyCopy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x")
	if err := verifyCopy(path, nil); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
	if err := os.WriteFile(path, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyCopy(path, []byte("abc")); err != nil {
		t.Error(err)
	}
	if err := verifyCopy(path, []byte("abd")); err == nil {
		t.Error("a different file was accepted")
	}
}

func TestSaveNeverOverwrites(t *testing.T) {
	t.Parallel()
	saved := mustSave(t, 3, 2)
	dir := filepath.Dir(saved.Payload)
	if _, err := Save(dir, mustCreate(t, 5, 2), Layout{}); !errors.Is(err, fs.ErrExist) {
		t.Errorf("err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "share-5.vss")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("files of the failed bundle remain: %v", err)
	}
	if got, err := restoreFiles(saved.Payload, saved.Shares[:2]...); err != nil || !bytes.Equal(got.Data, secret) {
		t.Errorf("the first bundle was damaged: %v", err)
	}
}

// Save must notice a bundle that would not recover the secret and leave nothing
// behind.
func TestSaveRejectsBrokenBundles(t *testing.T) {
	t.Parallel()
	for name, corrupt := range map[string]func(*Bundle){
		"altered share":   func(b *Bundle) { b.Shares[4].Data[0] ^= 1 },
		"missing share":   func(b *Bundle) { b.Shares = b.Shares[:4] },
		"wrong payload":   func(b *Bundle) { b.Payload.Ciphertext[0] ^= 1 },
		"invalid payload": func(b *Bundle) { b.Payload.Nonce = nil },
		"invalid share":   func(b *Bundle) { b.Shares[0].Data = nil },
		"digest of an altered share": func(b *Bundle) {
			b.Shares[4].Data[0] ^= 1
			b.Payload.ShareDigests[4] = b.Shares[4].Digest()
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := mustCreate(t, 5, 2)
			corrupt(b)
			parent := t.TempDir()
			if saved, err := Save(filepath.Join(parent, "bundle"), b, Layout{}); err == nil || saved != nil {
				t.Errorf("Save() = %v, %v", saved, err)
			}
			if saved, err := Save(filepath.Join(parent, "bundle"), b, Layout{Note: []byte("x"), Cards: true}); err == nil || saved != nil {
				t.Errorf("Save() for holders = %v, %v", saved, err)
			}
			if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
				t.Errorf("left behind: %v, %v", entries, err)
			}
		})
	}
}

// The digests and the ciphertext are consistent here, but one Share holds a
// point of another polynomial. Only comparing keys between groups reveals it.
func TestVerifySavedComparesKeysOfAllGroups(t *testing.T) {
	t.Parallel()
	b := mustCreate(t, 5, 2)
	b.Shares[4].Data[0] ^= 1
	b.Payload.ShareDigests[4] = b.Shares[4].Digest()
	key, err := reconstruct(b.Payload, pick(b, 1, 2))
	if err != nil {
		t.Fatal(err)
	}
	b = reseal(t, b, key)
	_, err = Save(filepath.Join(t.TempDir(), "bundle"), b, Layout{})
	if !errors.Is(err, ErrVerification) || !strings.Contains(err.Error(), "different key") {
		t.Errorf("err = %v", err)
	}
}

// reseal encrypts the secret again after a test changed the digests.
func reseal(t *testing.T, b *Bundle, key []byte) *Bundle {
	t.Helper()
	frame, err := bundle.EncodeFrame(bundle.Content{Kind: bundle.KindText, Data: secret})
	if err != nil {
		t.Fatal(err)
	}
	b.Payload.Nonce, b.Payload.Ciphertext, err = crypto.Seal(key, frame, b.Payload.AAD())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Whatever single byte of a file changes, the result is either an error or the
// original secret (for example if only whitespace changed).
func TestNoSingleByteChangeYieldsAWrongSecret(t *testing.T) {
	t.Parallel()
	saved := mustSave(t, 2, 2)
	for _, path := range []string{saved.Payload, saved.Shares[0]} {
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		accepted := 0
		for i := range original {
			for _, b := range []byte{original[i] ^ 1, original[i] ^ 0x20, ' ', '0'} {
				if b == original[i] {
					continue
				}
				changed := bytes.Clone(original)
				changed[i] = b
				got, err := restoreChanged(t, saved, path, changed)
				if err == nil {
					accepted++
					if !bytes.Equal(got.Data, secret) {
						t.Fatalf("%s: byte %d changed to %q gives %q", path, i, b, got.Data)
					}
				}
			}
		}
		if accepted > len(original)/4 {
			t.Errorf("%s: %d changes accepted; the test may be broken", path, accepted)
		}
	}
}

// restoreChanged parses in memory, which is much faster than writing files.
func restoreChanged(t *testing.T, saved *Saved, path string, changed []byte) (*Secret, error) {
	t.Helper()
	read := func(p string) []byte {
		if p == path {
			return changed
		}
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	payload, err := bundle.ParsePayload(read(saved.Payload))
	if err != nil {
		return nil, err
	}
	var shares []NamedShare
	for _, p := range saved.Shares {
		share, err := bundle.ParseShare(read(p))
		if err != nil {
			return nil, err
		}
		shares = append(shares, NamedShare{Name: p, Share: share})
	}
	return Restore(payload, shares)
}

func TestLoadErrorsNameTheFile(t *testing.T) {
	t.Parallel()
	saved := mustSave(t, 2, 2)
	dir := t.TempDir()
	bad, big := filepath.Join(dir, "bad.vss"), filepath.Join(dir, "big.vss")
	for path, data := range map[string][]byte{bad: []byte("{}"), big: make([]byte, bundle.MaxShareFileSize+1)} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	missing := filepath.Join(dir, "missing.vss")
	for _, tt := range []struct {
		path string
		want error
	}{
		{bad, bundle.ErrInvalid},
		{big, storage.ErrTooLarge},
		{missing, fs.ErrNotExist},
		{dir, storage.ErrNotRegular},
		{saved.Payload, bundle.ErrInvalid},
	} {
		_, err := LoadShares([]string{saved.Shares[0], tt.path})
		if !errors.Is(err, tt.want) || !strings.Contains(err.Error(), tt.path) {
			t.Errorf("share %s: %v", tt.path, err)
		}
	}
	for _, tt := range []struct {
		path string
		want error
	}{{missing, fs.ErrNotExist}, {saved.Shares[0], bundle.ErrInvalid}} {
		if _, err := LoadPayload(tt.path); !errors.Is(err, tt.want) || !strings.Contains(err.Error(), tt.path) {
			t.Errorf("payload %s: %v", tt.path, err)
		}
	}
}

// Bundles made by the independent Python implementation must stay recoverable.
func TestRestoreVectors(t *testing.T) {
	t.Parallel()
	const dir = "../../tests/testdata/v1"
	for name, shares := range map[string][]string{
		"text-2-of-3":       {"share-3.vss", "share-1.vss"},
		"file-3-of-5":       {"share-2.vss", "share-5.vss", "share-4.vss"},
		"named-file-2-of-2": {"share-2.vss", "share-1.vss"},
	} {
		var want struct {
			Name   string `json:"name"`
			Secret string `json:"secret_hex"`
		}
		data, err := os.ReadFile(filepath.Join(dir, name, "expected.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &want); err != nil {
			t.Fatal(err)
		}
		for i, share := range shares {
			shares[i] = filepath.Join(dir, name, share)
		}
		got, err := restoreFiles(filepath.Join(dir, name, "payload.vsb"), shares...)
		if err != nil || hex.EncodeToString(got.Data) != want.Secret || got.Name != want.Name {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
}
