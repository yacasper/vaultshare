package recovery

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"path/filepath"

	"github.com/yacasper/vaultshare/internal/bundle"
	"github.com/yacasper/vaultshare/internal/crypto"
	"github.com/yacasper/vaultshare/internal/storage"
)

// PayloadFileName is the name of the Payload in a new bundle.
const PayloadFileName = "payload.vsb"

// ErrVerification means that saved files do not hold the bundle.
var ErrVerification = errors.New("saved bundle failed verification")

// Saved holds the paths of a saved bundle.
type Saved struct {
	Payload string
	Shares  []string
	Folders []string // One for every holder; empty unless requested.
}

// Save writes a bundle into dir, reads it back and verifies it. Existing files
// are never overwritten. On any error, everything that was written is removed;
// storage.Abort does the same if the program is interrupted.
func Save(dir string, b *Bundle) (*Saved, error) { return save(dir, b, nil) }

// SaveForHolders works like Save, but puts each Share into a folder of its own,
// together with a copy of the Payload and a note. The folders are named usb-1,
// usb-2 and so on. No Share is stored outside of them.
func SaveForHolders(dir string, b *Bundle, note []byte) (*Saved, error) { return save(dir, b, note) }

func save(dir string, b *Bundle, note []byte) (*Saved, error) {
	data, err := b.Payload.Encode()
	if err != nil {
		return nil, err
	}
	files := []storage.File{{Name: PayloadFileName, Data: data}}
	defer func() {
		for _, file := range files {
			crypto.Wipe(file.Data)
		}
	}()
	saved := &Saved{Payload: filepath.Join(dir, PayloadFileName)}
	for _, share := range b.Shares {
		data, err := share.Encode()
		if err != nil {
			return nil, err
		}
		name, folder := fmt.Sprintf("share-%d.vss", share.Index), ""
		if note != nil {
			folder = fmt.Sprintf("usb-%d", share.Index)
			files = append(files,
				storage.File{Name: folder + "/" + PayloadFileName, Data: files[0].Data},
				storage.File{Name: folder + "/README.txt", Data: note})
			saved.Folders = append(saved.Folders, filepath.Join(dir, folder))
		}
		files = append(files, storage.File{Name: path.Join(folder, name), Data: data})
		saved.Shares = append(saved.Shares, filepath.Join(dir, folder, name))
	}

	created, err := storage.CreateFiles(dir, files)
	if err != nil {
		return nil, err
	}
	err = verifySaved(saved, b.Payload.Ciphertext)
	for _, folder := range saved.Folders {
		if err == nil {
			err = verifyCopy(filepath.Join(folder, PayloadFileName), files[0].Data)
		}
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("%w: %w", ErrVerification, err), created.Remove())
	}
	created.Keep()
	return saved, nil
}

func verifyCopy(path string, want []byte) error {
	got, err := storage.ReadFile(path, bundle.MaxPayloadFileSize)
	if err == nil && !bytes.Equal(got, want) {
		err = fmt.Errorf("%s differs from the original", path)
	}
	return err
}

// verifySaved proves that the files recover the secret and that every Share
// takes part in at least one successful reconstruction.
func verifySaved(saved *Saved, ciphertext []byte) error {
	payload, err := LoadPayload(saved.Payload)
	if err != nil {
		return err
	}
	if !bytes.Equal(payload.Ciphertext, ciphertext) {
		return errors.New("payload differs from the original")
	}
	shares, err := LoadShares(saved.Shares)
	if err != nil {
		return err
	}
	defer WipeShares(shares)
	checked, err := Check(payload, shares)
	if err != nil {
		return err
	}
	if len(checked.Distinct) != int(payload.TotalShares) {
		return fmt.Errorf("%d of %d shares are present", len(checked.Distinct), payload.TotalShares)
	}

	// Decrypt once and compare the keys of the other groups with that key. The
	// last group overlaps the one before it if N is not a multiple of K.
	n, k := len(shares), int(payload.Threshold)
	key, err := reconstruct(payload, shares[:k])
	if err != nil {
		return err
	}
	defer crypto.Wipe(key)
	secret, err := open(payload, key)
	if err != nil {
		return err
	}
	secret.Wipe()
	for end := 2 * k; end < n+k; end += k {
		group := shares[min(end, n)-k : min(end, n)]
		other, err := reconstruct(payload, group)
		if err != nil {
			return err
		}
		same := bytes.Equal(other, key)
		crypto.Wipe(other)
		if !same {
			return fmt.Errorf("%s to %s give a different key", group[0].Name, group[k-1].Name)
		}
	}
	return nil
}

// LoadPayload reads and parses a .vsb file.
func LoadPayload(path string) (bundle.Payload, error) {
	data, err := storage.ReadFile(path, bundle.MaxPayloadFileSize)
	if err != nil {
		return bundle.Payload{}, err
	}
	payload, err := bundle.ParsePayload(data)
	if err != nil {
		return bundle.Payload{}, fmt.Errorf("%s: %w", path, err)
	}
	return payload, nil
}

// Load reads a file of either type. Exactly one of the results is set.
func Load(path string) (*bundle.Payload, *NamedShare, error) {
	data, err := storage.ReadFile(path, bundle.MaxPayloadFileSize)
	if err != nil {
		return nil, nil, err
	}
	defer crypto.Wipe(data)
	if bundle.IsPayload(data) {
		payload, err := bundle.ParsePayload(data)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", path, err)
		}
		return &payload, nil, nil
	}
	share, err := bundle.ParseShare(data)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	return nil, &NamedShare{Name: path, Share: share}, nil
}

// LoadShares reads and parses .vss files.
func LoadShares(paths []string) ([]NamedShare, error) {
	shares := make([]NamedShare, 0, len(paths))
	for _, path := range paths {
		data, err := storage.ReadFile(path, bundle.MaxShareFileSize)
		if err != nil {
			return nil, err
		}
		share, err := bundle.ParseShare(data)
		crypto.Wipe(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		shares = append(shares, NamedShare{Name: path, Share: share})
	}
	return shares, nil
}
