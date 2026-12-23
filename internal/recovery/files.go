package recovery

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"slices"

	"github.com/yacasper/vaultshare/internal/bundle"
	"github.com/yacasper/vaultshare/internal/card"
	"github.com/yacasper/vaultshare/internal/crypto"
	"github.com/yacasper/vaultshare/internal/storage"
)

// PayloadFileName is the name of the Payload in a new bundle.
const PayloadFileName = "payload.vsb"

const payloadCardName = "payload-card.html"

// ErrVerification means that saved files do not hold the bundle.
var ErrVerification = errors.New("saved bundle failed verification")

// Saved holds the paths of a saved bundle.
type Saved struct {
	Payload     string
	Shares      []string
	Folders     []string // One for every holder; empty unless requested.
	Cards       []string // One for every Share; empty unless requested.
	PayloadCard string   // Empty if not requested or if the Payload is too large.
}

// Layout selects what is saved in addition to the Payload and the Shares.
type Layout struct {
	// Note puts each Share into a folder of its own, together with a copy of the
	// Payload and this note as README.txt. The folders are named usb-1, usb-2
	// and so on. No Share is stored outside of them.
	Note []byte
	// Cards adds pages to print. Cards of holders include the Payload only if
	// the folders do, because it may be meant for a separate place.
	Cards bool
}

// Save writes a bundle into dir, reads it back and verifies it. Existing files
// are never overwritten. On any error, everything that was written is removed;
// storage.Abort does the same if the program is interrupted.
func Save(dir string, b *Bundle, layout Layout) (*Saved, error) {
	data, err := b.Payload.Encode()
	if err != nil {
		return nil, err
	}
	files := []storage.File{{Name: PayloadFileName, Data: data}}
	var copies []storage.File // Compared byte by byte after writing.
	defer func() {
		for _, file := range slices.Concat(files, copies) {
			crypto.Wipe(file.Data)
		}
	}()
	saved := &Saved{Payload: filepath.Join(dir, PayloadFileName)}
	if layout.Cards {
		page, err := card.Payload(b.Payload)
		switch {
		case err == nil:
			copies = append(copies, storage.File{Name: payloadCardName, Data: page})
			saved.PayloadCard = filepath.Join(dir, payloadCardName)
		case !errors.Is(err, card.ErrTooLarge):
			return nil, err
		}
	}
	for _, share := range b.Shares {
		data, err := share.Encode()
		if err != nil {
			return nil, err
		}
		name, folder := fmt.Sprintf("share-%d.vss", share.Index), ""
		cardName, payload := fmt.Sprintf("card-%d.html", share.Index), (*bundle.Payload)(nil)
		if layout.Note != nil {
			folder = fmt.Sprintf("usb-%d", share.Index)
			cardName, payload = "card.html", &b.Payload
			copies = append(copies,
				storage.File{Name: folder + "/" + PayloadFileName, Data: files[0].Data},
				storage.File{Name: folder + "/README.txt", Data: bytes.Clone(layout.Note)})
			saved.Folders = append(saved.Folders, filepath.Join(dir, folder))
		}
		files = append(files, storage.File{Name: path.Join(folder, name), Data: data})
		saved.Shares = append(saved.Shares, filepath.Join(dir, folder, name))
		if layout.Cards {
			page, err := card.Holder(payload, share)
			if err != nil {
				return nil, err
			}
			copies = append(copies, storage.File{Name: path.Join(folder, cardName), Data: page})
			saved.Cards = append(saved.Cards, filepath.Join(dir, folder, cardName))
		}
	}

	created, err := storage.CreateFiles(dir, slices.Concat(files, copies))
	if err != nil {
		return nil, err
	}
	err = verifySaved(saved, b.Payload.Ciphertext)
	for _, file := range copies {
		if err == nil {
			err = verifyCopy(filepath.Join(dir, filepath.FromSlash(file.Name)), file.Data)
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
	return Parse(path, data)
}

// Parse works like Load for data that does not come from a file.
func Parse(name string, data []byte) (*bundle.Payload, *NamedShare, error) {
	if bundle.IsPayload(data) {
		payload, err := bundle.ParsePayload(data)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", name, err)
		}
		return &payload, nil, nil
	}
	share, err := bundle.ParseShare(data)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", name, err)
	}
	return nil, &NamedShare{Name: name, Share: share}, nil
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
