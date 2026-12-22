// Package bundle defines the VaultShare format: the metadata of Payloads and
// Shares, and the exact bytes that are hashed, authenticated and encrypted.
//
// The byte layout is frozen. Changing it makes existing bundles unrecoverable,
// so any change needs a new format version.
package bundle

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/yacasper/vaultshare/internal/crypto"
	"github.com/yacasper/vaultshare/internal/shamir"
)

// Identifiers of format version 1 and its only cryptographic profile.
const (
	Version       = 1
	Profile       = "vs-pq-1"
	PayloadCipher = "AES-256-GCM"
	SecretSharing = "Shamir-GF256" //nolint:gosec // An algorithm name, not a credential.
	Hash          = "SHA-384"

	shareDigestDomain = "vaultshare/v1/share-digest"
	payloadAADDomain  = "vaultshare/v1/payload-aad"
)

var (
	// ErrInvalid means that a value violates the format.
	ErrInvalid = errors.New("invalid data")
	// ErrMismatch means that a Share does not belong to a Payload.
	ErrMismatch = errors.New("share does not match the payload")
)

// Digest identifies a Share together with its metadata.
type Digest = [sha512.Size384]byte

// Meta is the metadata shared by a Payload and all of its Shares.
type Meta struct {
	BundleID    uuid.UUID
	Generation  uint32
	CreatedAt   time.Time
	TotalShares uint8
	Threshold   uint8
}

// Share is one fragment of the data encryption key.
type Share struct {
	Meta
	Index uint8 // From 1 to TotalShares. Not the Shamir x-coordinate.
	Data  []byte
}

// Payload is the encrypted secret with the digests of all Shares.
type Payload struct {
	Meta
	ShareDigests []Digest // Element i belongs to the Share with index i + 1.
	Nonce        []byte
	Ciphertext   []byte
}

// Validate checks the metadata against the limits of the format.
func (m Meta) Validate() error {
	switch {
	case m.BundleID[6]>>4 != 4 || m.BundleID[8]>>6 != 0b10:
		return fmt.Errorf("%w: bundle ID is not a version 4 UUID", ErrInvalid)
	case m.Generation == 0:
		return fmt.Errorf("%w: generation must be at least 1", ErrInvalid)
	case m.CreatedAt.Unix() < 0 || m.CreatedAt.UTC().Year() > 9999 || m.CreatedAt.Nanosecond() != 0:
		return fmt.Errorf("%w: creation time is out of range or not in whole seconds", ErrInvalid)
	case m.Threshold < shamir.MinThreshold || m.Threshold > m.TotalShares:
		return fmt.Errorf("%w: threshold %d of %d shares", ErrInvalid, m.Threshold, m.TotalShares)
	}
	return nil
}

// Equal reports whether both belong to the same generation of a bundle.
func (m Meta) Equal(other Meta) bool {
	return m.BundleID == other.BundleID &&
		m.Generation == other.Generation &&
		m.CreatedAt.Equal(other.CreatedAt) &&
		m.TotalShares == other.TotalShares &&
		m.Threshold == other.Threshold
}

// Validate checks a Share on its own. It cannot tell whether the Share is
// genuine; see Payload.CheckShare.
func (s Share) Validate() error {
	if err := s.Meta.Validate(); err != nil {
		return err
	}
	if s.Index == 0 || s.Index > s.TotalShares {
		return fmt.Errorf("%w: share index %d of %d", ErrInvalid, s.Index, s.TotalShares)
	}
	if err := shamir.CheckPart(s.Data); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return nil
}

// Digest returns the digest that the Payload stores for a valid Share. It must
// always cover the whole Share data: a digest of a fragment could be searched
// by brute force.
func (s Share) Digest() Digest {
	b := appendString(nil, shareDigestDomain)
	b = s.appendIdentity(b)
	b = binary.BigEndian.AppendUint32(b, uint32(s.Index))
	b = binary.BigEndian.AppendUint32(b, uint32(s.TotalShares))
	b = binary.BigEndian.AppendUint32(b, uint32(s.Threshold))
	b = appendString(b, SecretSharing)
	b = appendString(b, string(s.Data))
	defer crypto.Wipe(b)
	return sha512.Sum384(b)
}

// Validate checks the structure of a Payload.
func (p Payload) Validate() error {
	if err := p.Meta.Validate(); err != nil {
		return err
	}
	if len(p.ShareDigests) != int(p.TotalShares) {
		return fmt.Errorf("%w: %d share digests for %d shares", ErrInvalid, len(p.ShareDigests), p.TotalShares)
	}
	if len(p.Nonce) != crypto.NonceSize {
		return fmt.Errorf("%w: nonce is %d bytes", ErrInvalid, len(p.Nonce))
	}
	frame := len(p.Ciphertext) - crypto.TagSize
	if frame < frameBlock || frame > maxFrameSize || frame%frameBlock != 0 {
		return fmt.Errorf("%w: ciphertext is %d bytes", ErrInvalid, len(p.Ciphertext))
	}
	return nil
}

// AAD returns the metadata that is authenticated along with the ciphertext.
func (p Payload) AAD() []byte {
	b := appendString(nil, payloadAADDomain)
	b = p.appendIdentity(b)
	b = binary.BigEndian.AppendUint32(b, uint32(p.TotalShares))
	b = binary.BigEndian.AppendUint32(b, uint32(p.Threshold))
	b = appendString(b, PayloadCipher)
	b = appendString(b, SecretSharing)
	b = appendString(b, Hash)
	for _, digest := range p.ShareDigests {
		b = append(b, digest[:]...)
	}
	return b
}

// CheckShare reports whether a Share belongs to this Payload. Until the
// ciphertext is authenticated, the Payload itself may still be forged.
func (p Payload) CheckShare(s Share) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if !p.Equal(s.Meta) {
		return fmt.Errorf("%w: different bundle, generation or parameters", ErrMismatch)
	}
	if int(s.Index) > len(p.ShareDigests) || s.Digest() != p.ShareDigests[s.Index-1] {
		return fmt.Errorf("%w: share %d was altered or replaced", ErrMismatch, s.Index)
	}
	return nil
}

func (m Meta) appendIdentity(b []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, Version)
	b = appendString(b, Profile)
	b = append(b, m.BundleID[:]...)
	b = binary.BigEndian.AppendUint32(b, m.Generation)
	return binary.BigEndian.AppendUint64(b, uint64(m.CreatedAt.Unix())) //nolint:gosec // Validate rejects negative times.
}

func appendString(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s))) //nolint:gosec // Only short, fixed-size values are encoded.
	return append(b, s...)
}
