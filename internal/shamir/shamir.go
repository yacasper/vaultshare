// Package shamir splits and reconstructs keys with Shamir's Secret Sharing over
// GF(2^8). The arithmetic comes from an unmodified
// copy of HashiCorp Vault's package; this package adds the
// checks that the library leaves to its callers.
package shamir

import (
	"errors"
	"fmt"

	vault "github.com/yacasper/vaultshare/internal/shamir/vault"
)

const (
	// SecretSize is the only supported secret length: a 256-bit key.
	SecretSize = 32
	// PartSize is the secret length plus one byte for the x-coordinate.
	PartSize = SecretSize + vault.ShareOverhead

	// MinThreshold is the smallest threshold that provides any secrecy.
	MinThreshold = 2
)

// ErrNotEnoughParts means that fewer parts than the threshold were supplied.
var ErrNotEnoughParts = errors.New("not enough shares")

// Split divides secret into the given number of parts, any threshold of which
// can reconstruct it. The last byte of a part is its x-coordinate.
func Split(secret []byte, parts, threshold uint8) ([][]byte, error) {
	if len(secret) != SecretSize {
		return nil, fmt.Errorf("secret must be %d bytes, got %d", SecretSize, len(secret))
	}
	return vault.Split(secret, int(parts), int(threshold))
}

// Combine reconstructs a secret. It cannot detect wrong parts: these yield a
// wrong secret, so callers must authenticate the parts or the result.
func Combine(parts [][]byte, threshold uint8) ([]byte, error) {
	if threshold < MinThreshold {
		return nil, fmt.Errorf("threshold must be at least %d", MinThreshold)
	}
	if len(parts) < int(threshold) {
		return nil, fmt.Errorf("%w: got %d, need %d", ErrNotEnoughParts, len(parts), threshold)
	}
	for i, part := range parts {
		if err := CheckPart(part); err != nil {
			return nil, fmt.Errorf("share %d: %w", i+1, err)
		}
	}
	// The library rejects repeated x-coordinates.
	return vault.Combine(parts)
}

// CheckPart validates the structure of a single part.
func CheckPart(part []byte) error {
	if len(part) != PartSize {
		return fmt.Errorf("share data must be %d bytes, got %d", PartSize, len(part))
	}
	// The secret is the value at x = 0, so such a part would dictate it.
	if part[PartSize-1] == 0 {
		return errors.New("share has a zero x-coordinate")
	}
	return nil
}
