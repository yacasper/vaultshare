// Package crypto provides the symmetric encryption used by VaultShare. It only
// combines primitives from the Go standard library.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"runtime"
)

// Sizes in bytes, fixed by the vs-pq-1 profile.
const (
	KeySize   = 32
	NonceSize = 12
	TagSize   = 16
)

// ErrAuthentication means that the key is wrong or the data was altered. The
// two cases cannot be told apart.
var ErrAuthentication = errors.New("authentication failed: wrong key or altered data")

// NewKey returns a random data encryption key. A key must be used for exactly
// one Seal call.
func NewKey() []byte {
	key := make([]byte, KeySize)
	// Read never returns an error: it crashes the program if the operating
	// system cannot provide randomness.
	_, _ = rand.Read(key)
	return key
}

// Seal encrypts plaintext with AES-256-GCM and authenticates it with aad. The
// nonce is always generated here, so callers cannot reuse one.
func Seal(key, plaintext, aad []byte) (nonce, ciphertext []byte, err error) {
	block, err := newBlock(key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, nil, err
	}
	sealed := aead.Seal(nil, nil, plaintext, aad) //nolint:gosec // This AEAD generates the nonce itself.
	return sealed[:NonceSize:NonceSize], sealed[NonceSize:], nil
}

// Open decrypts and authenticates ciphertext. It returns no data on failure.
func Open(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	block, err := newBlock(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("nonce must be %d bytes, got %d", NonceSize, len(nonce))
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrAuthentication
	}
	return plaintext, nil
}

func newBlock(key []byte) (cipher.Block, error) {
	// aes.NewCipher would silently accept shorter keys for AES-128 and AES-192.
	if len(key) != KeySize {
		return nil, fmt.Errorf("key must be %d bytes, got %d", KeySize, len(key))
	}
	return aes.NewCipher(key)
}

// Wipe overwrites b with zeros. This is best effort: the runtime or the
// operating system may hold other copies.
func Wipe(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}
