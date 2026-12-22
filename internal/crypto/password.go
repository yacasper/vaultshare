package crypto

import (
	"bytes"
	"crypto/rand"
	"errors"
)

// RandomString returns length characters drawn uniformly from all sets
// together, with at least one from each set. Sets must hold distinct ASCII
// characters.
func RandomString(length int, sets ...string) ([]byte, error) {
	var alphabet []byte
	for _, set := range sets {
		if set == "" {
			return nil, errors.New("character set is empty")
		}
		alphabet = append(alphabet, set...)
	}
	if len(alphabet) == 0 || len(alphabet) > 256 || length < len(sets) {
		return nil, errors.New("invalid length or character sets")
	}
	// Redrawing the whole string keeps all acceptable strings equally likely.
	result := make([]byte, length)
	for {
		fill(result, alphabet)
		complete := true
		for _, set := range sets {
			complete = complete && bytes.ContainsAny(result, set)
		}
		if complete {
			return result, nil
		}
	}
}

// fill draws every byte of dst uniformly from alphabet.
func fill(dst, alphabet []byte) {
	// Rejecting the incomplete last range avoids modulo bias.
	limit := 256 - 256%len(alphabet)
	var random [64]byte
	defer Wipe(random[:])
	for i := 0; i < len(dst); {
		_, _ = rand.Read(random[:]) // Never fails; see NewKey.
		for _, b := range random {
			if int(b) < limit && i < len(dst) {
				dst[i] = alphabet[int(b)%len(alphabet)]
				i++
			}
		}
	}
}
