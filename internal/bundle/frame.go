package bundle

import (
	"encoding/binary"
	"fmt"
	"unicode/utf8"
)

// Kind tells how the recovered secret should be presented.
type Kind byte

// Kinds of secrets.
const (
	KindText Kind = 1
	KindFile Kind = 2
)

const (
	// MaxSecretSize is the largest secret that can be encrypted: 100 MiB.
	// Everything is held in memory, several times over.
	MaxSecretSize = 100 << 20

	frameHeader  = 1 + 8
	frameBlock   = 1024
	maxFrameSize = (frameHeader + MaxSecretSize + frameBlock - 1) / frameBlock * frameBlock
)

// EncodeFrame wraps a secret for encryption. Padding hides the exact length, so
// all passwords of ordinary length look the same.
func EncodeFrame(kind Kind, secret []byte) ([]byte, error) {
	if err := checkSecret(kind, secret); err != nil {
		return nil, err
	}
	size := (frameHeader + len(secret) + frameBlock - 1) / frameBlock * frameBlock
	frame := make([]byte, size)
	frame[0] = byte(kind)
	binary.BigEndian.PutUint64(frame[1:], uint64(len(secret)))
	copy(frame[frameHeader:], secret)
	return frame, nil
}

// DecodeFrame unwraps a decrypted frame. The returned secret shares memory with
// the frame, so wiping the frame wipes both.
func DecodeFrame(frame []byte) (Kind, []byte, error) {
	if len(frame) < frameBlock || len(frame) > maxFrameSize || len(frame)%frameBlock != 0 {
		return 0, nil, fmt.Errorf("%w: frame is %d bytes", ErrInvalid, len(frame))
	}
	kind, size := Kind(frame[0]), binary.BigEndian.Uint64(frame[1:])
	padded := uint64(len(frame) - frameHeader) //nolint:gosec // The frame is at least one block long.
	if size > padded || padded-size >= frameBlock {
		return 0, nil, fmt.Errorf("%w: secret length does not fit the frame", ErrInvalid)
	}
	secret, padding := frame[frameHeader:frameHeader+size:frameHeader+size], frame[frameHeader+size:]
	for _, b := range padding {
		if b != 0 {
			return 0, nil, fmt.Errorf("%w: padding is not zero", ErrInvalid)
		}
	}
	if err := checkSecret(kind, secret); err != nil {
		return 0, nil, err
	}
	return kind, secret, nil
}

func checkSecret(kind Kind, secret []byte) error {
	switch {
	case kind != KindText && kind != KindFile:
		return fmt.Errorf("%w: unknown secret kind %d", ErrInvalid, kind)
	case len(secret) == 0:
		return fmt.Errorf("%w: secret is empty", ErrInvalid)
	case len(secret) > MaxSecretSize:
		return fmt.Errorf("%w: secret is larger than %d bytes", ErrInvalid, MaxSecretSize)
	case kind == KindText && !utf8.Valid(secret):
		return fmt.Errorf("%w: text is not valid UTF-8", ErrInvalid)
	}
	return nil
}
