package bundle

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Kind tells how the recovered secret should be presented.
type Kind byte

// Kinds of secrets.
const (
	KindText Kind = 1
	KindFile Kind = 2

	kindNamedFile Kind = 3 // Only in frames: a file whose content starts with its name.
)

// Content is a secret and what is needed to present it after recovery.
type Content struct {
	Kind Kind
	Name string // File name without a folder; optional, and only for files.
	Data []byte
}

const (
	// MaxSecretSize is the largest secret that can be encrypted: 100 MiB.
	// Everything is held in memory, several times over.
	MaxSecretSize = 100 << 20

	// MaxNameSize is the longest file name in bytes.
	MaxNameSize = 1024

	frameHeader  = 1 + 8
	nameHeader   = 2
	frameBlock   = 1024
	maxFrameSize = (frameHeader + nameHeader + MaxNameSize + MaxSecretSize + frameBlock - 1) / frameBlock * frameBlock
)

// EncodeFrame wraps a secret for encryption. Padding hides the exact length, so
// all passwords of ordinary length look the same.
func EncodeFrame(c Content) ([]byte, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	kind, length := c.Kind, len(c.Data)
	if c.Name != "" {
		kind, length = kindNamedFile, nameHeader+len(c.Name)+len(c.Data)
	}
	size := (frameHeader + length + frameBlock - 1) / frameBlock * frameBlock
	frame := make([]byte, size)
	frame[0] = byte(kind)
	binary.BigEndian.PutUint64(frame[1:], uint64(length))
	rest := frame[frameHeader:]
	if c.Name != "" {
		binary.BigEndian.PutUint16(rest, uint16(len(c.Name))) //nolint:gosec // At most MaxNameSize.
		rest = rest[nameHeader+copy(rest[nameHeader:], c.Name):]
	}
	copy(rest, c.Data)
	return frame, nil
}

// DecodeFrame unwraps a decrypted frame. The returned data shares memory with
// the frame, so wiping the frame wipes both.
func DecodeFrame(frame []byte) (Content, error) {
	if len(frame) < frameBlock || len(frame) > maxFrameSize || len(frame)%frameBlock != 0 {
		return Content{}, fmt.Errorf("%w: frame is %d bytes", ErrInvalid, len(frame))
	}
	size := binary.BigEndian.Uint64(frame[1:])
	padded := uint64(len(frame) - frameHeader) //nolint:gosec // The frame is at least one block long.
	if size > padded || padded-size >= frameBlock {
		return Content{}, fmt.Errorf("%w: secret length does not fit the frame", ErrInvalid)
	}
	data, padding := frame[frameHeader:frameHeader+size:frameHeader+size], frame[frameHeader+size:]
	for _, b := range padding {
		if b != 0 {
			return Content{}, fmt.Errorf("%w: padding is not zero", ErrInvalid)
		}
	}
	c := Content{Kind: Kind(frame[0]), Data: data}
	if c.Kind == kindNamedFile {
		if len(data) < nameHeader {
			return Content{}, fmt.Errorf("%w: file name is missing", ErrInvalid)
		}
		end := nameHeader + int(binary.BigEndian.Uint16(data))
		if end == nameHeader || end > len(data) {
			return Content{}, fmt.Errorf("%w: file name length does not fit the content", ErrInvalid)
		}
		c = Content{Kind: KindFile, Name: string(data[nameHeader:end]), Data: data[end:]}
	}
	if err := c.validate(); err != nil {
		return Content{}, err
	}
	return c, nil
}

func (c Content) validate() error {
	switch {
	case c.Kind != KindText && c.Kind != KindFile:
		return fmt.Errorf("%w: unknown secret kind %d", ErrInvalid, c.Kind)
	case len(c.Data) == 0:
		return fmt.Errorf("%w: secret is empty", ErrInvalid)
	case len(c.Data) > MaxSecretSize:
		return fmt.Errorf("%w: secret is larger than %d bytes", ErrInvalid, MaxSecretSize)
	case c.Kind == KindText && !utf8.Valid(c.Data):
		return fmt.Errorf("%w: text is not valid UTF-8", ErrInvalid)
	case c.Kind == KindText && c.Name != "":
		return fmt.Errorf("%w: text cannot have a file name", ErrInvalid)
	case len(c.Name) > MaxNameSize || !utf8.ValidString(c.Name) || strings.ContainsAny(c.Name, `/\`) ||
		strings.ContainsFunc(c.Name, unicode.IsControl):
		return fmt.Errorf("%w: file name is not allowed", ErrInvalid)
	}
	return nil
}
