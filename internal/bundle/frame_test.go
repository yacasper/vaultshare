package bundle

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestFrameSizes(t *testing.T) {
	for _, tt := range []struct{ secret, frame int }{
		{1, 1024}, {1015, 1024}, {1016, 2048}, {2039, 2048}, {2040, 3072}, {MaxSecretSize, maxFrameSize},
	} {
		secret := bytes.Repeat([]byte{0xFF}, tt.secret)
		frame, err := EncodeFrame(KindFile, secret)
		if err != nil {
			t.Fatal(err)
		}
		if len(frame) != tt.frame {
			t.Errorf("secret of %d bytes: frame is %d bytes, want %d", tt.secret, len(frame), tt.frame)
		}
		kind, got, err := DecodeFrame(frame)
		if err != nil || kind != KindFile || !bytes.Equal(got, secret) {
			t.Errorf("secret of %d bytes: kind %d, %d bytes, %v", tt.secret, kind, len(got), err)
		}
	}
	if maxFrameSize != 104_858_624 {
		t.Errorf("maxFrameSize = %d", maxFrameSize)
	}
}

func TestEncodeFrameRejectsInvalidSecrets(t *testing.T) {
	for name, tt := range map[string]struct {
		kind   Kind
		secret []byte
	}{
		"empty":        {KindText, nil},
		"too large":    {KindFile, make([]byte, MaxSecretSize+1)},
		"kind zero":    {0, []byte("x")},
		"unknown kind": {3, []byte("x")},
		"invalid text": {KindText, []byte{0xFF}},
	} {
		if frame, err := EncodeFrame(tt.kind, tt.secret); !errors.Is(err, ErrInvalid) || frame != nil {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestDecodeFrameRejectsInvalidFrames(t *testing.T) {
	setLength := func(f []byte, n uint64) []byte {
		binary.BigEndian.PutUint64(f[1:], n)
		return f
	}
	for name, change := range map[string]func([]byte) []byte{
		"empty":             func([]byte) []byte { return nil },
		"truncated":         func(f []byte) []byte { return f[:1023] },
		"too large":         func([]byte) []byte { return make([]byte, maxFrameSize+frameBlock) },
		"kind":              func(f []byte) []byte { f[0] = 9; return f },
		"zero length":       func([]byte) []byte { return setLength(make([]byte, 1024), 0) },
		"length too long":   func(f []byte) []byte { return setLength(f, 1016) },
		"length overflow":   func(f []byte) []byte { return setLength(f, 1<<64-1) },
		"padding not zero":  func(f []byte) []byte { f[1023] = 1; return f },
		"length too short":  func(f []byte) []byte { return setLength(f, 5) },
		"excessive padding": func(f []byte) []byte { return append(f, make([]byte, 1024)...) },
		"invalid text":      func(f []byte) []byte { f[frameHeader] = 0xFF; return f },
	} {
		frame, err := EncodeFrame(KindText, []byte("secret"))
		if err != nil {
			t.Fatal(err)
		}
		if _, secret, err := DecodeFrame(change(frame)); !errors.Is(err, ErrInvalid) || secret != nil {
			t.Errorf("%s: secret = %q, err = %v", name, secret, err)
		}
	}
}

// Appending to a decoded secret must not write into the frame.
func TestDecodedSecretHasNoSpareCapacity(t *testing.T) {
	frame, err := EncodeFrame(KindText, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	_, secret, err := DecodeFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	if cap(secret) != len(secret) {
		t.Errorf("capacity %d, length %d", cap(secret), len(secret))
	}
}

// Every accepted frame must be the only encoding of its content.
func FuzzDecodeFrame(f *testing.F) {
	for _, size := range []int{1, 1015, 1016} {
		frame, err := EncodeFrame(KindText, bytes.Repeat([]byte("a"), size))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(frame)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, frame []byte) {
		kind, secret, err := DecodeFrame(frame)
		if err != nil {
			return
		}
		again, err := EncodeFrame(kind, secret)
		if err != nil || !bytes.Equal(again, frame) {
			t.Errorf("frame is not canonical: %v", err)
		}
	})
}
