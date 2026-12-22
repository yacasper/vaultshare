package bundle

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

func TestFrameSizes(t *testing.T) {
	for _, tt := range []struct{ secret, frame int }{
		{1, 1024}, {1015, 1024}, {1016, 2048}, {2039, 2048}, {2040, 3072}, {MaxSecretSize, 104_858_624},
	} {
		secret := bytes.Repeat([]byte{0xFF}, tt.secret)
		frame, err := EncodeFrame(Content{Kind: KindFile, Data: secret})
		if err != nil {
			t.Fatal(err)
		}
		if len(frame) != tt.frame {
			t.Errorf("secret of %d bytes: frame is %d bytes, want %d", tt.secret, len(frame), tt.frame)
		}
		got, err := DecodeFrame(frame)
		if err != nil || got.Kind != KindFile || got.Name != "" || !bytes.Equal(got.Data, secret) {
			t.Errorf("secret of %d bytes: kind %d, %d bytes, %v", tt.secret, got.Kind, len(got.Data), err)
		}
	}
	largest, err := EncodeFrame(Content{KindFile, strings.Repeat("n", MaxNameSize), make([]byte, MaxSecretSize)})
	if err != nil || len(largest) != maxFrameSize || maxFrameSize != 104_859_648 {
		t.Errorf("largest frame is %d bytes, maxFrameSize = %d, %v", len(largest), maxFrameSize, err)
	}
}

func TestNamedFiles(t *testing.T) {
	for _, want := range []Content{
		{KindFile, "keys.kdbx", []byte("x")},
		{KindFile, "\u043a\u043b\u044e\u0447 \u2713", make([]byte, 5000)},
		{KindFile, strings.Repeat("n", MaxNameSize), []byte{0}},
	} {
		frame, err := EncodeFrame(want)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeFrame(frame)
		if err != nil || got.Kind != want.Kind || got.Name != want.Name || !bytes.Equal(got.Data, want.Data) {
			t.Errorf("%q: got %q, %v", want.Name, got.Name, err)
		}
	}
	for name, bad := range map[string]Content{
		"text": {KindText, "a", []byte("x")}, "slash": {KindFile, "../a", []byte("x")}, "backslash": {KindFile, `a\b`, []byte("x")},
		"control": {KindFile, "a\x1b", []byte("x")}, "not UTF-8": {KindFile, "\xff", []byte("x")},
		"too long": {KindFile, strings.Repeat("n", MaxNameSize+1), []byte("x")}, "no data": {KindFile, "a", nil},
	} {
		if frame, err := EncodeFrame(bad); !errors.Is(err, ErrInvalid) || frame != nil {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	for name, content := range map[string]string{
		"no length": "\x00", "empty name": "\x00\x00data", "name too long": "\x00\x05abcd",
		"no data": "\x00\x04abcd", "slash": "\x00\x02/aX", "not UTF-8": "\x00\x01\xffX",
	} {
		frame := make([]byte, frameBlock)
		frame[0] = byte(kindNamedFile)
		binary.BigEndian.PutUint64(frame[1:], uint64(len(content)))
		copy(frame[frameHeader:], content)
		if got, err := DecodeFrame(frame); !errors.Is(err, ErrInvalid) || got.Data != nil {
			t.Errorf("%s: %q, %v", name, got, err)
		}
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
		if frame, err := EncodeFrame(Content{Kind: tt.kind, Data: tt.secret}); !errors.Is(err, ErrInvalid) || frame != nil {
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
		frame, err := EncodeFrame(Content{Kind: KindText, Data: []byte("secret")})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := DecodeFrame(change(frame)); !errors.Is(err, ErrInvalid) || got.Data != nil {
			t.Errorf("%s: secret = %q, err = %v", name, got.Data, err)
		}
	}
}

// Appending to a decoded secret must not write into the frame.
func TestDecodedSecretHasNoSpareCapacity(t *testing.T) {
	frame, err := EncodeFrame(Content{Kind: KindText, Data: []byte("secret")})
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	secret := got.Data
	if cap(secret) != len(secret) {
		t.Errorf("capacity %d, length %d", cap(secret), len(secret))
	}
}

// Every accepted frame must be the only encoding of its content.
func FuzzDecodeFrame(f *testing.F) {
	for _, size := range []int{1, 1015, 1016} {
		frame, err := EncodeFrame(Content{Kind: KindText, Data: bytes.Repeat([]byte("a"), size)})
		if err != nil {
			f.Fatal(err)
		}
		f.Add(frame)
	}
	named, err := EncodeFrame(Content{KindFile, "a.txt", []byte("data")})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(named)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, frame []byte) {
		content, err := DecodeFrame(frame)
		if err != nil {
			return
		}
		again, err := EncodeFrame(content)
		if err != nil || !bytes.Equal(again, frame) {
			t.Errorf("frame is not canonical: %v", err)
		}
	})
}
