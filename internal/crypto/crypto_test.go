package crypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Test case 16 from "The Galois/Counter Mode of Operation (GCM)" by McGrew and
// Viega, the submission to NIST.
func TestOpenOfficialVector(t *testing.T) {
	key := unhex(t, "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
	nonce := unhex(t, "cafebabefacedbaddecaf888")
	aad := unhex(t, "feedfacedeadbeeffeedfacedeadbeefabaddad2")
	want := unhex(t, "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"+
		"1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
	ciphertext := unhex(t, "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"+
		"8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"+
		"76fc6ece0f4e1768cddf8853bb2d551b")

	got, err := Open(key, nonce, ciphertext, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("Open() = %x, want %x", got, want)
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	for _, size := range []int{0, 1, 15, 16, 17, 1024, 100_000} {
		key, plaintext, aad := NewKey(), bytes.Repeat([]byte{0xA5}, size), []byte("aad")
		nonce, ciphertext, err := Seal(key, plaintext, aad)
		if err != nil {
			t.Fatal(err)
		}
		if len(nonce) != NonceSize || len(ciphertext) != size+TagSize {
			t.Errorf("size %d: nonce %d bytes, ciphertext %d bytes", size, len(nonce), len(ciphertext))
		}
		got, err := Open(key, nonce, ciphertext, aad)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Errorf("size %d: round trip changed the data", size)
		}
	}
}

func TestOpenDetectsEveryChangedByte(t *testing.T) {
	key, aad := NewKey(), []byte("metadata")
	nonce, ciphertext, err := Seal(key, []byte("a secret"), aad)
	if err != nil {
		t.Fatal(err)
	}
	for name, field := range map[string][]byte{"key": key, "nonce": nonce, "ciphertext": ciphertext, "aad": aad} {
		for i := range field {
			field[i] ^= 1
			got, err := Open(key, nonce, ciphertext, aad)
			if !errors.Is(err, ErrAuthentication) || got != nil {
				t.Errorf("%s byte %d: got %q, %v", name, i, got, err)
			}
			field[i] ^= 1
		}
	}
	if _, err := Open(key, nonce, ciphertext, aad); err != nil {
		t.Errorf("restored data must open: %v", err)
	}
}

func TestOpenRejectsTruncatedCiphertext(t *testing.T) {
	key := NewKey()
	nonce, ciphertext, err := Seal(key, []byte("secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for n := range len(ciphertext) {
		if _, err := Open(key, nonce, ciphertext[:n], nil); !errors.Is(err, ErrAuthentication) {
			t.Errorf("length %d: err = %v", n, err)
		}
	}
}

func TestInvalidSizes(t *testing.T) {
	for _, size := range []int{0, 16, 24, 31, 33} {
		if _, _, err := Seal(make([]byte, size), nil, nil); err == nil {
			t.Errorf("Seal accepted a %d-byte key", size)
		}
		if _, err := Open(make([]byte, size), make([]byte, NonceSize), make([]byte, TagSize), nil); err == nil {
			t.Errorf("Open accepted a %d-byte key", size)
		}
	}
	for _, size := range []int{0, 11, 13} {
		if _, err := Open(NewKey(), make([]byte, size), make([]byte, TagSize), nil); err == nil {
			t.Errorf("Open accepted a %d-byte nonce", size)
		}
	}
}

func TestKeysAndNoncesAreFresh(t *testing.T) {
	seen := map[string]bool{}
	key := NewKey()
	for range 1000 {
		nonce, _, err := Seal(key, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range [][]byte{NewKey(), nonce} {
			if seen[string(value)] {
				t.Fatalf("repeated value %x", value)
			}
			seen[string(value)] = true
		}
	}
}

func TestWipe(t *testing.T) {
	b := []byte("secret")
	Wipe(b)
	if !bytes.Equal(b, make([]byte, 6)) {
		t.Errorf("Wipe left %q", b)
	}
	Wipe(nil)
}
