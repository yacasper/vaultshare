package bundle

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/yacasper/vaultshare/internal/crypto"
	"github.com/yacasper/vaultshare/internal/shamir"
)

const vectorDir = "../../tests/testdata/v1"

func readVector(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(vectorDir, path))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

type hexBytes []byte

func (b *hexBytes) UnmarshalText(text []byte) (err error) {
	*b, err = hex.DecodeString(string(text))
	return err
}

// The vectors were produced by an independent Python implementation. They must
// pass forever: a failure means that existing bundles can no longer be opened.
func TestVectors(t *testing.T) {
	for _, name := range []string{"text-2-of-3", "file-3-of-5", "named-file-2-of-2"} {
		t.Run(name, func(t *testing.T) {
			var want struct {
				Kind        Kind     `json:"kind"`
				Name        string   `json:"name"`
				Secret      hexBytes `json:"secret_hex"`
				Key         hexBytes `json:"key_hex"`
				AAD         hexBytes `json:"aad_hex"`
				FrameSHA384 hexBytes `json:"frame_sha384"`
			}
			if err := json.Unmarshal(readVector(t, name+"/expected.json"), &want); err != nil {
				t.Fatal(err)
			}

			data := readVector(t, name+"/payload.vsb")
			payload, err := ParsePayload(data)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := payload.Encode(); err != nil || !bytes.Equal(got, data) {
				t.Errorf("Payload.Encode differs from the vector: %v", err)
			}
			if got := payload.AAD(); !bytes.Equal(got, want.AAD) {
				t.Errorf("AAD = %x\nwant  %x", got, want.AAD)
			}

			var parts [][]byte
			for i := range payload.TotalShares {
				data := readVector(t, fmt.Sprintf("%s/share-%d.vss", name, i+1))
				share, err := ParseShare(data)
				if err != nil {
					t.Fatal(err)
				}
				if got, err := share.Encode(); err != nil || !bytes.Equal(got, data) {
					t.Errorf("Share.Encode differs from the vector: %v", err)
				}
				if err := payload.CheckShare(share); err != nil {
					t.Error(err)
				}
				parts = append(parts, share.Data)
			}

			k := int(payload.Threshold)
			for start := range len(parts) - k + 1 {
				key, err := shamir.Combine(parts[start:start+k], payload.Threshold)
				if err != nil || !bytes.Equal(key, want.Key) {
					t.Errorf("shares from %d: key = %x, %v", start+1, key, err)
				}
			}

			frame, err := crypto.Open(want.Key, payload.Nonce, payload.Ciphertext, payload.AAD())
			if err != nil {
				t.Fatal(err)
			}
			if sum := sha512.Sum384(frame); !bytes.Equal(sum[:], want.FrameSHA384) {
				t.Errorf("frame digest = %x", sum)
			}
			got, err := DecodeFrame(frame)
			if err != nil || got.Kind != want.Kind || got.Name != want.Name || !bytes.Equal(got.Data, want.Secret) {
				t.Errorf("content = %+v, err = %v", got, err)
			}
			encoded, err := EncodeFrame(Content{want.Kind, want.Name, want.Secret})
			if err != nil || !bytes.Equal(encoded, frame) {
				t.Errorf("EncodeFrame differs from the vector: %v", err)
			}
		})
	}
}

// FIPS 180-4 example, published by NIST.
func TestSHA384OfficialVector(t *testing.T) {
	const want = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed" +
		"8086072ba1e7cc2358baeca134c825a7"
	if got := sha512.Sum384([]byte("abc")); hex.EncodeToString(got[:]) != want {
		t.Errorf("SHA-384(abc) = %x", got)
	}
}
