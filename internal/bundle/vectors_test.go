package bundle

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
	"uuid"

	"github.com/yacasper/vaultshare/internal/crypto"
	"github.com/yacasper/vaultshare/internal/shamir"
)

const vectorDir = "../../tests/testdata/v1"

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(vectorDir, path))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
}

type b64 []byte

func (b *b64) UnmarshalText(text []byte) (err error) {
	*b, err = base64.RawURLEncoding.Strict().DecodeString(string(text))
	return err
}

type hexBytes []byte

func (b *hexBytes) UnmarshalText(text []byte) (err error) {
	*b, err = hex.DecodeString(string(text))
	return err
}

type metaJSON struct {
	BundleID    uuid.UUID `json:"bundle_id"`
	Generation  uint32    `json:"generation"`
	CreatedAt   time.Time `json:"created_at"`
	TotalShares uint8     `json:"total_shares"`
	Threshold   uint8     `json:"threshold"`
}

// The vectors were produced by an independent Python implementation. They must
// pass forever: a failure means that existing bundles can no longer be opened.
func TestVectors(t *testing.T) {
	for _, name := range []string{"text-2-of-3", "file-3-of-5"} {
		t.Run(name, func(t *testing.T) {
			var want struct {
				Kind        Kind     `json:"kind"`
				Secret      hexBytes `json:"secret_hex"`
				Key         hexBytes `json:"key_hex"`
				AAD         hexBytes `json:"aad_hex"`
				FrameSHA384 hexBytes `json:"frame_sha384"`
			}
			readJSON(t, name+"/expected.json", &want)

			var pj struct {
				metaJSON
				ShareDigests []b64 `json:"share_digests"`
				Nonce        b64   `json:"nonce"`
				Ciphertext   b64   `json:"ciphertext"`
			}
			readJSON(t, name+"/payload.vsb", &pj)
			payload := Payload{Meta: Meta(pj.metaJSON), Nonce: pj.Nonce, Ciphertext: pj.Ciphertext}
			for _, digest := range pj.ShareDigests {
				payload.ShareDigests = append(payload.ShareDigests, Digest(digest))
			}
			if err := payload.Validate(); err != nil {
				t.Fatal(err)
			}
			if got := payload.AAD(); !bytes.Equal(got, want.AAD) {
				t.Errorf("AAD = %x\nwant  %x", got, want.AAD)
			}

			var parts [][]byte
			for i := range payload.TotalShares {
				var sj struct {
					metaJSON
					Index uint8 `json:"share_index"`
					Data  b64   `json:"share_data"`
				}
				readJSON(t, fmt.Sprintf("%s/share-%d.vss", name, i+1), &sj)
				share := Share{Meta: Meta(sj.metaJSON), Index: sj.Index, Data: sj.Data}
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
			kind, secret, err := DecodeFrame(frame)
			if err != nil || kind != want.Kind || !bytes.Equal(secret, want.Secret) {
				t.Errorf("kind = %d, secret = %x, err = %v", kind, secret, err)
			}
			encoded, err := EncodeFrame(want.Kind, want.Secret)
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
