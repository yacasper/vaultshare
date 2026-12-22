package bundle

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
)

const (
	payloadVector = "text-2-of-3/payload.vsb"
	shareVector   = "text-2-of-3/share-1.vss"
)

func parseShareErr(data []byte) error   { _, err := ParseShare(data); return err }
func parsePayloadErr(data []byte) error { _, err := ParsePayload(data); return err }

// edit replaces text that must occur in the file.
func edit(t *testing.T, data []byte, old, replacement string) []byte {
	t.Helper()
	if !bytes.Contains(data, []byte(old)) {
		t.Fatalf("vector does not contain %q", old)
	}
	return bytes.Replace(data, []byte(old), []byte(replacement), 1)
}

func TestParseRejectsMalformedFiles(t *testing.T) {
	share, payload := readVector(t, shareVector), readVector(t, payloadVector)
	const lastByte = `4H"`
	tests := []struct {
		name     string
		old, new string
		want     error
	}{
		{"duplicate field", `"version": 1,`, `"version": 1, "version": 1,`, ErrInvalid},
		{"field name case", `"generation"`, `"Generation"`, ErrInvalid},
		{"unknown field", `"version": 1,`, `"version": 1, "extra": {"a": [1]},`, ErrInvalid},
		{"reserved signature field", `"version": 1,`, `"version": 1, "signature": "x",`, ErrInvalid},
		{"missing field", `"threshold": 2,`, ``, ErrInvalid},
		{"null", `"threshold": 2`, `"threshold": null`, ErrInvalid},
		{"number as string", `"threshold": 2`, `"threshold": "2"`, ErrInvalid},
		{"fraction", `"threshold": 2`, `"threshold": 2.0`, ErrInvalid},
		{"exponent", `"threshold": 2`, `"threshold": 2e0`, ErrInvalid},
		{"negative", `"threshold": 2`, `"threshold": -2`, ErrInvalid},
		{"negative zero", `"generation": 1`, `"generation": -0`, ErrInvalid},
		{"8-bit overflow", `"threshold": 2`, `"threshold": 258`, ErrInvalid},
		{"32-bit overflow", `"generation": 1`, `"generation": 4294967297`, ErrInvalid},
		{"64-bit overflow", `"generation": 1`, `"generation": 18446744073709551617`, ErrInvalid},
		{"string as number", `"vs-pq-1"`, `1`, ErrInvalid},
		{"threshold above total", `"threshold": 2`, `"threshold": 4`, ErrInvalid},
		{"wrong format", `"format": "vaultshare-`, `"format": "other-`, ErrInvalid},
		{"missing format", `"format"`, `"fmt"`, ErrInvalid},
		{"missing version", `"version": 1,`, ``, ErrInvalid},
		{"newer version", `"version": 1,`, `"version": 2, "new_field": 1,`, ErrUnsupported},
		{"unknown profile", `"vs-pq-1"`, `"vs-pq-2"`, ErrUnsupported},
		{"unknown algorithm", `"Shamir-GF256"`, `"Shamir-GF65536"`, ErrUnsupported},
		{"uppercase UUID", `"1794056d`, `"1794056D`, ErrInvalid},
		{"UUID without dashes", `1794056d-5deb-41c2-ad7d-f432ae2eec09`, `1794056d5deb41c2ad7df432ae2eec09`, ErrInvalid},
		{"fractional time", `12:00:00Z`, `12:00:00.5Z`, ErrInvalid},
		{"time offset", `12:00:00Z`, `12:00:00+00:00`, ErrInvalid},
		{"impossible date", `2026-12-22`, `2026-02-30`, ErrInvalid},
		{"time before 1970", `2026-12-22`, `1969-12-22`, ErrInvalid},
		{"text after object", "}\n", "}\nx", ErrInvalid},
		{"second object", "}\n", "}\n{}", ErrInvalid},
		{"trailing comma", "\n}\n", ",\n}\n", ErrInvalid},
		{"invalid UTF-8", `"version": 1,`, "\"version\": 1, \"\xff\": 1,", ErrInvalid},
		{"byte order mark", "{\n", "\ufeff{\n", ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := parseShareErr(edit(t, share, tt.old, tt.new)); !errors.Is(err, tt.want) {
				t.Errorf("share: err = %v", err)
			}
			if err := parsePayloadErr(edit(t, payload, tt.old, tt.new)); !errors.Is(err, tt.want) {
				t.Errorf("payload: err = %v", err)
			}
		})
	}

	shareOnly := []struct{ name, old, new string }{
		{"index zero", `"share_index": 1`, `"share_index": 0`},
		{"index too large", `"share_index": 1`, `"share_index": 4`},
		{"index overflow", `"share_index": 1`, `"share_index": 257`},
		{"Base64 padding", lastByte, `4H="`},
		{"Base64 line break", lastByte, `4\nH"`},
		{"Base64 standard alphabet", `U3s-2a`, `U3s+2a`},
		{"short data", `"IXiy`, `"`},
		{"long data", `"IXiy`, `"AAAAIXiy`},
		{"data is a number", `"IXiyU3s-2aPX2qW3ijKskiOD7KDtQvumesADctEcYy4H"`, `1`},
	}
	for _, tt := range shareOnly {
		t.Run(tt.name, func(t *testing.T) {
			if err := parseShareErr(edit(t, share, tt.old, tt.new)); !errors.Is(err, ErrInvalid) {
				t.Errorf("err = %v", err)
			}
		})
	}

	payloadOnly := []struct {
		name, old, new string
		want           error
	}{
		{"digests not an array", `"share_digests": [`, `"share_digests": "x", "ignored": [`, ErrInvalid},
		{"digests are a string", `"hash": "SHA-384",`, `"hash": "SHA-384", "share_digests": "x",`, ErrInvalid},
		{"digest is a number", `"share_digests": [`, `"share_digests": [1,`, ErrInvalid},
		{"digest is null", `"share_digests": [`, `"share_digests": [null,`, ErrInvalid},
		{"digest is nested", `"share_digests": [`, `"share_digests": [["x"],`, ErrInvalid},
		{"short digest", `"share_digests": [`, `"share_digests": ["AAAA",`, ErrInvalid},
		{"one digest too many", `"share_digests": [`, `"share_digests": ["` + strings.Repeat("A", 64) + `",`, ErrInvalid},
		{"huge digest array", `"share_digests": [`, `"share_digests": [` + strings.Repeat(`"`+strings.Repeat("A", 64)+`",`, 300), ErrInvalid},
		{"unknown hash", `"SHA-384"`, `"SHA-256"`, ErrUnsupported},
		{"unknown cipher", `"AES-256-GCM"`, `"AES-128-GCM"`, ErrUnsupported},
		{"short nonce", `"nonce": "`, `"nonce": "AAAA`, ErrInvalid},
		{"ciphertext size", `"ciphertext": "`, `"ciphertext": "AAAA`, ErrInvalid},
	}
	for _, tt := range payloadOnly {
		t.Run(tt.name, func(t *testing.T) {
			if err := parsePayloadErr(edit(t, payload, tt.old, tt.new)); !errors.Is(err, tt.want) {
				t.Errorf("err = %v", err)
			}
		})
	}

	for _, data := range []string{"", " ", "null", "[]", `"x"`, "1", "{", "{}", strings.Repeat("[", 4000)} {
		if err := parseShareErr([]byte(data)); !errors.Is(err, ErrInvalid) {
			t.Errorf("share %.10q: err = %v", data, err)
		}
		if err := parsePayloadErr([]byte(data)); !errors.Is(err, ErrInvalid) {
			t.Errorf("payload %.10q: err = %v", data, err)
		}
	}
}

// Swapping the two file types is an easy mistake, so the error must be clear.
func TestParseRejectsTheOtherFileType(t *testing.T) {
	if err := parseShareErr(readVector(t, payloadVector)); err == nil || !strings.Contains(err.Error(), "not a vaultshare-share") {
		t.Errorf("err = %v", err)
	}
	if err := parsePayloadErr(readVector(t, shareVector)); err == nil || !strings.Contains(err.Error(), "not a vaultshare-payload") {
		t.Errorf("err = %v", err)
	}
}

func TestParseIgnoresFieldOrderAndWhitespace(t *testing.T) {
	want, err := ParseShare(readVector(t, shareVector))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseShare([]byte("\t{ \"share_data\":\"IXiyU3s-2aPX2qW3ijKskiOD7KDtQvumesADctEcYy4H\"," +
		`"secret_sharing":"Shamir-GF256","threshold":2,"total_shares":3,"share_index":1,` +
		`"created_at":"2026-12-22T12:00:00Z","generation":1,"bundle_id":"1794056d-5deb-41c2-ad7d-f432ae2eec09",` +
		`"crypto_profile":"vs-pq-1","version":1,"format":"vaultshare-share"}` + "\r\n"))
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("ParseShare() = %+v, %v", got, err)
	}
}

// Parser errors may be logged or pasted into bug reports.
func TestErrorsDoNotRevealShareData(t *testing.T) {
	const secret = "IXiyU3s-2aPX2qW3ijKskiOD7KDtQvumesADctEcYy4H"
	data := edit(t, readVector(t, shareVector), secret, secret+"!")
	if err := parseShareErr(data); err == nil || strings.Contains(err.Error(), "IXiy") {
		t.Errorf("err = %v", err)
	}
}

func TestFileSizeLimits(t *testing.T) {
	pad := func(data []byte, size int) []byte {
		return append(bytes.Clone(data), bytes.Repeat([]byte(" "), size-len(data))...)
	}
	share, payload := readVector(t, shareVector), readVector(t, payloadVector)
	for name, tt := range map[string]struct {
		err     error
		wantErr bool
	}{
		"share at limit":     {parseShareErr(pad(share, MaxShareFileSize)), false},
		"share over limit":   {parseShareErr(pad(share, MaxShareFileSize+1)), true},
		"payload at limit":   {parsePayloadErr(pad(payload, MaxPayloadFileSize)), false},
		"payload over limit": {parsePayloadErr(pad(payload, MaxPayloadFileSize+1)), true},
	} {
		if (tt.err != nil) != tt.wantErr {
			t.Errorf("%s: err = %v", name, tt.err)
		}
	}
}

// The largest secret with the largest number of Shares must fit the limits.
func TestLargestBundleFitsInFiles(t *testing.T) {
	payload, shares := create(t, bytes.Repeat([]byte("x"), MaxSecretSize), 255)
	data, err := payload.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePayload(data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Ciphertext, payload.Ciphertext) || !bytes.Equal(got.AAD(), payload.AAD()) {
		t.Error("round trip changed the payload")
	}
	data, err = shares[254].Encode()
	if err != nil {
		t.Fatal(err)
	}
	share, err := ParseShare(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.CheckShare(share); err != nil {
		t.Error(err)
	}
}

func TestEncodeRejectsInvalidValues(t *testing.T) {
	if data, err := (Share{}).Encode(); !errors.Is(err, ErrInvalid) || data != nil {
		t.Errorf("share: %q, %v", data, err)
	}
	if data, err := (Payload{}).Encode(); !errors.Is(err, ErrInvalid) || data != nil {
		t.Errorf("payload: %q, %v", data, err)
	}
}

func FuzzParseShare(f *testing.F) {
	f.Add([]byte(`{"format":"vaultshare-share","version":1,"crypto_profile":"vs-pq-1",` +
		`"bundle_id":"1794056d-5deb-41c2-ad7d-f432ae2eec09","generation":1,"created_at":"2026-12-22T12:00:00Z",` +
		`"share_index":1,"total_shares":3,"threshold":2,"secret_sharing":"Shamir-GF256",` +
		`"share_data":"IXiyU3s-2aPX2qW3ijKskiOD7KDtQvumesADctEcYy4H"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		share, err := ParseShare(data)
		if err != nil {
			return
		}
		encoded, err := share.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if again, err := ParseShare(encoded); err != nil || !reflect.DeepEqual(again, share) {
			t.Errorf("round trip: %+v, %v", again, err)
		}
	})
}

func FuzzParsePayload(f *testing.F) {
	f.Add([]byte(`{"format":"vaultshare-payload","version":1,"crypto_profile":"vs-pq-1",` +
		`"bundle_id":"1794056d-5deb-41c2-ad7d-f432ae2eec09","generation":1,"created_at":"2026-12-22T12:00:00Z",` +
		`"total_shares":2,"threshold":2,"payload_cipher":"AES-256-GCM","secret_sharing":"Shamir-GF256",` +
		`"hash":"SHA-384","share_digests":["` + strings.Repeat("A", 64) + `","` + strings.Repeat("B", 64) + `"],` +
		`"nonce":"AAAAAAAAAAAAAAAA","ciphertext":"` + strings.Repeat("A", 1386) + `A"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		payload, err := ParsePayload(data)
		if err != nil {
			return
		}
		encoded, err := payload.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if again, err := ParsePayload(encoded); err != nil || !reflect.DeepEqual(again, payload) {
			t.Errorf("round trip: %+v, %v", again, err)
		}
	})
}
