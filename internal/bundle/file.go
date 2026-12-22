package bundle

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
	"uuid"

	"github.com/yacasper/vaultshare/internal/crypto"
	"github.com/yacasper/vaultshare/internal/shamir"
)

// Size limits for files.
const (
	MaxPayloadFileSize = 160 << 20
	MaxShareFileSize   = 4 << 10
)

const (
	payloadFormat = "vaultshare-payload"
	shareFormat   = "vaultshare-share"

	timeLayout = "2006-01-02T15:04:05Z"
)

// ErrUnsupported means that the file uses another format version or algorithm,
// probably because a newer version of VaultShare created it.
var ErrUnsupported = errors.New("unsupported format")

type payloadFile struct {
	Format        string   `json:"format"`
	Version       int      `json:"version"`
	Profile       string   `json:"crypto_profile"`
	BundleID      string   `json:"bundle_id"`
	Generation    uint32   `json:"generation"`
	CreatedAt     string   `json:"created_at"`
	TotalShares   uint8    `json:"total_shares"`
	Threshold     uint8    `json:"threshold"`
	PayloadCipher string   `json:"payload_cipher"`
	SecretSharing string   `json:"secret_sharing"`
	Hash          string   `json:"hash"`
	ShareDigests  []string `json:"share_digests"`
	Nonce         string   `json:"nonce"`
	Ciphertext    string   `json:"ciphertext"`
}

type shareFile struct {
	Format        string `json:"format"`
	Version       int    `json:"version"`
	Profile       string `json:"crypto_profile"`
	BundleID      string `json:"bundle_id"`
	Generation    uint32 `json:"generation"`
	CreatedAt     string `json:"created_at"`
	Index         uint8  `json:"share_index"`
	TotalShares   uint8  `json:"total_shares"`
	Threshold     uint8  `json:"threshold"`
	SecretSharing string `json:"secret_sharing"`
	Data          string `json:"share_data"`
}

// Encode returns the content of a .vsb file.
func (p Payload) Encode() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	file := payloadFile{
		Format:        payloadFormat,
		Version:       Version,
		Profile:       Profile,
		BundleID:      p.BundleID.String(),
		Generation:    p.Generation,
		CreatedAt:     p.CreatedAt.UTC().Format(timeLayout),
		TotalShares:   p.TotalShares,
		Threshold:     p.Threshold,
		PayloadCipher: PayloadCipher,
		SecretSharing: SecretSharing,
		Hash:          Hash,
		Nonce:         encodeBinary(p.Nonce),
		Ciphertext:    encodeBinary(p.Ciphertext),
	}
	for _, digest := range p.ShareDigests {
		file.ShareDigests = append(file.ShareDigests, encodeBinary(digest[:]))
	}
	return encodeFile(file)
}

// Encode returns the content of a .vss file.
func (s Share) Encode() ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return encodeFile(shareFile{
		Format:        shareFormat,
		Version:       Version,
		Profile:       Profile,
		BundleID:      s.BundleID.String(),
		Generation:    s.Generation,
		CreatedAt:     s.CreatedAt.UTC().Format(timeLayout),
		Index:         s.Index,
		TotalShares:   s.TotalShares,
		Threshold:     s.Threshold,
		SecretSharing: SecretSharing,
		Data:          encodeBinary(s.Data),
	})
}

// ParsePayload strictly parses and validates the content of a .vsb file.
func ParsePayload(data []byte) (Payload, error) {
	f, err := parseFields(data, MaxPayloadFileSize, payloadFormat,
		"format", "version", "crypto_profile", "bundle_id", "generation", "created_at", "total_shares",
		"threshold", "payload_cipher", "secret_sharing", "hash", "share_digests", "nonce", "ciphertext")
	if err != nil {
		return Payload{}, err
	}
	f.algorithm("payload_cipher", PayloadCipher)
	f.algorithm("secret_sharing", SecretSharing)
	f.algorithm("hash", Hash)
	p := Payload{
		Meta:         f.meta(),
		ShareDigests: f.digests("share_digests"),
		Nonce:        f.binary("nonce", crypto.NonceSize),
		Ciphertext:   f.binary("ciphertext", -1),
	}
	if f.err != nil {
		return Payload{}, f.err
	}
	if err := p.Validate(); err != nil {
		return Payload{}, err
	}
	return p, nil
}

// ParseShare strictly parses and validates the content of a .vss file.
func ParseShare(data []byte) (Share, error) {
	f, err := parseFields(data, MaxShareFileSize, shareFormat,
		"format", "version", "crypto_profile", "bundle_id", "generation", "created_at", "share_index",
		"total_shares", "threshold", "secret_sharing", "share_data")
	if err != nil {
		return Share{}, err
	}
	f.algorithm("secret_sharing", SecretSharing)
	s := Share{
		Meta:  f.meta(),
		Index: uint8(f.number("share_index", math.MaxUint8)), //nolint:gosec // Limited to 8 bits.
		Data:  f.binary("share_data", shamir.PartSize),
	}
	if f.err != nil {
		return Share{}, f.err
	}
	if err := s.Validate(); err != nil {
		return Share{}, err
	}
	return s, nil
}

// IsPayload reports whether data claims to be a Payload. It only selects the
// right parser and validates nothing.
func IsPayload(data []byte) bool {
	var header struct {
		Format string `json:"format"`
	}
	return json.Unmarshal(data, &header) == nil && header.Format == payloadFormat
}

func encodeFile(file any) ([]byte, error) {
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func encodeBinary(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// fields holds the raw values of a JSON object. The accessors record the first
// error, so callers check err once at the end. Messages never contain values,
// because a value may be secret.
type fields struct {
	values map[string]json.RawMessage
	err    error
}

// parseFields splits a JSON object into its fields. encoding/json alone is too
// lenient: it accepts duplicate fields, other letter case and invalid UTF-8.
func parseFields(data []byte, limit int, format string, names ...string) (*fields, error) {
	if len(data) > limit {
		return nil, fmt.Errorf("%w: file is larger than %d bytes", ErrInvalid, limit)
	}
	if !utf8.Valid(data) || !json.Valid(data) {
		return nil, fmt.Errorf("%w: file is not valid JSON", ErrInvalid)
	}

	f := &fields{values: make(map[string]json.RawMessage, len(names))}
	for _, name := range names {
		f.values[name] = nil
	}
	var unknown error
	dec := json.NewDecoder(bytes.NewReader(data))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return nil, fmt.Errorf("%w: file is not a JSON object", ErrInvalid)
	}
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		name, _ := token.(string)
		previous, known := f.values[name]
		switch {
		case !known && unknown == nil:
			unknown = fmt.Errorf("%w: unknown field %.40q", ErrInvalid, name)
		case previous != nil:
			return nil, fmt.Errorf("%w: duplicate field %q", ErrInvalid, name)
		case known:
			f.values[name] = value
		}
	}

	// Check the version before the field list, so that a file from a newer
	// release is reported as such.
	if f.text("format") != format && f.err == nil {
		f.err = fmt.Errorf("%w: not a %s file", ErrInvalid, format)
	}
	if v := f.number("version", math.MaxUint32); v != Version && f.err == nil {
		f.err = fmt.Errorf("%w: format version %d", ErrUnsupported, v)
	}
	f.algorithm("crypto_profile", Profile)
	if f.err != nil {
		return nil, f.err
	}
	if unknown != nil {
		return nil, unknown
	}
	for _, name := range names {
		if f.values[name] == nil {
			return nil, fmt.Errorf("%w: missing field %q", ErrInvalid, name)
		}
	}
	return f, nil
}

func (f *fields) fail(name, problem string) {
	if f.err == nil {
		f.err = fmt.Errorf("%w: field %q %s", ErrInvalid, name, problem)
	}
}

func (f *fields) text(name string) string {
	var s string
	raw := f.values[name]
	if len(raw) == 0 {
		f.fail(name, "is missing")
	} else if raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
		f.fail(name, "is not a string")
	}
	return s
}

// number accepts plain decimal integers only, so 1.0 and 1e0 are rejected.
func (f *fields) number(name string, limit uint64) uint64 {
	raw := f.values[name]
	if len(raw) == 0 {
		f.fail(name, "is missing")
		return 0
	}
	n, err := strconv.ParseUint(string(raw), 10, 64)
	if err != nil || n > limit {
		f.fail(name, "is not an integer in the allowed range")
		return 0
	}
	return n
}

func (f *fields) algorithm(name, want string) {
	if got := f.text(name); got != want && f.err == nil {
		f.err = fmt.Errorf("%w: %s is %.40q", ErrUnsupported, name, got)
	}
}

func (f *fields) binary(name string, size int) []byte {
	return f.decode(name, f.text(name), size)
}

// decode decodes Base64URL. A negative size accepts any length.
func (f *fields) decode(name, s string, size int) []byte {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	// The decoder skips line breaks even in strict mode.
	if err != nil || strings.ContainsAny(s, "\r\n") {
		f.fail(name, "is not valid Base64URL")
		return nil
	}
	if size >= 0 && len(b) != size {
		f.fail(name, fmt.Sprintf("must hold %d bytes", size))
		return nil
	}
	return b
}

func (f *fields) digests(name string) []Digest {
	raw := f.values[name]
	if raw[0] != '[' {
		f.fail(name, "is not an array")
		return nil
	}
	// Elements are read one by one to stop early on oversized arrays.
	dec := json.NewDecoder(bytes.NewReader(raw))
	_, _ = dec.Token()
	var digests []Digest
	for dec.More() {
		token, err := dec.Token()
		s, ok := token.(string)
		if err != nil || !ok || len(digests) == math.MaxUint8 {
			f.fail(name, "is not an array of up to 255 strings")
			return nil
		}
		b := f.decode(name, s, len(Digest{}))
		if b == nil {
			return nil
		}
		digests = append(digests, Digest(b))
	}
	return digests
}

func (f *fields) meta() Meta {
	m := Meta{
		Generation:  uint32(f.number("generation", math.MaxUint32)), //nolint:gosec // Limited to 32 bits.
		TotalShares: uint8(f.number("total_shares", math.MaxUint8)), //nolint:gosec // Limited to 8 bits.
		Threshold:   uint8(f.number("threshold", math.MaxUint8)),    //nolint:gosec // Limited to 8 bits.
	}
	// Both parsers accept several spellings; only the canonical one is allowed.
	s := f.text("bundle_id")
	id, err := uuid.Parse(s)
	if err != nil || id.String() != s {
		f.fail("bundle_id", "is not a lowercase UUID")
	}
	s = f.text("created_at")
	created, err := time.Parse(timeLayout, s)
	if err != nil || created.Format(timeLayout) != s {
		f.fail("created_at", "is not a UTC time in whole seconds")
	}
	m.BundleID, m.CreatedAt = id, created
	return m
}
