package bundle

import (
	"bytes"
	"errors"
	"math"
	"slices"
	"testing"
	"time"
	"uuid"

	"github.com/yacasper/vaultshare/internal/crypto"
	"github.com/yacasper/vaultshare/internal/shamir"
)

// create runs the whole protocol the way a real bundle is made, with threshold 2.
func create(t *testing.T, secret []byte, n uint8) (Payload, []Share) {
	t.Helper()
	const k = 2
	key := crypto.NewKey()
	parts, err := shamir.Split(key, n, k)
	if err != nil {
		t.Fatal(err)
	}
	meta := Meta{
		BundleID:    uuid.NewV4(),
		Generation:  1,
		CreatedAt:   time.Unix(1_797_940_800, 0),
		TotalShares: n,
		Threshold:   k,
	}
	payload := Payload{Meta: meta}
	var shares []Share
	for i, part := range parts {
		share := Share{Meta: payload.Meta, Index: uint8(i + 1), Data: part}
		shares = append(shares, share)
		payload.ShareDigests = append(payload.ShareDigests, share.Digest())
	}
	frame, err := EncodeFrame(Content{Kind: KindText, Data: secret})
	if err != nil {
		t.Fatal(err)
	}
	payload.Nonce, payload.Ciphertext, err = crypto.Seal(key, frame, payload.AAD())
	if err != nil {
		t.Fatal(err)
	}
	if err := payload.Validate(); err != nil {
		t.Fatal(err)
	}
	return payload, shares
}

func open(p Payload, shares ...Share) ([]byte, error) {
	var parts [][]byte
	for _, share := range shares {
		if err := p.CheckShare(share); err != nil {
			return nil, err
		}
		parts = append(parts, share.Data)
	}
	key, err := shamir.Combine(parts, p.Threshold)
	if err != nil {
		return nil, err
	}
	frame, err := crypto.Open(key, p.Nonce, p.Ciphertext, p.AAD())
	if err != nil {
		return nil, err
	}
	content, err := DecodeFrame(frame)
	return content.Data, err
}

func TestFullCycle(t *testing.T) {
	secret := []byte("correct horse battery staple")
	payload, s := create(t, secret, 3)
	for _, set := range [][]Share{
		{s[0], s[1]}, {s[0], s[2]}, {s[1], s[2]}, {s[2], s[0]}, {s[0], s[1], s[2]},
	} {
		got, err := open(payload, set...)
		if err != nil || !bytes.Equal(got, secret) {
			t.Errorf("open() = %q, %v", got, err)
		}
	}
	if _, err := open(payload, s[0]); !errors.Is(err, shamir.ErrNotEnoughParts) {
		t.Errorf("one share: err = %v", err)
	}
}

// changeMeta lists one change to every metadata field.
var changeMeta = map[string]func(*Meta){
	"bundle ID":    func(m *Meta) { m.BundleID[0] ^= 1 },
	"generation":   func(m *Meta) { m.Generation++ },
	"created at":   func(m *Meta) { m.CreatedAt = m.CreatedAt.Add(time.Second) },
	"total shares": func(m *Meta) { m.TotalShares++ },
	"threshold":    func(m *Meta) { m.Threshold++ },
}

func TestEveryShareFieldIsProtected(t *testing.T) {
	payload, shares := create(t, []byte("secret"), 3)
	check := func(name string, share Share) {
		if share.Digest() == shares[0].Digest() {
			t.Errorf("%s does not affect the digest", name)
		}
		if err := payload.CheckShare(share); !errors.Is(err, ErrMismatch) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	for name, change := range changeMeta {
		share := shares[0]
		change(&share.Meta)
		check(name, share)
	}
	share := shares[0]
	share.Index = 2
	check("index", share)
	for i := range share.Data {
		share := shares[0]
		share.Data = bytes.Clone(share.Data)
		if share.Data[i] ^= 0x80; share.Data[shamir.PartSize-1] == 0 {
			share.Data[i] = 1
		}
		check("data", share)
	}
}

func TestEveryPayloadFieldIsAuthenticated(t *testing.T) {
	payload, shares := create(t, []byte("secret"), 3)
	key, err := shamir.Combine([][]byte{shares[0].Data, shares[1].Data}, 2)
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, p Payload) {
		if _, err := crypto.Open(key, p.Nonce, p.Ciphertext, p.AAD()); !errors.Is(err, crypto.ErrAuthentication) {
			t.Errorf("%s is not authenticated: %v", name, err)
		}
	}
	for name, change := range changeMeta {
		p := payload
		change(&p.Meta)
		check(name, p)
	}
	for i := range payload.ShareDigests {
		p := payload
		p.ShareDigests = slices.Clone(p.ShareDigests)
		p.ShareDigests[i][47] ^= 1
		check("share digest", p)
	}
	p := payload
	p.ShareDigests = p.ShareDigests[:2]
	check("number of digests", p)
}

// Both bundles have the same metadata, as two refreshes of one bundle would.
func TestSharesOfTwinBundlesDoNotMix(t *testing.T) {
	payload, shares := create(t, []byte("first"), 3)
	twin, twinShares := create(t, []byte("second"), 3)
	twin.Meta = payload.Meta
	for i := range twinShares {
		twinShares[i].Meta = payload.Meta
		twin.ShareDigests[i] = twinShares[i].Digest()
	}
	if err := twin.CheckShare(twinShares[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := open(payload, shares[0], twinShares[1]); !errors.Is(err, ErrMismatch) {
		t.Errorf("err = %v", err)
	}
}

func TestPayloadSizeHidesSecretLength(t *testing.T) {
	short, _ := create(t, []byte("x"), 2)
	long, _ := create(t, bytes.Repeat([]byte("x"), 1015), 2)
	if len(short.Ciphertext) != len(long.Ciphertext) {
		t.Errorf("sizes differ: %d and %d", len(short.Ciphertext), len(long.Ciphertext))
	}
}

func TestValidate(t *testing.T) {
	payload, shares := create(t, []byte("secret"), 3)
	meta := map[string]func(*Meta){
		"zero UUID":           func(m *Meta) { m.BundleID = uuid.UUID{} },
		"version 7 UUID":      func(m *Meta) { m.BundleID = uuid.NewV7() },
		"wrong UUID variant":  func(m *Meta) { m.BundleID[8] = 0 },
		"generation zero":     func(m *Meta) { m.Generation = 0 },
		"time before 1970":    func(m *Meta) { m.CreatedAt = time.Unix(-1, 0) },
		"zero time":           func(m *Meta) { m.CreatedAt = time.Time{} },
		"time after 9999":     func(m *Meta) { m.CreatedAt = time.Unix(253402300800, 0) },
		"fractional time":     func(m *Meta) { m.CreatedAt = m.CreatedAt.Add(1) },
		"threshold one":       func(m *Meta) { m.Threshold = 1 },
		"threshold too large": func(m *Meta) { m.Threshold = 4 },
		"no shares":           func(m *Meta) { m.TotalShares, m.Threshold = 0, 0 },
	}
	for name, change := range meta {
		p, s := payload, shares[0]
		change(&p.Meta)
		change(&s.Meta)
		for _, err := range []error{p.Validate(), s.Validate(), payload.CheckShare(s)} {
			if !errors.Is(err, ErrInvalid) {
				t.Errorf("%s: err = %v", name, err)
			}
		}
	}
	for name, change := range map[string]func(*Share){
		"index zero":        func(s *Share) { s.Index = 0 },
		"index too large":   func(s *Share) { s.Index = 4 },
		"no data":           func(s *Share) { s.Data = nil },
		"zero x-coordinate": func(s *Share) { s.Data = make([]byte, shamir.PartSize) },
	} {
		s := shares[0]
		change(&s)
		if err := s.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	for name, change := range map[string]func(*Payload){
		"missing digest":       func(p *Payload) { p.ShareDigests = p.ShareDigests[:2] },
		"short nonce":          func(p *Payload) { p.Nonce = p.Nonce[:11] },
		"empty ciphertext":     func(p *Payload) { p.Ciphertext = nil },
		"tag only":             func(p *Payload) { p.Ciphertext = make([]byte, 16) },
		"unaligned ciphertext": func(p *Payload) { p.Ciphertext = make([]byte, 1024+17) },
		"huge ciphertext":      func(p *Payload) { p.Ciphertext = make([]byte, maxFrameSize+1024+16) },
	} {
		p := payload
		change(&p)
		if err := p.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	limits := payload
	limits.Generation, limits.CreatedAt = math.MaxUint32, time.Unix(253402300799, 0)
	if err := limits.Validate(); err != nil {
		t.Errorf("largest allowed values: %v", err)
	}
}

// CheckShare must not panic on a Payload that was never validated.
func TestCheckShareWithMissingDigests(t *testing.T) {
	payload, shares := create(t, []byte("secret"), 3)
	payload.ShareDigests = nil
	if err := payload.CheckShare(shares[0]); !errors.Is(err, ErrMismatch) {
		t.Errorf("err = %v", err)
	}
}
