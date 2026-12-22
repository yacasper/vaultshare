package recovery

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yacasper/vaultshare/internal/bundle"
	"github.com/yacasper/vaultshare/internal/crypto"
)

var (
	now    = time.Date(2026, 12, 22, 12, 0, 0, 999, time.FixedZone("test", 3600))
	secret = []byte("correct horse battery staple")
)

func mustCreate(t *testing.T, n, k uint8) *Bundle {
	t.Helper()
	b, err := Create(bundle.Content{Kind: bundle.KindText, Data: secret}, n, k, now)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pick returns named copies of the Shares with the given indexes.
func pick(b *Bundle, indexes ...int) []NamedShare {
	var shares []NamedShare
	for _, i := range indexes {
		share := b.Shares[i-1]
		share.Data = bytes.Clone(share.Data)
		shares = append(shares, NamedShare{Name: fmt.Sprintf("share-%d.vss", i), Share: share})
	}
	return shares
}

func checkRestores(t *testing.T, p bundle.Payload, shares []NamedShare, want []byte) {
	t.Helper()
	got, err := Restore(p, shares)
	if err != nil {
		t.Errorf("Restore: %v", err)
		return
	}
	if !bytes.Equal(got.Data, want) {
		t.Errorf("Restore() = %.40q", got.Data)
	}
}

func checkRefused(t *testing.T, p bundle.Payload, shares []NamedShare, want error) {
	t.Helper()
	if got, err := Restore(p, shares); !errors.Is(err, want) || got != nil {
		t.Errorf("Restore() = %v, %v; want error %q", got, err, want)
	}
}

func TestCreateMetadata(t *testing.T) {
	b := mustCreate(t, 5, 3)
	p := b.Payload
	if p.Generation != 1 || p.TotalShares != 5 || p.Threshold != 3 || len(b.Shares) != 5 {
		t.Errorf("metadata = %+v, %d shares", p.Meta, len(b.Shares))
	}
	if want := time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC); !p.CreatedAt.Equal(want) {
		t.Errorf("created at %v, want %v", p.CreatedAt, want)
	}
	for i, share := range b.Shares {
		if int(share.Index) != i+1 || share.Meta != p.Meta {
			t.Errorf("share %d: %+v", i+1, share)
		}
	}
	if mustCreate(t, 5, 3).Payload.BundleID == p.BundleID {
		t.Error("bundle ID repeats")
	}
}

func TestEveryCombinationOfShares(t *testing.T) {
	for n := uint8(2); n <= 5; n++ {
		for k := uint8(2); k <= n; k++ {
			b := mustCreate(t, n, k)
			for mask := range uint(1) << n {
				var indexes []int
				for i := range int(n) {
					if mask>>i&1 == 1 {
						indexes = append(indexes, i+1)
					}
				}
				if bits.OnesCount(mask) < int(k) {
					checkRefused(t, b.Payload, pick(b, indexes...), ErrNotEnoughShares)
				} else {
					checkRestores(t, b.Payload, pick(b, indexes...), secret)
				}
			}
		}
	}
}

func TestSecretsOfDifferentKindsAndSizes(t *testing.T) {
	for _, tt := range []struct {
		kind bundle.Kind
		data []byte
	}{
		{bundle.KindText, []byte("x")},
		{bundle.KindText, []byte("line 1\nline 2 \u2713\n")},
		{bundle.KindFile, []byte{0, 0xFF, 0}},
		{bundle.KindFile, make([]byte, 1015)},
		{bundle.KindFile, bytes.Repeat([]byte{7}, bundle.MaxSecretSize)},
	} {
		b, err := Create(bundle.Content{Kind: tt.kind, Data: tt.data}, 2, 2, now)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Restore(b.Payload, pick(b, 1, 2))
		if err != nil || got.Kind != tt.kind || !bytes.Equal(got.Data, tt.data) {
			t.Errorf("%d bytes: err = %v", len(tt.data), err)
		}
	}
}

func TestFileNameSurvivesRefresh(t *testing.T) {
	b, err := Create(bundle.Content{Kind: bundle.KindFile, Name: "keys.kdbx", Data: secret}, 2, 2, now)
	if err != nil {
		t.Fatal(err)
	}
	next, err := Refresh(b.Payload, pick(b, 1, 2), 3, 2, now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Restore(next.Payload, pick(next, 1, 3))
	if err != nil || got.Name != "keys.kdbx" || got.Kind != bundle.KindFile || !bytes.Equal(got.Data, secret) {
		t.Errorf("%+v, %v", got, err)
	}
	encoded, err := b.Payload.Encode()
	if err != nil || bytes.Contains(encoded, []byte("kdbx")) {
		t.Errorf("the Payload shows the file name, or %v", err)
	}
}

func TestCreateRejectsInvalidInput(t *testing.T) {
	for name, create := range map[string]func() (*Bundle, error){
		"threshold one":  func() (*Bundle, error) { return Create(bundle.Content{Kind: bundle.KindText, Data: secret}, 3, 1, now) },
		"threshold high": func() (*Bundle, error) { return Create(bundle.Content{Kind: bundle.KindText, Data: secret}, 3, 4, now) },
		"no shares":      func() (*Bundle, error) { return Create(bundle.Content{Kind: bundle.KindText, Data: secret}, 0, 0, now) },
		"empty secret":   func() (*Bundle, error) { return Create(bundle.Content{Kind: bundle.KindText, Data: nil}, 3, 2, now) },
		"unknown kind":   func() (*Bundle, error) { return Create(bundle.Content{Kind: 9, Data: secret}, 3, 2, now) },
		"clock before1970": func() (*Bundle, error) {
			return Create(bundle.Content{Kind: bundle.KindText, Data: secret}, 3, 2, time.Time{})
		},
	} {
		if b, err := create(); !errors.Is(err, bundle.ErrInvalid) || b != nil {
			t.Errorf("%s: %v, %v", name, b, err)
		}
	}
}

// The caller keeps its secret; only internal copies are wiped.
func TestCreateDoesNotChangeTheSecret(t *testing.T) {
	data := bytes.Clone(secret)
	if _, err := Create(bundle.Content{Kind: bundle.KindText, Data: data}, 3, 2, now); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, secret) {
		t.Errorf("secret became %q", data)
	}
}

func TestSubstitutedShareIsNamed(t *testing.T) {
	b, other := mustCreate(t, 3, 2), mustCreate(t, 3, 2)
	altered := pick(b, 1, 3)
	altered[1].Data[5] ^= 1
	foreign := append(pick(b, 1), pick(other, 3)...)
	renumbered := pick(b, 1, 3)
	renumbered[1].Index = 2
	for name, shares := range map[string][]NamedShare{
		"altered": altered, "from another bundle": foreign, "renumbered": renumbered,
		// Enough good Shares do not excuse a bad one.
		"with enough good ones": append(pick(b, 1, 2), altered[1]),
	} {
		t.Run(name, func(t *testing.T) {
			checkRefused(t, b.Payload, shares, bundle.ErrMismatch)
			if _, err := Restore(b.Payload, shares); err == nil || !strings.Contains(err.Error(), "share-3.vss") {
				t.Errorf("the error does not name the file: %v", err)
			}
		})
	}
}

func TestDuplicatesDoNotCount(t *testing.T) {
	b := mustCreate(t, 3, 2)
	checkRefused(t, b.Payload, pick(b, 1, 1), ErrNotEnoughShares)
	checkRestores(t, b.Payload, pick(b, 1, 1, 3), secret)

	result, err := Check(b.Payload, pick(b, 2, 1, 2, 2))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Distinct) != 2 || !slices.Equal(result.Duplicates, []string{"share-2.vss", "share-2.vss"}) {
		t.Errorf("result = %+v", result)
	}
}

func TestAlteredPayload(t *testing.T) {
	b := mustCreate(t, 3, 2)
	p := b.Payload
	p.Ciphertext = bytes.Clone(p.Ciphertext)
	p.Ciphertext[0] ^= 1
	checkRefused(t, p, pick(b, 1, 2), crypto.ErrAuthentication)

	// The digest of a Share that is not used is still authenticated.
	p = b.Payload
	p.ShareDigests = slices.Clone(p.ShareDigests)
	p.ShareDigests[2][0] ^= 1
	checkRefused(t, p, pick(b, 1, 2), crypto.ErrAuthentication)

	checkRefused(t, bundle.Payload{}, pick(b, 1, 2), bundle.ErrInvalid)
}

// A forged Payload can carry digests of any Shares, but not decrypt.
func TestForgedDigestsDoNotHelp(t *testing.T) {
	b := mustCreate(t, 3, 2)
	shares := pick(b, 1, 2)
	shares[1].Data[0] ^= 1
	p := b.Payload
	p.ShareDigests = slices.Clone(p.ShareDigests)
	p.ShareDigests[1] = shares[1].Digest()
	checkRefused(t, p, shares, crypto.ErrAuthentication)

	// Two Shares with one x-coordinate cannot be interpolated.
	shares = pick(b, 1, 2)
	shares[1].Data = bytes.Clone(shares[0].Data)
	p.ShareDigests[1] = shares[1].Digest()
	checkRefused(t, p, shares, ErrReconstruction)
}

// An authentic frame can still be malformed if another program created it.
func TestMalformedFrameIsRefused(t *testing.T) {
	b := mustCreate(t, 2, 2)
	key, err := reconstruct(b.Payload, pick(b, 1, 2))
	if err != nil {
		t.Fatal(err)
	}
	p := b.Payload
	p.Nonce, p.Ciphertext, err = crypto.Seal(key, make([]byte, 1024), p.AAD())
	if err != nil {
		t.Fatal(err)
	}
	checkRefused(t, p, pick(b, 1, 2), bundle.ErrInvalid)
}

func TestSecretWipe(t *testing.T) {
	b := mustCreate(t, 2, 2)
	got, err := Restore(b.Payload, pick(b, 1, 2))
	if err != nil {
		t.Fatal(err)
	}
	got.Wipe()
	if !bytes.Equal(got.Data, make([]byte, len(secret))) {
		t.Errorf("Wipe left %q", got.Data)
	}
}

func TestWipeShares(t *testing.T) {
	b := mustCreate(t, 2, 2)
	shares := pick(b, 1, 2)
	WipeShares(shares)
	b.Wipe()
	for i := range shares {
		for _, data := range [][]byte{shares[i].Data, b.Shares[i].Data} {
			if len(data) == 0 || !bytes.Equal(data, make([]byte, len(data))) {
				t.Errorf("share %d still holds %x", i+1, data)
			}
		}
	}
}

func TestRefresh(t *testing.T) {
	old := mustCreate(t, 3, 2)
	later := now.Add(time.Hour)
	fresh, err := Refresh(old.Payload, pick(old, 1, 3), 5, 3, later)
	if err != nil {
		t.Fatal(err)
	}
	p := fresh.Payload
	if p.BundleID != old.Payload.BundleID || p.Generation != 2 || p.TotalShares != 5 || p.Threshold != 3 ||
		!p.CreatedAt.Equal(later.Truncate(time.Second)) {
		t.Errorf("metadata = %+v", p.Meta)
	}
	checkRestores(t, p, pick(fresh, 5, 2, 4), secret)
	checkRefused(t, p, pick(old, 1, 2, 3), bundle.ErrMismatch)
	checkRefused(t, old.Payload, pick(fresh, 1, 2), bundle.ErrMismatch)

	// The documented limitation: old files keep working together.
	checkRestores(t, old.Payload, pick(old, 1, 2), secret)

	oldKey, err := reconstruct(old.Payload, pick(old, 1, 2))
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := reconstruct(p, pick(fresh, 1, 2, 3))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(oldKey, newKey) || bytes.Equal(p.Nonce, old.Payload.Nonce) {
		t.Error("refresh reused the key or nonce")
	}
}

// Two refreshes of one bundle have the same ID, generation and even time.
func TestParallelRefreshesDoNotMix(t *testing.T) {
	old := mustCreate(t, 3, 2)
	var twins []*Bundle
	for range 2 {
		b, err := Refresh(old.Payload, pick(old, 1, 2), 3, 2, now)
		if err != nil {
			t.Fatal(err)
		}
		twins = append(twins, b)
	}
	if twins[0].Payload.Meta != twins[1].Payload.Meta {
		t.Fatal("the test needs equal metadata")
	}
	checkRefused(t, twins[0].Payload, append(pick(twins[0], 1), pick(twins[1], 2)...), bundle.ErrMismatch)
}

func TestRefreshFailures(t *testing.T) {
	b := mustCreate(t, 3, 2)
	last := b.Payload
	last.Generation = math.MaxUint32
	for name, tt := range map[string]struct {
		payload bundle.Payload
		shares  []NamedShare
		k       uint8
		want    error
	}{
		"not enough shares": {b.Payload, pick(b, 1), 2, ErrNotEnoughShares},
		"invalid threshold": {b.Payload, pick(b, 1, 2), 1, bundle.ErrInvalid},
		"last generation":   {last, pick(b, 1, 2), 2, ErrGenerationLimit},
	} {
		if got, err := Refresh(tt.payload, tt.shares, 3, tt.k, now); !errors.Is(err, tt.want) || got != nil {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
}
