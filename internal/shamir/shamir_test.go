package shamir

import (
	"bytes"
	"crypto/rand"
	"errors"
	"math/bits"
	"testing"
)

func randomSecret() []byte {
	secret := make([]byte, SecretSize)
	_, _ = rand.Read(secret)
	return secret
}

func mustSplit(t *testing.T, secret []byte, n, k uint8) [][]byte {
	t.Helper()
	parts, err := Split(secret, n, k)
	if err != nil {
		t.Fatal(err)
	}
	return parts
}

// Every subset of every configuration up to 6 parts must recover the secret if
// it reaches the threshold and be refused otherwise.
func TestAllCombinations(t *testing.T) {
	for n := uint8(2); n <= 6; n++ {
		for k := uint8(2); k <= n; k++ {
			secret := randomSecret()
			parts := mustSplit(t, secret, n, k)
			for mask := range uint(1) << n {
				var subset [][]byte
				for i, part := range parts {
					if mask>>i&1 == 1 {
						subset = append(subset, part)
					}
				}
				got, err := Combine(subset, k)
				if bits.OnesCount(mask) < int(k) {
					if !errors.Is(err, ErrNotEnoughParts) || got != nil {
						t.Errorf("%d of %d, subset %b: got %x, %v", k, n, mask, got, err)
					}
					continue
				}
				if err != nil || !bytes.Equal(got, secret) {
					t.Errorf("%d of %d, subset %b: got %x, %v", k, n, mask, got, err)
				}
			}
		}
	}
}

func TestLargestConfigurations(t *testing.T) {
	for _, k := range []uint8{2, 128, 255} {
		secret := randomSecret()
		parts := mustSplit(t, secret, 255, k)
		got, err := Combine(parts[255-int(k):], k)
		if err != nil || !bytes.Equal(got, secret) {
			t.Errorf("%d of 255: got %x, %v", k, got, err)
		}
	}
}

func TestSplitProducesDistinctNonZeroCoordinates(t *testing.T) {
	seen := map[byte]bool{}
	for _, part := range mustSplit(t, randomSecret(), 255, 2) {
		if err := CheckPart(part); err != nil {
			t.Error(err)
		}
		x := part[PartSize-1]
		if seen[x] {
			t.Errorf("repeated x-coordinate %d", x)
		}
		seen[x] = true
	}
}

// Fewer parts than the real threshold give an unrelated value, not an error.
// This is why the threshold must be authenticated.
func TestTooLowThresholdGivesWrongSecret(t *testing.T) {
	secret := randomSecret()
	parts := mustSplit(t, secret, 3, 3)
	got, err := Combine(parts[:2], 2)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(got, secret) {
		t.Error("two parts of a 3-of-3 split recovered the secret")
	}
}

func TestSplitRejectsInvalidParameters(t *testing.T) {
	tests := []struct {
		name string
		size int
		n, k uint8
	}{
		{"empty secret", 0, 3, 2},
		{"short secret", 31, 3, 2},
		{"long secret", 33, 3, 2},
		{"threshold zero", 32, 3, 0},
		{"threshold one", 32, 3, 1},
		{"threshold above parts", 32, 3, 4},
		{"no parts", 32, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if parts, err := Split(make([]byte, tt.size), tt.n, tt.k); err == nil || parts != nil {
				t.Errorf("Split() = %v, %v", parts, err)
			}
		})
	}
}

func TestCombineRejectsInvalidParts(t *testing.T) {
	parts := mustSplit(t, randomSecret(), 3, 2)
	zeroX := bytes.Clone(parts[1])
	zeroX[PartSize-1] = 0
	tests := []struct {
		name  string
		parts [][]byte
		k     uint8
	}{
		{"none", nil, 2},
		{"threshold too low", parts, 1},
		{"duplicate", [][]byte{parts[0], parts[0]}, 2},
		{"zero x-coordinate", [][]byte{parts[0], zeroX}, 2},
		{"nil part", [][]byte{parts[0], nil}, 2},
		{"short part", [][]byte{parts[0], parts[1][1:]}, 2},
		{"long part", [][]byte{parts[0], append(bytes.Clone(parts[1]), 1)}, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := Combine(tt.parts, tt.k); err == nil || got != nil {
				t.Errorf("Combine() = %x, %v", got, err)
			}
		})
	}
}

func FuzzCombine(f *testing.F) {
	f.Add(bytes.Repeat([]byte{1}, 3*PartSize), uint8(2))
	f.Add([]byte{}, uint8(0))
	f.Fuzz(func(t *testing.T, data []byte, threshold uint8) {
		var parts [][]byte
		for len(data) > 0 {
			n := min(PartSize, len(data))
			parts, data = append(parts, data[:n]), data[n:]
		}
		secret, err := Combine(parts, threshold)
		if (err == nil) != (len(secret) == SecretSize) {
			t.Errorf("Combine() = %x, %v", secret, err)
		}
	})
}
