package crypto

import (
	"bytes"
	"strings"
	"testing"
)

func TestRandomString(t *testing.T) {
	sets := []string{"abc", "XYZ", "0123456789"}
	for _, length := range []int{3, 8, 200} {
		s, err := RandomString(length, sets...)
		if err != nil {
			t.Fatal(err)
		}
		if len(s) != length || strings.Trim(string(s), strings.Join(sets, "")) != "" {
			t.Errorf("RandomString(%d) = %q", length, s)
		}
		for _, set := range sets {
			if !bytes.ContainsAny(s, set) {
				t.Errorf("%q has no character from %q", s, set)
			}
		}
	}
}

func TestRandomStringRejectsInvalidInput(t *testing.T) {
	for name, tt := range map[string]struct {
		length int
		sets   []string
	}{
		"no sets": {8, nil}, "empty set": {8, []string{"ab", ""}},
		"too short": {1, []string{"a", "b"}}, "too many characters": {8, []string{strings.Repeat("a", 257)}},
	} {
		if s, err := RandomString(tt.length, tt.sets...); err == nil {
			t.Errorf("%s: %q", name, s)
		}
	}
}

// With 200 characters, plain modulo would make the first 56 twice as likely.
func TestRandomStringIsUniform(t *testing.T) {
	alphabet := make([]byte, 200)
	for i := range alphabet {
		alphabet[i] = byte(i)
	}
	const perCharacter = 1000
	result := make([]byte, perCharacter*len(alphabet))
	fill(result, alphabet)
	var counts [256]int
	for _, b := range result {
		counts[b]++
	}
	// 250 is about 8 standard deviations.
	for i := range alphabet {
		if d := counts[i] - perCharacter; d < -250 || d > 250 {
			t.Errorf("character %d occurs %d times, expected about %d", i, counts[i], perCharacter)
		}
	}
}
