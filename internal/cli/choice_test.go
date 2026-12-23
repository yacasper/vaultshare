package cli

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestParseKey(t *testing.T) {
	for name, tt := range map[string]struct {
		input string
		want  int
		rest  string
	}{
		"first valid key":     {"3", 3, ""},
		"rest stays unread":   {"323\r", 3, "23\r"},
		"invalid keys":        {"089abc \r\n\t\x00\xff7", 7, ""},
		"cursor keys":         {"\x1b[A\x1b[B\x1bOC2", 2, ""},
		"delete and home":     {"\x1b[3~\x1b[1~5", 5, ""},
		"modified key":        {"\x1b[1;5C4", 4, ""},
		"escape alone":        {"\x1b6", 6, ""},
		"escape twice":        {"\x1b\x1b[3~1", 1, ""},
		"escape and a letter": {"\x1bx1", 1, ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := strings.NewReader(tt.input)
			got, err := parseKey(r, 7)
			rest, _ := io.ReadAll(r)
			if err != nil || got != tt.want || string(rest) != tt.rest {
				t.Errorf("parseKey() = %d, %v, rest %q; want %d, rest %q", got, err, rest, tt.want, tt.rest)
			}
		})
	}
	if got, err := parseKey(strings.NewReader("32"), 2); err != nil || got != 2 {
		t.Errorf("limit ignored: %d, %v", got, err)
	}
	for _, input := range []string{"", "9", "\x1b[", "\x041"} {
		if _, err := parseKey(strings.NewReader(input), 7); !errors.Is(err, errCancelled) {
			t.Errorf("parseKey(%q): %v", input, err)
		}
	}
	broken := errors.New("broken")
	if _, err := parseKey(iotest.ErrReader(broken), 7); !errors.Is(err, broken) {
		t.Errorf("err = %v", err)
	}
	interrupted := false
	_, _ = parseKey(keyboard{Reader: strings.NewReader("\x03"), interrupt: func() { interrupted = true }}, 7)
	if !interrupted {
		t.Error("Ctrl+C was ignored")
	}
}

func TestChooseWithKeys(t *testing.T) {
	var errOut bytes.Buffer
	e := &env{errOut: &errOut, readKey: func(n int) (int, error) { return n, nil }}
	if got, err := e.choose(2); err != nil || got != 2 || errOut.String() != "Select option: 2\n" {
		t.Errorf("choose() = %d, %v, printed %q", got, err, errOut.String())
	}
	e.readKey = func(int) (int, error) { return 0, errCancelled }
	if _, err := e.choose(2); !errors.Is(err, errCancelled) {
		t.Errorf("err = %v", err)
	}
}
