package cli

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestCompletePath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := t.TempDir()
	t.Chdir(dir)
	for _, folder := range []string{"backup", "two words", filepath.Join("backup", "inner")} {
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{
		"payload.vsb", "share-1.vss", "share-2.vss", ".hidden", "Keys.kdbx", "\u043a\u043b\u044e\u0447-1", "\u043a\u043b\u044e\u0447-2",
		filepath.Join("two words", "my file.txt"), filepath.Join(home, "at home.txt"),
	} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sep := string(filepath.Separator)
	for line, want := range map[string]struct {
		completed string
		options   int
	}{
		"p":                      {"payload.vsb", 1},
		"  p":                    {"payload.vsb", 1},
		"payload.vsb":            {"payload.vsb", 1},
		"s":                      {"share-", 2},
		"share-":                 {"share-", 2},
		"b":                      {"backup" + sep, 1},
		"backup/":                {"backup/inner" + sep, 1},
		"two words/m":            {"two words/my file.txt", 1},
		`"two w`:                 {"two words" + sep, 1},
		`'two words/my`:          {"two words/my file.txt", 1},
		".h":                     {".hidden", 1},
		"keys":                   {"Keys.kdbx", 1},
		"\u043a":                 {"\u043a\u043b\u044e\u0447-", 2},
		"none":                   {"none", 0},
		"none/x":                 {"none/x", 0},
		"":                       {"", 8},
		"~":                      {"~/", 0},
		"~/at":                   {"~/at home.txt", 1},
		filepath.Join(dir, "pa"): {filepath.Join(dir, "payload.vsb"), 1},
	} {
		completed, options := completePath(line)
		if completed != want.completed || len(options) != want.options {
			t.Errorf("completePath(%q) = %q, %q; want %q, %d options", line, completed, options, want.completed, want.options)
		}
	}
	if runtime.GOOS != "windows" {
		if got, _ := completePath(`two\ words/m`); got != "two words/my file.txt" {
			t.Errorf("escaped path became %q", got)
		}
		if err := os.WriteFile("zz\x1b[2J", nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if got, options := completePath("zz"); got != "zz" || options != nil {
			t.Errorf("offered a dangerous name: %q, %q", got, options)
		}
	}
}

func TestListOptions(t *testing.T) {
	if got := listOptions([]string{"a", "b/"}); got != "  a\n  b/\n" {
		t.Errorf("got %q", got)
	}
	if got := listOptions(slices.Repeat([]string{"x"}, 32)); strings.Count(got, "  x\n") != 30 || !strings.HasSuffix(got, "... and 2 more\n") {
		t.Errorf("got %q", got)
	}
}

func TestKeyboard(t *testing.T) {
	interrupts := 0
	k := keyboard{Reader: strings.NewReader("a\x03b"), interrupt: func() { interrupts++ }}
	buf := make([]byte, 16)
	if n, err := k.Read(buf); n != 1 || err != nil {
		t.Errorf("read %d bytes at once, %v", n, err)
	}
	if rest, err := io.ReadAll(k); err != nil || string(rest) != "\x03b" || interrupts != 1 {
		t.Errorf("rest = %q, %d interrupts, %v", rest, interrupts, err)
	}
}

func TestAskPathUsesLineEditor(t *testing.T) {
	var prompt string
	e := &env{errOut: io.Discard, readPath: func(p string) (string, error) {
		prompt = p
		return " \"a b\" ", nil
	}}
	if got, err := e.askPath("File", "x"); err != nil || got != "a b" || prompt != "File [x]: " {
		t.Errorf("got %q, %v, prompt %q", got, err, prompt)
	}
}
