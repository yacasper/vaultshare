package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yacasper/vaultshare/internal/bundle"
	"github.com/yacasper/vaultshare/internal/crypto"
	"github.com/yacasper/vaultshare/internal/recovery"
	"github.com/yacasper/vaultshare/internal/storage"
)

const secret = "correct horse battery staple"

type result struct {
	code           int
	stdout, stderr string
}

func runEnv(change func(*env), input string, args ...string) result {
	var out, errOut bytes.Buffer
	e := &env{in: strings.NewReader(input), out: &stickyWriter{w: &out}, errOut: &errOut, now: time.Now}
	// The fake terminal reads passwords from the same input as other answers.
	e.readPassword = func() ([]byte, error) {
		line, err := e.readLine()
		return []byte(line), err
	}
	change(e)
	code := e.run(args)
	return result{code, out.String(), errOut.String()}
}

// script runs a command without a terminal.
func script(input string, args ...string) result { return runEnv(func(*env) {}, input, args...) }

// chat runs a command in a terminal; every line answers one question.
func chat(lines []string, args ...string) result {
	return runEnv(func(e *env) {
		e.interactive, e.inTerminal, e.outTerminal, e.altScreen = true, true, true, true
	}, strings.Join(lines, "\n")+"\n", args...)
}

func (r result) check(t *testing.T, code int, stdout, stderr string) {
	t.Helper()
	if r.code != code || !strings.Contains(r.stdout, stdout) || !strings.Contains(r.stderr, stderr) {
		t.Errorf("exit code %d, want %d\nstdout, want %q:\n%s\nstderr, want %q:\n%s",
			r.code, code, stdout, r.stdout, stderr, r.stderr)
	}
}

type files struct {
	dir, payload string
	shares       []string
}

func (f files) args(command string, shares ...int) []string {
	args := []string{command, "--payload", f.payload}
	for _, i := range shares {
		args = append(args, "--share", f.shares[i-1])
	}
	return args
}

// makeBundle creates a bundle of n Shares with threshold 2.
func makeBundle(t *testing.T, n int) files {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "bundle")
	script(secret+"\n", "split", "--stdin", "-n", strconv.Itoa(n), "-o", dir).
		check(t, ExitOK, fmt.Sprintf("Threshold: 2 of %d", n), "")
	f := files{dir: dir, payload: filepath.Join(dir, "payload.vsb")}
	for i := range n {
		f.shares = append(f.shares, filepath.Join(dir, fmt.Sprintf("share-%d.vss", i+1)))
	}
	return f
}

func (f files) checkSecret(t *testing.T, want string, shares ...int) {
	t.Helper()
	if r := script("", append(f.args("combine", shares...), "--stdout")...); r.code != ExitOK || r.stdout != want {
		t.Errorf("recovered %q, exit code %d: %s", r.stdout, r.code, r.stderr)
	}
}

func alter(t *testing.T, path string, change func([]byte) []byte) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, change(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBasics(t *testing.T) {
	for _, tt := range []struct {
		name           string
		args           []string
		code           int
		stdout, stderr string
	}{
		{"no arguments shows help", nil, ExitOK, "Usage:", ""},
		{"help flag", []string{"--help"}, ExitOK, "Usage:", ""},
		{"help command", []string{"help", "split"}, ExitOK, "Encrypt a secret", ""},
		{"version", []string{"version"}, ExitOK, runtime.GOOS + "/" + runtime.GOARCH, ""},
		{"unknown command", []string{"bogus"}, ExitUsage, "", `unknown command "bogus"`},
		{"unknown flag", []string{"--bogus"}, ExitUsage, "", "unknown flag"},
		{"extra argument", []string{"version", "x"}, ExitUsage, "", "x"},
		{"completion is disabled", []string{"completion"}, ExitUsage, "", "unknown command"},
	} {
		t.Run(tt.name, func(t *testing.T) { script("", tt.args...).check(t, tt.code, tt.stdout, tt.stderr) })
	}
}

// Without a terminal, commands must fail at once and never wait for input.
func TestScriptsGetUsageErrors(t *testing.T) {
	for name, tt := range map[string]struct {
		args []string
		want string
	}{
		"split without a source":       {[]string{"split"}, "use --file or --stdin"},
		"split with two sources":       {[]string{"split", "--stdin", "--file", "x"}, "cannot be used together"},
		"secret as an argument":        {[]string{"split", "my-secret"}, "unknown command"},
		"threshold one":                {[]string{"split", "--stdin", "-k", "1"}, "threshold of 1 of 3"},
		"threshold above shares":       {[]string{"split", "--stdin", "-k", "4"}, "threshold of 4 of 3"},
		"too many shares":              {[]string{"split", "--stdin", "-n", "256"}, "invalid argument"},
		"empty output directory":       {[]string{"split", "--stdin", "-o", ""}, "output directory is empty"},
		"combine without destination":  {[]string{"combine", "-p", "x"}, "use --output or --stdout"},
		"combine without a payload":    {[]string{"combine", "--stdout"}, "use --folder or --payload"},
		"combine to two destinations":  {[]string{"combine", "--stdout", "-o", "x"}, "cannot be used together"},
		"force without output":         {[]string{"combine", "--stdout", "--force"}, "--force requires --output"},
		"verify nothing":               {[]string{"verify"}, "no files"},
		"inspect nothing":              {[]string{"inspect"}, "no file"},
		"drill":                        {[]string{"drill"}, "needs a terminal"},
		"refresh without a payload":    {[]string{"refresh"}, "use --folder or --payload"},
		"generate without destination": {[]string{"generate"}, "use --stdout"},
		"generate too short":           {[]string{"generate", "--stdout", "-l", "7"}, "from 8 to 1024"},
		"generate unknown set":         {[]string{"generate", "--stdout", "-c", "emoji"}, "unknown character set"},
		"generate no set":              {[]string{"generate", "--stdout", "-c", ""}, "at least one"},
	} {
		t.Run(name, func(t *testing.T) { script("", tt.args...).check(t, ExitUsage, "", tt.want) })
	}
	runEnv(func(e *env) { e.interactive, e.inTerminal = true, true }, "", "split", "--stdin").
		check(t, ExitUsage, "", "would display the secret")
}

func TestSplitAndCombineInScripts(t *testing.T) {
	f := makeBundle(t, 3)
	for _, pair := range [][]int{{1, 2}, {1, 3}, {3, 2}, {1, 2, 3}} {
		f.checkSecret(t, secret, pair...)
	}
	r := script("", append(f.args("combine", 1, 2), "--stdout")...)
	r.check(t, ExitOK, "", "Warning: the secret is written to standard output")

	// The secret must not appear anywhere unless requested.
	out := filepath.Join(t.TempDir(), "secret.txt")
	r = script("", append(f.args("combine", 1, 2), "-o", out)...)
	r.check(t, ExitOK, "Secret saved to", "not encrypted")
	if strings.Contains(r.stdout+r.stderr, secret) {
		t.Error("the secret was printed")
	}
	if data, err := os.ReadFile(out); err != nil || string(data) != secret {
		t.Errorf("saved %q, %v", data, err)
	}
	script("", append(f.args("combine", 1, 2), "-o", out)...).check(t, ExitFileSystem, "", "use --force")
	script("", append(f.args("combine", 1, 2), "-o", out, "--force")...).check(t, ExitOK, "Secret saved", "")
}

func TestStdinSecrets(t *testing.T) {
	for input, want := range map[string]string{
		"x": "x", "x\n": "x", "x\r\n": "x", "x\n\n": "x\n", "a\nb\n": "a\nb", " x ": " x ",
	} {
		dir := filepath.Join(t.TempDir(), "b")
		script(input, "split", "--stdin", "-o", dir).check(t, ExitOK, "created", "")
		files{payload: filepath.Join(dir, "payload.vsb"), shares: []string{
			filepath.Join(dir, "share-1.vss"), filepath.Join(dir, "share-2.vss"),
		}}.checkSecret(t, want, 1, 2)
	}
	for _, input := range []string{"", "\n", "\xff"} {
		dir := filepath.Join(t.TempDir(), "b")
		script(input, "split", "--stdin", "-o", dir).check(t, ExitUsage, "", "non-empty UTF-8")
		if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("output exists: %v", err)
		}
	}
	script(strings.Repeat("x", bundle.MaxSecretSize+1), "split", "--stdin", "-o", filepath.Join(t.TempDir(), "b")).
		check(t, ExitInvalidFile, "", "too large")
}

func TestFileSecret(t *testing.T) {
	dir := t.TempDir()
	file, out := filepath.Join(dir, "keys.bin"), filepath.Join(dir, "b")
	data := "\x00\xff\x1b[2Jbinary\n"
	if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	script("", "split", "--file", file, "-o", out).check(t, ExitOK, "created", "")
	f := files{payload: filepath.Join(out, "payload.vsb"), shares: []string{
		filepath.Join(out, "share-1.vss"), filepath.Join(out, "share-2.vss"),
	}}
	f.checkSecret(t, data, 1, 2)

	// Binary data must not reach a terminal.
	r := runEnv(func(e *env) { e.outTerminal = true }, "", append(f.args("combine", 1, 2), "--stdout")...)
	r.check(t, ExitUsage, "", "disturb the terminal")
	if r.stdout != "" {
		t.Errorf("stdout = %q", r.stdout)
	}

	saved, taken := filepath.Join(dir, "saved"), filepath.Join(dir, "missing", "x")
	chat([]string{taken, saved}, f.args("combine", 1, 2)...).check(t, ExitOK, "Secret saved to "+saved, "Error:")
	if got, err := os.ReadFile(saved); err != nil || string(got) != data {
		t.Errorf("saved %q, %v", got, err)
	}

	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	script("", "split", "--file", file, "-o", filepath.Join(dir, "c")).check(t, ExitUsage, "", "is empty")
	script("", "split", "--file", filepath.Join(dir, "none"), "-o", filepath.Join(dir, "c")).check(t, ExitFileSystem, "", "none")
}

func TestExitCodesOfFailedRecovery(t *testing.T) {
	f, other := makeBundle(t, 3), makeBundle(t, 3)
	combine := func(args ...string) result { return script("", append(args, "--stdout")...) }

	combine(f.args("combine", 1)...).check(t, ExitNotEnough, "", "got 1, need 2")
	combine(f.args("combine", 1, 1)...).check(t, ExitNotEnough, "", "repeats another Share")
	combine(append(f.args("combine", 1), "-s", other.shares[1])...).check(t, ExitMismatch, "", other.shares[1])
	combine(append(f.args("combine", 1), "-s", f.payload)...).check(t, ExitInvalidFile, "", "not a vaultshare-share")
	combine(append(f.args("combine", 1), "-s", f.dir)...).check(t, ExitInvalidFile, "", "not a regular file")
	combine(append(f.args("combine", 1), "-s", f.dir+"/none.vss")...).check(t, ExitFileSystem, "", "none.vss")
	combine("combine", "-p", f.shares[0], "-s", f.shares[1]).check(t, ExitInvalidFile, "", "not a vaultshare-payload")

	alter(t, other.payload, func(b []byte) []byte {
		i := bytes.Index(b, []byte(`"ciphertext": "`)) + 20
		if b[i] == 'A' {
			b[i] = 'B'
		} else {
			b[i] = 'A'
		}
		return b
	})
	r := combine(other.args("combine", 1, 2)...)
	r.check(t, ExitAuthentication, "", "Try another copy")
	if r.stdout != "" {
		t.Errorf("stdout = %q", r.stdout)
	}
	alter(t, f.payload, func(b []byte) []byte { return bytes.Replace(b, []byte(`"version": 1`), []byte(`"version": 2`), 1) })
	combine(f.args("combine", 1, 2)...).check(t, ExitInvalidFile, "", "newer version")
}

func TestSplitNeverOverwrites(t *testing.T) {
	f := makeBundle(t, 3)
	script("other", "split", "--stdin", "-o", f.dir).check(t, ExitFileSystem, "", "does not replace existing files")
	f.checkSecret(t, secret, 1, 2)
	file := filepath.Join(f.dir, "payload.vsb")
	script("x", "split", "--stdin", "-o", file).check(t, ExitFileSystem, "", "Error:")
}

func TestInteractiveSplit(t *testing.T) {
	taken := makeBundle(t, 3)
	dir := filepath.Join(t.TempDir(), "new bundle")
	r := chat([]string{
		"3", "1", // Text.
		"1", "abc", "5", // Number of shares.
		"6", "3", // Threshold.
		taken.dir, `"` + dir + `"`, // Output directory.
		"no",               // No folders for holders.
		"no",               // No cards.
		"", secret, "typo", // Empty, then mismatched secrets.
		secret, secret,
	}, "split")
	r.check(t, ExitOK, "Threshold: 3 of 5", "do not match")
	r.check(t, ExitOK, "Any 3 holders together can recover", "")
	if strings.Contains(r.stdout+r.stderr, secret) {
		t.Error("the secret was printed")
	}
	for _, want := range []string{"Enter a number from 2 to 255", "Enter a number from 2 to 5", "file already exists", "secret is empty", "Please enter a number from 1 to 2"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, r.stderr)
		}
	}
	f := files{payload: filepath.Join(dir, "payload.vsb")}
	for i := range 5 {
		f.shares = append(f.shares, filepath.Join(dir, fmt.Sprintf("share-%d.vss", i+1)))
	}
	f.checkSecret(t, secret, 5, 1, 3)
}

func TestInteractiveSplitFile(t *testing.T) {
	dir := t.TempDir()
	name, empty := filepath.Join(dir, "my keys.bin"), filepath.Join(dir, "empty")
	data := []byte("\x00\xff binary\n")
	for path, content := range map[string][]byte{name: data, empty: nil} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, restored := filepath.Join(dir, "out"), filepath.Join(dir, "restored")
	// From the menu: no path, a missing file, a folder, an empty file, then the right one.
	r := chat([]string{"1", "2", "", filepath.Join(dir, "none"), dir, empty, `"` + name + `"`, "", "", out, "no", "no", "", "7"})
	r.check(t, ExitOK, "Threshold: 2 of 3", "is empty")
	if n := strings.Count(r.stderr, "Error:"); n != 3 {
		t.Errorf("%d errors, want 3:\n%s", n, r.stderr)
	}
	if strings.Contains(r.stderr, "Enter secret") {
		t.Error("asked for text although a file was chosen")
	}
	script("", "combine", "-p", filepath.Join(out, "payload.vsb"), "-s", filepath.Join(out, "share-1.vss"),
		"-s", filepath.Join(out, "share-3.vss"), "-o", restored).check(t, ExitOK, "", "")
	if got, err := os.ReadFile(restored); err != nil || !bytes.Equal(got, data) {
		t.Errorf("restored %q, %v", got, err)
	}
	// The original name is offered, and used if the answer is empty.
	target := t.TempDir()
	t.Chdir(target)
	combine := []string{"combine", "-p", filepath.Join(out, "payload.vsb"), "-s", filepath.Join(out, "share-1.vss"), "-s", filepath.Join(out, "share-2.vss")}
	chat([]string{""}, combine...).check(t, ExitOK, "Secret saved to my keys.bin", "Save it as [my keys.bin]: ")
	if got, err := os.ReadFile(filepath.Join(target, "my keys.bin")); err != nil || !bytes.Equal(got, data) {
		t.Errorf("restored %q, %v", got, err)
	}
	// An existing file is kept unless the user agrees.
	chat([]string{"", "no", "other.bin"}, combine...).check(t, ExitOK, "Secret saved to other.bin", "my keys.bin exists. Replace it?")
	script("", append(combine, "-o", "third")...).check(t, ExitOK, "Secret saved to third", "Original file name: my keys.bin")
	// The end of input cancels both questions.
	for _, answers := range [][]string{nil, {"2"}} {
		chat(answers, "split").check(t, ExitCancelled, "", "cancelled")
	}
}

// A bundle from somebody else must not choose where its file is saved.
func TestHostileFileName(t *testing.T) {
	b, err := recovery.Create(bundle.Content{Kind: bundle.KindFile, Name: "a:b\u202egnp.exe", Data: []byte("x")}, 2, 2, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	saved, err := recovery.Save(filepath.Join(t.TempDir(), "b"), b, recovery.Layout{})
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	chat([]string{""}, "combine", "-p", saved.Payload, "-s", saved.Shares[0], "-s", saved.Shares[1]).
		check(t, ExitOK, "Secret saved to a_b_gnp.exe", "[a_b_gnp.exe]")
}

func TestFileWithoutStoredName(t *testing.T) {
	t.Chdir(t.TempDir())
	const dir = "file-3-of-5/"
	vectors := filepath.Join(repoRoot(t), "tests", "testdata", "v1")
	args := []string{"combine", "-p", filepath.Join(vectors, dir, "payload.vsb")}
	for _, share := range []string{"share-1.vss", "share-2.vss", "share-3.vss"} {
		args = append(args, "-s", filepath.Join(vectors, dir, share))
	}
	chat([]string{"", "x.bin"}, args...).check(t, ExitOK, "Secret saved to x.bin", "without the original file name")
}

func TestCleanFileName(t *testing.T) {
	for name, want := range map[string]string{
		"keys.kdbx": "keys.kdbx", ".env": ".env", "\u043a\u043b\u044e\u0447.txt": "\u043a\u043b\u044e\u0447.txt",
		"../../x": ".._.._x", `C:\x`: "C__x", "a\x1b[2J\n": "a_[2J_", "bad\xff.txt": "bad_.txt", " a. ": "a",
		"..": "recovered-file", "": "recovered-file", strings.Repeat("n", 2000): "recovered-file",
	} {
		if got := cleanFileName(name); got != want {
			t.Errorf("cleanFileName(%q) = %q, want %q", name, got, want)
		}
	}
	want := "CON"
	if runtime.GOOS == "windows" {
		want = "_CON"
	}
	if got := cleanFileName("CON"); got != want {
		t.Errorf("cleanFileName(CON) = %q, want %q", got, want)
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no source path")
	}
	return filepath.Join(filepath.Dir(file), "..", "..")
}

func TestSplitForHolders(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	r := script(secret, "split", "--stdin", "--usb", "-n", "4", "-k", "3", "-o", dir)
	r.check(t, ExitOK, filepath.Join(dir, "usb-4")+"\n", "")
	r.check(t, ExitOK, "Any 3 holders together", "")
	if strings.Contains(r.stdout, "share-1.vss") {
		t.Errorf("the output names single Shares: %s", r.stdout)
	}
	note, err := os.ReadFile(filepath.Join(dir, "usb-2", "README.txt"))
	if err != nil || !bytes.Contains(note, []byte("any 3 of the 4 drives")) {
		t.Errorf("note = %q, %v", note, err)
	}
	// Three holders recover the secret with the content of their drives alone.
	usb := func(i int, name string) string { return filepath.Join(dir, fmt.Sprintf("usb-%d", i), name) }
	script("", "combine", "--stdout", "-p", usb(4, "payload.vsb"), "-s", usb(4, "share-4.vss"),
		"-s", usb(1, "share-1.vss"), "-s", usb(2, "share-2.vss")).check(t, ExitOK, secret, "")
	script("", "verify", usb(1, "payload.vsb"), usb(1, "share-1.vss")).check(t, ExitOK, "Match check passed", "")

	// Without the flag, scripts get the plain layout.
	plain := filepath.Join(t.TempDir(), "plain")
	r = script(secret, "split", "--stdin", "-o", plain)
	r.check(t, ExitOK, filepath.Join(plain, "share-1.vss"), "")
	// The holders may be meant to wait, so the advice keeps the Payload apart.
	r.check(t, ExitOK, "Put copies of the Payload in at least two safe places", "")
	if _, err := os.Stat(filepath.Join(plain, "usb-1")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("err = %v", err)
	}
	// A given flag is not asked for again.
	chat([]string{"1", "", "", filepath.Join(t.TempDir(), "x"), secret, secret}, "split", "--usb=false", "--cards=false").check(t, ExitOK, "share-3.vss", "")
}

func TestHolderNote(t *testing.T) {
	note := string(holderNote(3, 2, false))
	for _, want := range []string{"any 2 of the 3 drives", releasesURL, "Recover Secret", "Check Bundle"} {
		if !strings.Contains(note, want) {
			t.Errorf("the note lacks %q", want)
		}
	}
	if strings.Count(note, "\n") != strings.Count(note, "\r\n") {
		t.Error("the note mixes line endings")
	}
	if all := string(holderNote(3, 3, true)); !strings.Contains(all, "all 3 drives") {
		t.Errorf("note = %s", all)
	}
}

func TestInteractiveSplitDefaults(t *testing.T) {
	t.Chdir(t.TempDir())
	chat([]string{"1", "", "", "", "", "", secret, secret}, "split").check(t, ExitOK, "Threshold: 2 of 3", "every holder? (yes/no) [yes]: ")
	if _, err := os.Stat("vaultshare-output/usb-3/share-3.vss"); err != nil {
		t.Error(err)
	}
	// The default threshold must fit a smaller number of Shares.
	chat([]string{"1", "2", "", "two", "", "", secret, secret}, "split").check(t, ExitOK, "all 2 Shares are needed", "")
}

func TestInteractiveCombine(t *testing.T) {
	f, other := makeBundle(t, 3), makeBundle(t, 3)
	r := chat([]string{
		"", f.shares[0], f.payload, // Payload: empty, wrong type, right.
		"", other.shares[1], f.shares[2], f.shares[2], f.dir + "/none", f.shares[0], // Shares.
		"maybe", "yes", // Show it?
		"", // Hide it.
	}, "combine")
	r.check(t, ExitOK, "", "\x1b[?1049h\x1b[HYour secret:\n\n"+secret+"\n\nPress Enter to hide it. \x1b[2J\x1b[?1049l")
	if r.stdout != "" {
		t.Errorf("the secret must not reach stdout: %q", r.stdout)
	}
	for _, want := range []string{"not a vaultshare-payload", "different bundle", "already added", "Please answer yes or no"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, r.stderr)
		}
	}

	r = chat([]string{""}, f.args("combine", 1, 2)...)
	r.check(t, ExitOK, "", "was not shown")
	if strings.Contains(r.stderr, secret) {
		t.Error("the secret was shown without confirmation")
	}
}

func TestSecretWithoutAlternateScreen(t *testing.T) {
	f := makeBundle(t, 2)
	runEnv(func(e *env) { e.interactive = true }, "yes\n", f.args("combine", 1, 2)...).
		check(t, ExitOK, "", secret+"\n\nThe secret stays visible")
}

func TestReplaceNeedsConfirmation(t *testing.T) {
	f := makeBundle(t, 2)
	out := filepath.Join(t.TempDir(), "out")
	if err := os.WriteFile(out, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := append(f.args("combine", 1, 2), "-o", out)
	chat([]string{"no"}, args...).check(t, ExitFileSystem, "", "Replace it?")
	if data, _ := os.ReadFile(out); string(data) != "old" {
		t.Errorf("file holds %q", data)
	}
	chat([]string{"yes"}, args...).check(t, ExitOK, "Secret saved", "")
	if data, _ := os.ReadFile(out); string(data) != secret {
		t.Errorf("file holds %q", data)
	}
}

func TestEndOfInputCancels(t *testing.T) {
	f := makeBundle(t, 2)
	for _, args := range [][]string{{"split"}, {"combine"}, {"verify"}, {"drill"}, {"inspect"}, {"refresh"}, {"generate"}, f.args("combine", 1, 2)} {
		runEnv(func(e *env) { e.interactive = true }, "", args...).check(t, ExitCancelled, "", "cancelled")
	}
}

func TestShowRefusesTerminalTricks(t *testing.T) {
	for _, text := range []string{"a\x1b[2J", "a\rb", "a\x07", "a\u202eb", "\u009b2J"} {
		dir := filepath.Join(t.TempDir(), "b")
		script(text, "split", "--stdin", "-n", "2", "-o", dir).check(t, ExitOK, "", "")
		args := []string{"combine", "-p", dir + "/payload.vsb", "-s", dir + "/share-1.vss", "-s", dir + "/share-2.vss"}
		r := chat([]string{"yes"}, args...)
		r.check(t, ExitGeneral, "", "cannot be shown safely")
		if strings.Contains(r.stderr, text) {
			t.Errorf("%q was shown", text)
		}
	}
	if !printable([]byte("tab\tline\n\u2713 \u00e9 \U0001F600")) {
		t.Error("ordinary text was refused")
	}
}

func TestVerify(t *testing.T) {
	f, other := makeBundle(t, 5), makeBundle(t, 5)
	script("", "verify", f.shares[0]).check(t, ExitOK, "Structure check passed: 1 file", "")
	script("", "verify", f.shares[0], f.shares[1]).check(t, ExitOK, "2 file(s)", "")
	script("", "verify", f.shares[0], other.shares[1]).check(t, ExitMismatch, "", "different bundles")
	script("", "verify", f.payload).check(t, ExitOK, "the Payload is well formed", "")
	script("", f.args("verify", 1)...).check(t, ExitOK, "Recovery was NOT tested", "")
	script("", f.args("verify", 1, 1)...).check(t, ExitOK, "NOT tested", "repeats another Share")
	script("", "verify", f.shares[3], f.payload, f.shares[1]).check(t, ExitOK, "Not tested: Share 1, 3, 5.", "")
	script("", f.args("verify", 1, 2, 3, 4, 5)...).check(t, ExitOK, "Full check passed", "")
	script("", "verify", f.payload, other.payload).check(t, ExitUsage, "", "second Payload")
	script("", "verify", f.payload, other.shares[0]).check(t, ExitMismatch, "", other.shares[0])
	script("", "verify", f.dir).check(t, ExitInvalidFile, "", "not a regular file")
	script("", "verify", "-p", f.shares[0]).check(t, ExitInvalidFile, "", "")
	script("", "verify", "-s", f.payload).check(t, ExitInvalidFile, "", "")
	chat([]string{f.payload, f.shares[0], ""}, "verify").check(t, ExitOK, "NOT tested", "")
	chat([]string{f.payload, f.shares[0], f.shares[4]}, "verify").check(t, ExitOK, "Full check passed", "")

	r := script("", f.args("verify", 1, 2)...)
	if strings.Contains(r.stdout+r.stderr, secret) {
		t.Error("the secret was printed")
	}
}

func TestDrill(t *testing.T) {
	f := makeBundle(t, 3)
	r := chat([]string{f.payload, f.shares[2], f.shares[0]}, "drill")
	r.check(t, ExitOK, "Not tested: Share 2.", "Collect 2 of the 3 Shares")
	if strings.Contains(r.stdout+r.stderr, secret) {
		t.Error("the secret was printed")
	}
	chat([]string{f.payload, f.shares[2], ""}, "drill").check(t, ExitNotEnough, "The drill failed", "Find more Shares")
}

func TestInspect(t *testing.T) {
	f := makeBundle(t, 3)
	r := script("", "inspect", f.shares[1])
	r.check(t, ExitOK, "Share index:     2", "")
	data, err := os.ReadFile(f.shares[1])
	if err != nil {
		t.Fatal(err)
	}
	share, err := bundle.ParseShare(data)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.stdout, share.BundleID.String()) || !strings.Contains(r.stdout, "2 of 3 Shares") {
		t.Errorf("stdout:\n%s", r.stdout)
	}
	// The last line of the file holds the Share data.
	_, value, _ := strings.Cut(string(data), `"share_data": "`)
	if strings.Contains(r.stdout, value[:8]) {
		t.Error("Share data was printed")
	}
	script("", "inspect", f.payload).check(t, ExitOK, "Encrypted size:  1040 bytes", "")
	chat([]string{"", f.payload}, "inspect").check(t, ExitOK, "has not been authenticated", "")
	script("", "inspect", f.dir).check(t, ExitInvalidFile, "", "")
	alter(t, f.payload, func(b []byte) []byte { return bytes.Replace(b, []byte("SHA-384"), []byte("SHA-999"), 1) })
	script("", "inspect", f.payload).check(t, ExitInvalidFile, "", "newer version")
}

func TestRefresh(t *testing.T) {
	old := makeBundle(t, 3)
	dir := filepath.Join(t.TempDir(), "new")
	r := script("", append(old.args("refresh", 1, 3), "-o", dir)...)
	r.check(t, ExitOK, "every copy of the old", "")
	r.check(t, ExitOK, "a refresh does not\ntake away access", "")
	fresh := files{payload: filepath.Join(dir, "payload.vsb"), shares: []string{
		filepath.Join(dir, "share-1.vss"), filepath.Join(dir, "share-2.vss"), filepath.Join(dir, "share-3.vss"),
	}}
	fresh.checkSecret(t, secret, 2, 3)
	old.checkSecret(t, secret, 1, 2)
	script("", "inspect", fresh.payload).check(t, ExitOK, "Generation:      2", "")
	script("", "verify", fresh.payload, old.shares[0]).check(t, ExitMismatch, "", "")

	script("", append(old.args("refresh", 1), "-o", dir+"2")...).check(t, ExitNotEnough, "", "")
	script("", append(old.args("refresh", 1, 2), "-n", "5", "-k", "6")...).check(t, ExitUsage, "", "6 of 5")

	t.Chdir(t.TempDir())
	chat([]string{"5", "4", "", "", ""}, fresh.args("refresh", 1, 2)...).check(t, ExitOK, "Threshold: 4 of 5", "[./vaultshare-generation-3]")
	if _, err := os.Stat("vaultshare-generation-3/usb-5/share-5.vss"); err != nil {
		t.Error(err)
	}
}

func TestGenerate(t *testing.T) {
	r := script("", "generate", "--stdout", "--length", "40")
	r.check(t, ExitOK, "\n", "Warning")
	if len(r.stdout) != 41 || r.stdout == script("", "generate", "--stdout", "--length", "40").stdout {
		t.Errorf("stdout = %q", r.stdout)
	}
	r = script("", "generate", "--stdout", "-l", "1024", "-c", "digits,upper", "--unambiguous")
	if extra := strings.Trim(r.stdout, "ACDEFGHJKLMNPQRTUVWXY34679\n"); r.code != ExitOK || extra != "" {
		t.Errorf("unexpected characters %q", extra)
	}
	chat([]string{"yes", ""}, "generate").check(t, ExitOK, "", "Your secret:")
	if r := chat([]string{""}, "generate"); r.code != ExitOK || strings.Contains(r.stderr, "Your secret") {
		t.Errorf("shown without confirmation: %s", r.stderr)
	}
}

func TestMenuClearsScreen(t *testing.T) {
	for name, tt := range map[string]struct {
		altScreen bool
		args      []string
		want      int
	}{
		"menu":           {true, nil, 3},
		"plain terminal": {false, nil, 0},
		"command":        {true, []string{"version"}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			var errOut bytes.Buffer
			e := &env{
				in: strings.NewReader("9\n5\nmissing.vsb\n\n7\n"), out: &stickyWriter{w: io.Discard}, errOut: &errOut,
				interactive: true, altScreen: tt.altScreen, now: time.Now,
			}
			e.run(tt.args)
			if got := strings.Count(errOut.String(), clearScreen); got != tt.want {
				t.Errorf("cleared %d times, want %d: %q", got, tt.want, errOut.String())
			}
			if tt.want == 0 {
				return
			}
			// The screen is cleared at the start, after a choice, and after the
			// result was read.
			parts := strings.Split(errOut.String(), clearScreen)
			if parts[0] != "" || !strings.Contains(parts[1], "Please enter a number") ||
				strings.Count(parts[1], "VAULTSHARE") != 1 ||
				!strings.HasPrefix(parts[2], "\nInspect File\n") ||
				!strings.HasSuffix(parts[2], "Press Enter to return to the main menu. ") ||
				!strings.HasPrefix(parts[3], "\nVAULTSHARE") {
				t.Errorf("cleared at the wrong time: %q", parts)
			}
		})
	}
}

func TestMenuShowsVersion(t *testing.T) {
	old := version
	t.Cleanup(func() { version = old })
	version = "v1.2.3"
	chat([]string{"7"}).check(t, ExitOK, "", "  7. Exit\n\nVersion 1.2.3\n\nSelect option: ")
}

func TestMenu(t *testing.T) {
	f := makeBundle(t, 2)
	r := chat([]string{"9", "x", "5", f.shares[0], "", "3", f.dir, "", "3", f.payload, f.shares[0], f.shares[1], "", "7"})
	r.check(t, ExitOK, "Full check passed", "Please enter a number from 1 to 7")
	r.check(t, ExitOK, "", "Return every Share to its place")
	r.check(t, ExitOK, "Share index:     1", "6. Generate Random Secret      create a strong password\n  7. Exit\n")
	// The menu survives errors, and the end of input leaves it.
	chat([]string{"5", "missing.vsb", ""}).check(t, ExitOK, "", "Error: ")
	chat([]string{"4", f.payload}).check(t, ExitOK, "", "Error: cancelled")
}

func TestAskPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	tests := map[string]string{
		"plain.vss": "plain.vss", "  a b.vss  ": "a b.vss", `"a b"`: "a b", `'a b'`: "a b", `"`: `"`,
		"~/x": filepath.Join(home, "x"),
	}
	if runtime.GOOS != "windows" {
		tests[`a\ b\\c`] = `a b\c`
		existing := filepath.Join(home, `real\name`)
		if err := os.WriteFile(existing, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		tests[existing] = existing
	}
	for input, want := range tests {
		e := &env{in: strings.NewReader(input + "\n"), errOut: &bytes.Buffer{}}
		if got, err := e.askPath("?", ""); err != nil || got != want {
			t.Errorf("askPath(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
}

func TestReadLine(t *testing.T) {
	e := &env{in: strings.NewReader("one\r\n\ntwo")}
	for _, want := range []string{"one", "", "two"} {
		if got, err := e.readLine(); err != nil || got != want {
			t.Errorf("readLine() = %q, %v; want %q", got, err, want)
		}
	}
	if _, err := e.readLine(); !errors.Is(err, errCancelled) {
		t.Errorf("err = %v", err)
	}
	e.in = strings.NewReader(strings.Repeat("x", 100_000))
	if _, err := e.readLine(); err == nil {
		t.Error("accepted an endless line")
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// A lost secret or result must not look like success.
func TestOutputFailure(t *testing.T) {
	f := makeBundle(t, 2)
	for _, args := range [][]string{
		{"version"}, {"inspect", f.payload}, {"generate", "--stdout"}, append(f.args("combine", 1, 2), "--stdout"),
	} {
		runEnv(func(e *env) { e.out.w = brokenWriter{} }, "", args...).check(t, ExitGeneral, "", "broken pipe")
	}
}

func TestExitCode(t *testing.T) {
	cause := errors.New("cause")
	for _, tt := range []struct {
		err  error
		want int
	}{
		{nil, ExitOK},
		{withCode(ExitMismatch, nil), ExitOK},
		{cause, ExitGeneral},
		{fmt.Errorf("context: %w", withCode(ExitMismatch, cause)), ExitMismatch},
		{fmt.Errorf("%w: %w", recovery.ErrVerification, bundle.ErrInvalid), ExitFileSystem},
		{recovery.ErrNotEnoughShares, ExitNotEnough},
		{recovery.ErrReconstruction, ExitReconstruction},
		{crypto.ErrAuthentication, ExitAuthentication},
		{storage.ErrTooLarge, ExitInvalidFile},
		{&fs.PathError{Err: cause}, ExitFileSystem},
		{&os.LinkError{Err: cause}, ExitFileSystem},
	} {
		if got := exitCode(tt.err); got != tt.want {
			t.Errorf("exitCode(%v) = %d, want %d", tt.err, got, tt.want)
		}
	}
	if !errors.Is(withCode(ExitUsage, cause), cause) {
		t.Error("withCode must preserve the error chain")
	}
}

// The numeric values are documented, so changing one is a breaking change.
func TestExitCodesAreStable(t *testing.T) {
	for want, code := range []int{
		ExitOK, ExitGeneral, ExitUsage, ExitInvalidFile, ExitNotEnough, ExitMismatch,
		ExitReconstruction, ExitAuthentication, ExitFileSystem, ExitCancelled,
	} {
		if code != want {
			t.Errorf("exit code at position %d is %d", want, code)
		}
	}
}

func TestResolveVersion(t *testing.T) {
	module := func(v string) *debug.BuildInfo { return &debug.BuildInfo{Main: debug.Module{Version: v}} }
	for _, tt := range []struct {
		release string
		info    *debug.BuildInfo
		want    string
	}{
		{"v1.2.3", module("v9.9.9"), "v1.2.3"},
		{"", module("v1.0.0"), "v1.0.0"},
		{"", module("(devel)"), "dev"},
		{"", module(""), "dev"},
		{"", nil, "dev"},
	} {
		if got := resolveVersion(tt.release, tt.info); got != tt.want {
			t.Errorf("resolveVersion(%q, %v) = %q, want %q", tt.release, tt.info, got, tt.want)
		}
	}
}
