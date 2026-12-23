package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yacasper/vaultshare/internal/bundle"
)

// qrText returns a file as a single line, as a QR code holds it.
func qrText(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var line bytes.Buffer
	if err := json.Compact(&line, data); err != nil {
		t.Fatal(err)
	}
	return line.String()
}

func TestSplitWithCards(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "usb")
	script(secret, "split", "--stdin", "--usb", "--cards", "-o", dir).check(t, ExitOK, filepath.Join(dir, "usb-3", "card.html"), "")
	card, err := os.ReadFile(filepath.Join(dir, "usb-3", "card.html"))
	if err != nil || strings.Count(string(card), "<svg") != 2 {
		t.Errorf("card holds %d codes, %v", strings.Count(string(card), "<svg"), err)
	}
	if note, err := os.ReadFile(filepath.Join(dir, "usb-1", "README.txt")); err != nil || !bytes.Contains(note, []byte("card.html")) {
		t.Errorf("note = %q, %v", note, err)
	}
	// Cards do not disturb the search for files.
	script("", "combine", "--folder", dir, "--stdout").check(t, ExitOK, secret, "Shares: 3 found")

	// Without folders, the Payload may be meant for another place.
	dir = filepath.Join(t.TempDir(), "plain")
	script(secret, "split", "--stdin", "--cards", "-o", dir).check(t, ExitOK, filepath.Join(dir, "payload-card.html"), "")
	card, err = os.ReadFile(filepath.Join(dir, "card-2.html"))
	if err != nil || strings.Count(string(card), "<svg") != 1 || !bytes.Contains(card, []byte("Share 2 of 3")) {
		t.Errorf("card = %.80q, %v", card, err)
	}

	dir = filepath.Join(t.TempDir(), "large")
	script(strings.Repeat("x", 5000), "split", "--stdin", "--usb", "--cards", "-o", dir).check(t, ExitOK, "too large for a QR code", "")
	if _, err := os.Stat(filepath.Join(dir, "payload-card.html")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("err = %v", err)
	}
	dir = filepath.Join(t.TempDir(), "none")
	script(secret, "split", "--stdin", "-o", dir).check(t, ExitOK, "", "")
	if found, _ := filepath.Glob(filepath.Join(dir, "*.html")); found != nil {
		t.Errorf("cards without the flag: %q", found)
	}
}

func TestPastedText(t *testing.T) {
	f, other := makeBundle(t, 3), makeBundle(t, 3)
	payload, share1, share3 := qrText(t, f.payload), qrText(t, f.shares[0]), qrText(t, f.shares[2])
	r := chat([]string{
		share1, "{broken", `{"broken"`, "", payload, // Payload: a Share, no JSON, right.
		payload, qrText(t, other.shares[0]), share1, share1, share3, // Shares.
		"yes", "",
	}, "combine")
	r.check(t, ExitOK, "", "Your secret:\n\n"+secret)
	for _, want := range []string{
		"pasted text: invalid", "not a vaultshare-payload", "not valid JSON", "not a vaultshare-share", "different bundle", "already added",
	} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, r.stderr)
		}
	}
	// Text and files can be mixed, and text may arrive on several lines.
	data, err := os.ReadFile(f.shares[1])
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	chat(append([]string{payload, f.shares[0]}, lines...), "verify").check(t, ExitOK, "Full check passed", "")
	chat([]string{share3[:200], share3[200:]}, "inspect").check(t, ExitOK, "Share index:     3", "")
	// Text without an end must not be collected forever.
	chat(append([]string{`{"`}, strings.Repeat("x", bundle.MaxShareFileSize), ""), "inspect").check(t, ExitInvalidFile, "", "larger than")
}
