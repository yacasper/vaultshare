package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func copyTo(t *testing.T, dir string, paths ...string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(path)), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFolderInScripts(t *testing.T) {
	f, other := makeBundle(t, 3), makeBundle(t, 3)
	script("", "combine", "--folder", f.dir, "--stdout").check(t, ExitOK, secret, "Shares: 3 found, 2 needed.")
	script("", "verify", "--folder", f.dir).check(t, ExitOK, "Full check passed", "Found the Payload: "+f.payload)
	next := filepath.Join(t.TempDir(), "next")
	script("", "refresh", "--folder", f.dir, "-o", next).check(t, ExitOK, "every copy of the old", "")

	// Folders for holders, together with a Share of another bundle.
	dir := filepath.Join(t.TempDir(), "out")
	script(secret, "split", "--stdin", "--usb", "-o", dir).check(t, ExitOK, "", "")
	copyTo(t, filepath.Join(dir, "wrong"), other.shares[0])
	r := script("", "combine", "--folder", dir, "--stdout")
	r.check(t, ExitOK, secret, "Skipped "+filepath.Join(dir, "wrong", "share-1.vss")+": ")

	// Too few Shares, and files that are named in addition.
	one := t.TempDir()
	copyTo(t, one, f.payload, f.shares[0])
	script("", "combine", "--folder", one, "--stdout").check(t, ExitNotEnough, "", "got 1, need 2")
	script("", "combine", "--folder", one, "-s", f.shares[1], "--stdout").check(t, ExitOK, secret, "")
	script("", "verify", "--folder", one, f.shares[1]).check(t, ExitOK, "Full check passed", "")

	// Different Payloads: the user must choose.
	copyTo(t, filepath.Join(one, "x"), other.payload)
	r = script("", "combine", "--folder", one, "--stdout")
	r.check(t, ExitUsage, "", "contains different Payloads")
	r.check(t, ExitUsage, "", filepath.Join(one, "x", "payload.vsb"))
	script("", "combine", "--folder", one, "-p", f.payload, "-s", f.shares[2], "--stdout").check(t, ExitOK, secret, "")

	script("", "combine", "--folder", t.TempDir(), "--stdout").check(t, ExitFileSystem, "", "no usable Payload")
	script("", "combine", "--folder", filepath.Join(one, "none"), "--stdout").check(t, ExitFileSystem, "", "none")
}

func TestFolderInTerminal(t *testing.T) {
	f := makeBundle(t, 3)
	// One folder with everything answers all questions.
	chat([]string{f.dir, "yes", ""}, "combine").check(t, ExitOK, "", "Your secret:\n\n"+secret)

	// One drive after another. A drive that is given twice adds nothing.
	usb1, usb3, empty := t.TempDir(), t.TempDir(), t.TempDir()
	copyTo(t, usb1, f.payload, f.shares[0])
	copyTo(t, usb3, f.payload, f.shares[2])
	r := chat([]string{empty, usb1, usb1, empty, `"` + usb3 + `"`, "yes", ""}, "combine")
	r.check(t, ExitOK, "", "Your secret:\n\n"+secret)
	r.check(t, ExitOK, "", "no usable Payload")
	if n := strings.Count(r.stderr, "Shares: 1 found, 2 needed."); n != 3 {
		t.Errorf("%d counts of one Share, want 3:\n%s", n, r.stderr)
	}
	chat([]string{usb1, ""}, "verify").check(t, ExitOK, "Match check passed", "")
	chat([]string{usb1, usb3}, "drill").check(t, ExitOK, "Not tested: Share 2.", "")
}
