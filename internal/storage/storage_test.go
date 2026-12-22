package storage

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/iotest"
)

func mustWrite(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func checkContent(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("%s holds %q, want %q", path, got, want)
	}
}

// checkEntries also catches temporary files that were left behind.
func checkEntries(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(want) {
		t.Fatalf("%s holds %v, want %v", dir, entries, want)
	}
	for i, entry := range entries {
		if entry.Name() != want[i] {
			t.Errorf("%s holds %v, want %v", dir, entries, want)
		}
	}
}

func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	mustWrite(t, path, "12345")
	for _, limit := range []int{5, 6, 1 << 20} {
		if got, err := ReadFile(path, limit); err != nil || string(got) != "12345" {
			t.Errorf("limit %d: %q, %v", limit, got, err)
		}
	}
	for _, limit := range []int{0, 4} {
		if got, err := ReadFile(path, limit); !errors.Is(err, ErrTooLarge) || got != nil {
			t.Errorf("limit %d: %q, %v", limit, got, err)
		}
	}
	if _, err := ReadFile(filepath.Join(dir, "missing"), 5); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
	if _, err := ReadFile(dir, 5); !errors.Is(err, ErrNotRegular) {
		t.Errorf("directory: %v", err)
	}
	empty := filepath.Join(dir, "empty")
	mustWrite(t, empty, "")
	if got, err := ReadFile(empty, 5); err != nil || len(got) != 0 {
		t.Errorf("empty file: %q, %v", got, err)
	}
}

// A file can grow after its size was checked.
func TestReadAllDoesNotTrustTheReportedSize(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789"), 1000)
	for _, hint := range []int{0, 1, 9_999, 10_000} {
		for name, r := range map[string]io.Reader{
			"normal":       bytes.NewReader(data),
			"one byte":     iotest.OneByteReader(bytes.NewReader(data)),
			"data and EOF": iotest.DataErrReader(bytes.NewReader(data)),
		} {
			if got, err := readAll(r, hint, len(data)); err != nil || !bytes.Equal(got, data) {
				t.Errorf("%s, hint %d: %d bytes, %v", name, hint, len(got), err)
			}
		}
		if got, err := readAll(bytes.NewReader(data), hint, len(data)-1); !errors.Is(err, ErrTooLarge) || got != nil {
			t.Errorf("hint %d: %d bytes, %v", hint, len(got), err)
		}
	}
	broken := errors.New("broken disk")
	if got, err := readAll(iotest.ErrReader(broken), 10, 10); !errors.Is(err, broken) || got != nil {
		t.Errorf("read error: %q, %v", got, err)
	}
}

func TestWriteFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	if err := WriteFile(path, []byte("first"), false); err != nil {
		t.Fatal(err)
	}
	checkContent(t, path, "first")
	checkPrivate(t, path, false)

	if err := WriteFile(path, []byte("second"), false); !errors.Is(err, fs.ErrExist) {
		t.Errorf("err = %v", err)
	}
	checkContent(t, path, "first")

	if err := WriteFile(path, []byte("third"), true); err != nil {
		t.Fatal(err)
	}
	checkContent(t, path, "third")
	checkPrivate(t, path, false)

	if err := WriteFile(filepath.Join(dir, "new"), nil, true); err != nil {
		t.Errorf("overwrite of a missing file: %v", err)
	}
	checkEntries(t, dir, "file", "new")
}

func TestWriteFileFailures(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing", "file")
	for _, overwrite := range []bool{false, true} {
		if err := WriteFile(missing, []byte("x"), overwrite); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("missing directory: %v", err)
		}
	}
	// A directory cannot be replaced by a file; the temporary file must go.
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(target, "keep"), "x")
	if err := WriteFile(target, []byte("x"), true); err == nil {
		t.Error("replaced a directory")
	}
	checkEntries(t, dir, "target")
	checkEntries(t, target, "keep")
}

// Writing through a link could change a file elsewhere.
func TestWriteFileDoesNotFollowLinks(t *testing.T) {
	dir := t.TempDir()
	victim, link := filepath.Join(dir, "victim"), filepath.Join(dir, "link")
	mustWrite(t, victim, "original")
	if err := os.Symlink(victim, link); err != nil {
		t.Skipf("symbolic links are not available: %v", err)
	}
	if err := WriteFile(link, []byte("x"), false); !errors.Is(err, fs.ErrExist) {
		t.Errorf("err = %v", err)
	}
	if err := WriteFile(link, []byte("new"), true); err != nil {
		t.Fatal(err)
	}
	checkContent(t, victim, "original")
	checkContent(t, link, "new")
}

func TestCreateFiles(t *testing.T) {
	files := []File{{"payload.vsb", []byte("p")}, {"share-1.vss", []byte("s")}}
	parent := t.TempDir()
	dir := filepath.Join(parent, "a", "b")
	created, err := CreateFiles(dir, files)
	if err != nil {
		t.Fatal(err)
	}
	checkEntries(t, dir, "payload.vsb", "share-1.vss")
	checkContent(t, filepath.Join(dir, "share-1.vss"), "s")
	checkPrivate(t, dir, true)
	checkPrivate(t, filepath.Join(dir, "payload.vsb"), false)

	// A second bundle must not touch the first one.
	if _, err := CreateFiles(dir, []File{{"new", nil}, {"payload.vsb", []byte("x")}}); !errors.Is(err, fs.ErrExist) {
		t.Errorf("err = %v", err)
	}
	checkEntries(t, dir, "payload.vsb", "share-1.vss")
	checkContent(t, filepath.Join(dir, "payload.vsb"), "p")

	if err := created.Remove(); err != nil {
		t.Fatal(err)
	}
	checkEntries(t, filepath.Dir(dir))
}

func TestCreateFilesKeepsExistingDirectory(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "other"), "x")
	created, err := CreateFiles(dir, []File{{"share-1.vss", nil}})
	if err != nil {
		t.Fatal(err)
	}
	checkEntries(t, dir, "other", "share-1.vss")
	if err := created.Remove(); err != nil {
		t.Fatal(err)
	}
	checkEntries(t, dir, "other")
}

func TestCreateFilesInFolders(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "out")
	files := []File{{"top", []byte("t")}, {"a/1", []byte("1")}, {"a/2", []byte("2")}, {"b/1", []byte("3")}}
	created, err := CreateFiles(dir, files)
	if err != nil {
		t.Fatal(err)
	}
	checkEntries(t, dir, "a", "b", "top")
	checkEntries(t, filepath.Join(dir, "a"), "1", "2")
	if got, err := os.ReadFile(filepath.Join(dir, "b", "1")); err != nil || string(got) != "3" {
		t.Errorf("read %q, %v", got, err)
	}
	if err := created.Remove(); err != nil {
		t.Error(err)
	}
	checkEntries(t, parent)

	// An existing folder is never filled up, and everything else is undone.
	if err := os.MkdirAll(filepath.Join(dir, "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateFiles(dir, files); !errors.Is(err, fs.ErrExist) {
		t.Errorf("err = %v", err)
	}
	checkEntries(t, dir, "b")
	checkEntries(t, filepath.Join(dir, "b"))
	checkNothingPending(t)
}

func TestCreateFilesRejectsUnsafeNames(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "out")
	for _, name := range []string{"", ".", "..", "../x", "/x", "a/", "a/..", "../a/b", "a/b/c", "a//b"} {
		if _, err := CreateFiles(dir, []File{{"ok", nil}, {name, nil}}); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
	checkEntries(t, parent)
}

func TestCreateFilesFailsIfPathIsAFile(t *testing.T) {
	parent := t.TempDir()
	file := filepath.Join(parent, "file")
	mustWrite(t, file, "x")
	for _, dir := range []string{file, filepath.Join(file, "sub"), filepath.Join(file, "sub", "sub")} {
		if _, err := CreateFiles(dir, []File{{"a", nil}}); err == nil {
			t.Errorf("created files in %s", dir)
		}
	}
	checkEntries(t, parent, "file")
	checkContent(t, file, "x")
}

func TestFormatSize(t *testing.T) {
	for n, want := range map[int]string{5: "5 bytes", 4096: "4096 bytes", 100 << 20: "100 MiB", 1<<20 + 1: "1048577 bytes"} {
		if got := formatSize(n); got != want {
			t.Errorf("formatSize(%d) = %q, want %q", n, got, want)
		}
	}
}
