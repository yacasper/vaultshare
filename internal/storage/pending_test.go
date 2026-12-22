package storage

import (
	"os"
	"path/filepath"
	"testing"
)

// abort does the same as Abort but lets later tests continue.
func abort() {
	pending.Lock()
	defer pending.Unlock()
	removePending()
}

func checkNothingPending(t *testing.T) {
	t.Helper()
	if len(pending.entries) != 0 {
		t.Errorf("still pending: %v", pending.entries)
	}
}

func TestAbortRemovesProvisionalFiles(t *testing.T) {
	parent := t.TempDir()
	existing := filepath.Join(parent, "existing")
	mustWrite(t, existing, "x")
	dir := filepath.Join(parent, "bundle")
	if _, err := CreateFiles(dir, []File{{"a", []byte("a")}, {"b", []byte("b")}, {"usb-1/c", []byte("c")}}); err != nil {
		t.Fatal(err)
	}
	abort()
	checkEntries(t, parent, "existing")
	checkNothingPending(t)
}

func TestAbortKeepsFinishedFiles(t *testing.T) {
	parent := t.TempDir()
	created, err := CreateFiles(filepath.Join(parent, "bundle"), []File{{"a", nil}})
	if err != nil {
		t.Fatal(err)
	}
	created.Keep()
	single := filepath.Join(parent, "single")
	for _, overwrite := range []bool{false, true} {
		if err := WriteFile(single, []byte("x"), overwrite); err != nil {
			t.Fatal(err)
		}
	}
	checkNothingPending(t)
	abort()
	checkEntries(t, parent, "bundle", "single")
	checkEntries(t, filepath.Join(parent, "bundle"), "a")
}

// An interruption can hit while a temporary file is still open.
func TestAbortRemovesOpenFiles(t *testing.T) {
	dir := t.TempDir()
	temp, err := createPending(func() (entry, error) {
		file, err := os.CreateTemp(dir, "x")
		return entry{path: file.Name(), file: file}, err
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := temp.file.WriteString("secret"); err != nil {
		t.Fatal(err)
	}
	abort()
	checkEntries(t, dir)
}

func TestFailuresLeaveNothingPending(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "b"), "x")
	if _, err := CreateFiles(dir, []File{{"a", nil}, {"b", nil}}); err == nil {
		t.Error("overwrote a file")
	}
	if err := WriteFile(filepath.Join(dir, "none", "x"), nil, true); err == nil {
		t.Error("wrote into a missing directory")
	}
	checkNothingPending(t)
	checkEntries(t, dir, "b")
}
