package storage

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	filePerm = 0o600
	dirPerm  = 0o700
)

// WriteFile atomically writes a file that only the current user can access. An
// existing file is replaced only if overwrite is set; otherwise the error
// matches fs.ErrExist. The path never holds partially written data.
func WriteFile(path string, data []byte, overwrite bool) error {
	if overwrite {
		return replaceFile(path, data)
	}
	if err := createFile(path, data); err != nil {
		return err
	}
	pending.Lock()
	defer pending.Unlock()
	forget(path)
	return nil
}

// createFile writes a new file and leaves it on the pending list.
func createFile(path string, data []byte) error {
	// Reserve the name. Unlike a hard link, this also works on FAT and exFAT,
	// which are common on USB drives.
	_, err := createPending(func() (entry, error) {
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, filePerm) //nolint:gosec // The user chooses the path.
		if err != nil {
			return entry{}, err
		}
		if err := file.Close(); err != nil {
			return entry{}, errors.Join(err, os.Remove(path))
		}
		return entry{path: path}, nil
	})
	if err != nil {
		return err
	}
	if err := replaceFile(path, data); err != nil {
		return errors.Join(err, removeNow(path))
	}
	return nil
}

func replaceFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	temp, err := createPending(func() (entry, error) {
		file, err := os.CreateTemp(dir, ".vaultshare-*.tmp") // Created with mode 0600.
		if err != nil {
			return entry{}, err
		}
		return entry{path: file.Name(), file: file}, nil
	})
	if err != nil {
		return err
	}
	if err := writeAndClose(temp.file, data); err != nil {
		return errors.Join(err, removeNow(temp.path))
	}
	if err := rename(temp.path, path); err != nil {
		return errors.Join(err, removeNow(temp.path))
	}
	syncDir(dir)
	return nil
}

func rename(from, to string) error {
	pending.Lock()
	defer pending.Unlock()
	if err := os.Rename(from, to); err != nil {
		return err
	}
	forget(from)
	return nil
}

func writeAndClose(file *os.File, data []byte) error {
	// Restrict access before the file holds any data.
	err := restrictToUser(file.Name(), false)
	if err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

// File is a file to be created by CreateFiles.
type File struct {
	Name string // May contain one new folder, as in "folder/file".
	Data []byte
}

// Created lists what CreateFiles made. Until Keep is called, the files are
// provisional: Abort removes them.
type Created struct {
	paths []string // The directory comes first if it is new.
}

// CreateFiles writes all files into dir or none of them. It creates the
// directory if needed and never overwrites anything. The caller must finish
// with Keep or Remove.
func CreateFiles(dir string, files []File) (*Created, error) {
	for _, file := range files {
		folder, name, nested := strings.Cut(file.Name, "/")
		if !validName(folder) || nested && !validName(name) {
			return nil, fmt.Errorf("invalid file name %q", file.Name)
		}
	}
	created := &Created{}
	if err := os.MkdirAll(filepath.Dir(dir), dirPerm); err != nil {
		return nil, err
	}
	if err := created.addFolder(dir); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, errors.Join(err, created.Remove())
	}
	folders := map[string]bool{}
	for _, file := range files {
		if folder, _, nested := strings.Cut(file.Name, "/"); nested && !folders[folder] {
			folders[folder] = true
			if err := created.addFolder(filepath.Join(dir, folder)); err != nil {
				return nil, errors.Join(err, created.Remove())
			}
		}
		path := filepath.Join(dir, filepath.FromSlash(file.Name))
		if err := createFile(path, file.Data); err != nil {
			return nil, errors.Join(err, created.Remove())
		}
		created.paths = append(created.paths, path)
	}
	return created, nil
}

func validName(name string) bool {
	return name == filepath.Base(name) && filepath.IsLocal(name) && name != "."
}

// addFolder creates a folder for the current user. It must not exist yet.
func (c *Created) addFolder(path string) error {
	_, err := createPending(func() (entry, error) { return entry{path: path}, os.Mkdir(path, dirPerm) })
	if err != nil {
		return err
	}
	c.paths = append(c.paths, path)
	return restrictToUser(path, true)
}

// Keep makes the files permanent.
func (c *Created) Keep() {
	pending.Lock()
	defer pending.Unlock()
	forget(c.paths...)
}

// Remove deletes everything that CreateFiles created. Files added to the
// directory by others are kept.
func (c *Created) Remove() error { return removeNow(c.paths...) }
