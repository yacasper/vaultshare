package storage

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const (
	filePerm = 0o600
	dirPerm  = 0o700
)

// WriteFile atomically writes a file that only the current user can access. An
// existing file is replaced only if overwrite is set; otherwise the error
// matches fs.ErrExist. The path never holds partially written data.
func WriteFile(path string, data []byte, overwrite bool) error {
	if !overwrite {
		// Reserve the name. Unlike a hard link, this also works on FAT and
		// exFAT, which are common on USB drives.
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, filePerm) //nolint:gosec // The user chooses the path.
		if err != nil {
			return err
		}
		if err := file.Close(); err != nil {
			return errors.Join(err, os.Remove(path))
		}
	}
	if err := replaceFile(path, data); err != nil {
		if !overwrite {
			err = errors.Join(err, os.Remove(path))
		}
		return err
	}
	return nil
}

func replaceFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".vaultshare-*.tmp") // Created with mode 0600.
	if err != nil {
		return err
	}
	if err := writeAndClose(temp, data); err != nil {
		return errors.Join(err, os.Remove(temp.Name()))
	}
	if err := os.Rename(temp.Name(), path); err != nil {
		return errors.Join(err, os.Remove(temp.Name()))
	}
	syncDir(dir)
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
	Name string
	Data []byte
}

// Created lists what CreateFiles made, so that it can be undone.
type Created struct {
	files []string
	dir   string // Empty if the directory already existed.
}

// CreateFiles writes all files into dir or none of them. It creates the
// directory if needed and never overwrites anything.
func CreateFiles(dir string, files []File) (*Created, error) {
	for _, file := range files {
		if file.Name != filepath.Base(file.Name) || !filepath.IsLocal(file.Name) || file.Name == "." {
			return nil, fmt.Errorf("invalid file name %q", file.Name)
		}
	}
	created := &Created{}
	if err := os.MkdirAll(filepath.Dir(dir), dirPerm); err != nil {
		return nil, err
	}
	switch err := os.Mkdir(dir, dirPerm); {
	case err == nil:
		created.dir = dir
		if err := restrictToUser(dir, true); err != nil {
			return nil, errors.Join(err, created.Remove())
		}
	case !errors.Is(err, fs.ErrExist):
		return nil, err
	}
	for _, file := range files {
		path := filepath.Join(dir, file.Name)
		if err := WriteFile(path, file.Data, false); err != nil {
			return nil, errors.Join(err, created.Remove())
		}
		created.files = append(created.files, path)
	}
	return created, nil
}

// Remove deletes everything that CreateFiles created. Files added to the
// directory by others are kept.
func (c *Created) Remove() error {
	var errs []error
	for _, path := range c.files {
		errs = append(errs, os.Remove(path))
	}
	if c.dir != "" {
		errs = append(errs, os.Remove(c.dir))
	}
	return errors.Join(errs...)
}
