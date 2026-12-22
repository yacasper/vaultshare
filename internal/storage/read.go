// Package storage reads and writes files that may hold sensitive data.
package storage

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/yacasper/vaultshare/internal/crypto"
)

var (
	// ErrTooLarge means that a file exceeds the caller's limit.
	ErrTooLarge = errors.New("file is too large")
	// ErrNotRegular means that a path names a directory, device or pipe.
	ErrNotRegular = errors.New("not a regular file")
)

// ReadFile reads a regular file of at most limit bytes. The limit applies to
// the data actually read, not to the size the file system reports.
func ReadFile(path string, limit int) ([]byte, error) {
	// Check before opening too, because opening a pipe can block forever.
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w", path, ErrNotRegular)
	}
	file, err := os.Open(path) //nolint:gosec // The user chooses the path.
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	data, err := readAll(file, int(min(info.Size(), int64(limit))), limit)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return data, nil
}

// ReadAll reads at most limit bytes from a stream.
func ReadAll(r io.Reader, limit int) ([]byte, error) {
	return readAll(r, min(limit, 4096), limit)
}

func formatSize(n int) string {
	if n >= 1<<20 && n%(1<<20) == 0 {
		return fmt.Sprintf("%d MiB", n>>20)
	}
	return fmt.Sprintf("%d bytes", n)
}

// readAll works like io.ReadAll with a limit, but wipes the buffers it outgrows
// because they may hold a secret.
func readAll(r io.Reader, sizeHint, limit int) ([]byte, error) {
	// One spare byte detects the end of the file without growing the buffer.
	buf := make([]byte, 0, sizeHint+1)
	for {
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if len(buf) > limit {
			crypto.Wipe(buf)
			return nil, fmt.Errorf("%w: the limit is %s", ErrTooLarge, formatSize(limit))
		}
		if errors.Is(err, io.EOF) {
			return buf, nil
		}
		if err != nil {
			crypto.Wipe(buf)
			return nil, err
		}
		if len(buf) == cap(buf) {
			grown := make([]byte, len(buf), 2*cap(buf)+512)
			copy(grown, buf)
			crypto.Wipe(buf)
			buf = grown
		}
	}
}
