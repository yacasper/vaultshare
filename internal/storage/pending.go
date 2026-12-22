package storage

import (
	"errors"
	"os"
	"slices"
	"sync"
)

// pending lists files and directories that must not outlive an interrupted
// operation. The lock is held while a path is created, renamed or removed, so
// the list always matches the disk.
var pending struct {
	sync.Mutex
	entries []entry
}

type entry struct {
	path string
	file *os.File // Open file, if any. Windows cannot remove open files.
}

// Abort removes everything that unfinished operations have written. It never
// lets another operation continue, so the program must exit right after it.
func Abort() {
	pending.Lock() // Never unlocked.
	removePending()
}

// removePending removes the newest entries first, so directories come last.
func removePending() {
	for _, e := range slices.Backward(pending.entries) {
		if e.file != nil {
			_ = e.file.Close()
		}
		_ = os.Remove(e.path) // The program is exiting; nobody can handle this.
	}
	pending.entries = nil
}

// createPending creates and registers a path in one step.
func createPending(create func() (entry, error)) (entry, error) {
	pending.Lock()
	defer pending.Unlock()
	e, err := create()
	if err == nil {
		pending.entries = append(pending.entries, e)
	}
	return e, err
}

// forget drops paths from the list. The caller must hold the lock.
func forget(paths ...string) {
	pending.entries = slices.DeleteFunc(pending.entries, func(e entry) bool {
		return slices.Contains(paths, e.path)
	})
}

// removeNow removes paths, newest first, and drops them from the list.
func removeNow(paths ...string) error {
	pending.Lock()
	defer pending.Unlock()
	var errs []error
	for _, path := range slices.Backward(paths) {
		errs = append(errs, os.Remove(path))
	}
	forget(paths...)
	return errors.Join(errs...)
}
