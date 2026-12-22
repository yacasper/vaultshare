//go:build unix

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// An interrupted split must leave nothing behind, whatever it was doing.
func TestInterruptedSplitLeavesNothing(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, bytes.Repeat([]byte("x"), 10<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		signal os.Signal
		files  int // Send the signal once this many files exist.
		usb    bool
	}{
		"directory just created": {os.Interrupt, 0, false},
		"payload":                {syscall.SIGTERM, 1, false},
		"some shares":            {os.Interrupt, 20, false},
		"many shares":            {syscall.SIGHUP, 120, false},
		"folders for holders":    {os.Interrupt, 5, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			parent := t.TempDir()
			dir := filepath.Join(parent, "bundle")
			cmd := exec.CommandContext(t.Context(), os.Args[0], "split", "--file", secret, "-n", "255", "-o", dir)
			if tt.usb {
				cmd.Args = append(cmd.Args, "--usb", "-n", "20")
			}
			cmd.Env = append(os.Environ(), runMainEnv+"=1")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(time.Millisecond) {
				if entries, err := os.ReadDir(dir); err == nil && len(entries) >= tt.files {
					break
				}
				if time.Now().After(deadline) {
					_ = cmd.Process.Kill()
					t.Fatal("no output files appeared")
				}
			}
			if err := cmd.Process.Signal(tt.signal); err != nil {
				t.Fatal(err)
			}
			_ = cmd.Wait() // The exit code is checked below.
			if code := cmd.ProcessState.ExitCode(); code != 9 || !bytes.Contains(stderr.Bytes(), []byte("Cancelled.")) {
				t.Errorf("exit code %d: %s", code, stderr.String())
			}
			if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
				t.Errorf("left behind: %v, %v", entries, err)
			}
		})
	}
}
