package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/yacasper/vaultshare/internal/crypto"
	"github.com/yacasper/vaultshare/internal/storage"
)

// env is everything a command needs from the outside. Results go to out;
// prompts, warnings and errors go to errOut, so that out can be piped.
type env struct {
	in           io.Reader
	out          *stickyWriter
	errOut       io.Writer
	interactive  bool // Questions can be asked and answered.
	inTerminal   bool
	outTerminal  bool
	altScreen    bool // The terminal can hide text again after showing it.
	readPassword func() ([]byte, error)
	readPath     func(prompt string) (string, error) // Line editor; nil if there is none.
	readKey      func(n int) (int, error)            // Reads one key from 1 to n; nil if impossible.
	now          func() time.Time
}

// stickyWriter remembers the first error, so that commands can print freely
// and still fail if their output was lost.
type stickyWriter struct {
	w   io.Writer
	err error
}

func (s *stickyWriter) Write(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	n, err := s.w.Write(p)
	s.err = err
	return n, err
}

// terminalCleanup restores the terminal if the program is interrupted.
var terminalCleanup atomic.Pointer[func()]

// Run executes the command line and returns the process exit code.
func Run(args []string) int {
	signals := make(chan os.Signal, 1)
	// SIGHUP means that the terminal window was closed.
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	interrupt := func() {
		storage.Abort()
		if cleanup := terminalCleanup.Load(); cleanup != nil {
			(*cleanup)()
		}
		_, _ = fmt.Fprintln(os.Stderr, "\nCancelled.")
		os.Exit(ExitCancelled)
	}
	go func() {
		<-signals
		interrupt()
	}()

	// Cobra would refuse to start after a double-click in Windows Explorer.
	cobra.MousetrapHelpText = ""

	disableCoreDumps()
	stdin, stderr := int(os.Stdin.Fd()), int(os.Stderr.Fd())
	e := &env{
		in:           os.Stdin,
		out:          &stickyWriter{w: os.Stdout},
		errOut:       os.Stderr,
		interactive:  term.IsTerminal(stdin) && term.IsTerminal(stderr),
		inTerminal:   term.IsTerminal(stdin),
		outTerminal:  term.IsTerminal(int(os.Stdout.Fd())),
		readPassword: func() ([]byte, error) { return readPassword(stdin) },
		now:          time.Now,
	}
	e.altScreen = e.interactive && os.Getenv("TERM") != "dumb" && enableEscapes(os.Stderr)
	if e.altScreen {
		e.readPath = func(prompt string) (string, error) { return readPath(prompt, interrupt) }
		e.readKey = func(n int) (int, error) { return readKey(n, interrupt) }
	}
	return e.run(args)
}

// readPassword reads a line without echo. An interrupt would otherwise leave
// the terminal with echo turned off.
func readPassword(fd int) ([]byte, error) {
	state, err := term.GetState(fd)
	if err != nil {
		return nil, err
	}
	restore := func() { _ = term.Restore(fd, state) }
	terminalCleanup.Store(&restore)
	defer terminalCleanup.Store(nil)
	return term.ReadPassword(fd)
}

func (e *env) run(args []string) int {
	root := newRootCommand(e)
	root.SetArgs(args)
	root.SetOut(e.out)
	root.SetErr(e.errOut)

	err := root.Execute()
	if err == nil {
		err = e.out.err
	}
	e.report(err)
	return exitCode(err)
}

func (e *env) report(err error) {
	if err == nil {
		return
	}
	e.note("Error: %v", err)
	if h := hint(err); h != "" {
		e.note("%s", h)
	}
}

// say prints a line of the result.
func (e *env) say(format string, args ...any) {
	_, _ = fmt.Fprintf(e.out, format+"\n", args...) // The writer remembers errors.
}

// note prints a line for the person at the terminal.
func (e *env) note(format string, args ...any) {
	// Nothing useful can be done if stderr itself is broken.
	_, _ = fmt.Fprintf(e.errOut, format+"\n", args...)
}

// readLine reads single bytes, because a buffer could swallow the beginning of
// a password that is read directly from the terminal afterwards.
func (e *env) readLine() (string, error) {
	const limit = 64 << 10
	var line []byte
	var b [1]byte
	for {
		n, err := e.in.Read(b[:])
		if n == 1 {
			if b[0] == '\n' {
				return strings.TrimSuffix(string(line), "\r"), nil
			}
			if line = append(line, b[0]); len(line) > limit {
				return "", errors.New("input line is too long")
			}
		}
		switch {
		case errors.Is(err, io.EOF) && len(line) > 0:
			return string(line), nil
		case errors.Is(err, io.EOF):
			return "", errCancelled
		case err != nil:
			return "", err
		}
	}
}

// ask returns the answer to a question, or the default for an empty answer.
func (e *env) ask(question, def string) (string, error) {
	return e.askWith(question, def, func(prompt string) (string, error) {
		_, _ = fmt.Fprint(e.errOut, prompt)
		return e.readLine()
	})
}

func (e *env) askWith(question, def string, read func(prompt string) (string, error)) (string, error) {
	if def != "" {
		question += " [" + def + "]"
	}
	line, err := read(question + ": ")
	if err != nil {
		return "", err
	}
	if line = strings.TrimSpace(line); line == "" {
		return def, nil
	}
	return line, nil
}

func (e *env) confirm(question, def string) (bool, error) {
	for {
		answer, err := e.ask(question+" (yes/no)", def)
		if err != nil {
			return false, err
		}
		switch strings.ToLower(answer) {
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
		e.note("Please answer yes or no.")
	}
}

// askLine uses the line editor if there is one.
func (e *env) askLine(question, def string) (string, error) {
	if e.readPath != nil {
		return e.askWith(question, def, e.readPath)
	}
	return e.ask(question, def)
}

// askPath accepts what terminals insert when a file is dropped into them:
// quoted paths, or paths with escaped spaces.
func (e *env) askPath(question, def string) (string, error) {
	path, err := e.askLine(question, def)
	if err != nil {
		return "", err
	}
	if n := len(path); n >= 2 && (path[0] == '"' || path[0] == '\'') && path[n-1] == path[0] {
		return path[1 : n-1], nil
	}
	if home, err := os.UserHomeDir(); err == nil && strings.HasPrefix(path, "~/") {
		path = filepath.Join(home, path[2:])
	}
	if runtime.GOOS != "windows" && strings.Contains(path, `\`) {
		if _, err := os.Lstat(path); err != nil {
			path = unescape(path)
		}
	}
	return path, nil
}

func unescape(s string) string {
	var b strings.Builder
	escaped := false
	for _, r := range s {
		if r == '\\' && !escaped {
			escaped = true
			continue
		}
		escaped = false
		b.WriteRune(r)
	}
	return b.String()
}

// askPassword reads a secret twice.
func (e *env) askPassword() ([]byte, error) {
	read := func(question string) ([]byte, error) {
		_, _ = fmt.Fprint(e.errOut, question)
		secret, err := e.readPassword()
		e.note("")
		if errors.Is(err, io.EOF) {
			err = errCancelled
		}
		return secret, err
	}
	for {
		secret, err := read("Enter secret (input is hidden): ")
		if err != nil {
			return nil, err
		}
		if len(secret) == 0 {
			e.note("The secret is empty. Try again, or press Ctrl+C to cancel.")
			continue
		}
		again, err := read("Confirm secret: ")
		same := bytes.Equal(secret, again)
		crypto.Wipe(again)
		if err == nil && same {
			return secret, nil
		}
		crypto.Wipe(secret)
		if err != nil {
			return nil, err
		}
		e.note("The secrets do not match. Try again.")
	}
}

// show displays a secret and hides it again after Enter is pressed.
func (e *env) show(secret []byte) error {
	if !printable(secret) {
		return errors.New("the secret contains control characters and cannot be shown safely; save it to a file instead")
	}
	hide := func() {}
	if e.altScreen {
		// The alternate screen is not kept in the scrollback.
		_, _ = fmt.Fprint(e.errOut, "\x1b[?1049h\x1b[H")
		hide = func() { _, _ = fmt.Fprint(e.errOut, "\x1b[2J\x1b[?1049l") }
		terminalCleanup.Store(&hide)
		defer terminalCleanup.Store(nil)
	}
	defer hide()
	e.note("Your secret:\n")
	if _, err := e.errOut.Write(secret); err != nil {
		return err
	}
	if !e.altScreen {
		e.note("\n\nThe secret stays visible in this terminal. Clear it when you are done.")
		return nil
	}
	_, _ = fmt.Fprint(e.errOut, "\n\nPress Enter to hide it. ")
	if _, err := e.readLine(); err != nil && !errors.Is(err, errCancelled) {
		return err
	}
	return nil
}

// printable rejects characters that could control the terminal or disguise the
// text. The bundle may have been made by somebody else.
func printable(text []byte) bool {
	return !bytes.ContainsFunc(text, func(r rune) bool {
		return unicode.IsControl(r) && r != '\n' && r != '\t' || unicode.Is(unicode.Bidi_Control, r)
	})
}
