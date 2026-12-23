package cli

import (
	"errors"
	"io"
	"os"

	"golang.org/x/term"
)

const (
	keyCtrlD  = 4
	keyEscape = 27
)

// choose asks for a number from 1 to n, where n is at most 9. In a terminal, a
// single key press is enough, and all other keys are ignored.
func (e *env) choose(n int) (int, error) {
	const question = "Select option"
	if e.readKey != nil {
		_, _ = io.WriteString(e.errOut, question+": ")
		choice, err := e.readKey(n)
		if err != nil {
			e.note("")
			return 0, err
		}
		e.note("%d", choice)
		return choice, nil
	}
	for {
		answer, err := e.ask(question, "")
		if err != nil {
			return 0, err
		}
		if len(answer) == 1 && answer[0] >= '1' && int(answer[0]-'0') <= n {
			return int(answer[0] - '0'), nil
		}
		e.note("Please enter a number from 1 to %d.", n)
	}
}

// readKey waits for a key from 1 to n without waiting for Enter.
func readKey(n int, interrupt func()) (int, error) {
	restore, err := rawInput()
	if err != nil {
		return 0, err
	}
	defer restore()
	return parseKey(keyboard{Reader: os.Stdin, interrupt: interrupt}, n)
}

// rawInput delivers every key at once and without echo until restore is called.
func rawInput() (restore func(), err error) {
	fd := int(os.Stdin.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return nil, err
	}
	reset := func() { _ = term.Restore(fd, state) }
	terminalCleanup.Store(&reset)
	return func() {
		reset()
		terminalCleanup.Store(nil)
	}, nil
}

// parseKey returns the first digit from 1 to n. It skips the sequences of
// special keys, because they can contain digits: Delete sends ESC [ 3 ~.
func parseKey(r io.Reader, n int) (int, error) {
	const (
		plain = iota
		escaped
		sequence
		lastByte
	)
	state := plain
	var b [1]byte
	for {
		count, err := r.Read(b[:])
		if count == 0 {
			if errors.Is(err, io.EOF) {
				err = errCancelled
			}
			if err != nil {
				return 0, err
			}
			continue
		}
		key := b[0]
		switch {
		case state == sequence:
			if key >= '@' && key <= '~' {
				state = plain
			}
		case state == lastByte:
			state = plain
		case state == escaped && key == '[':
			state = sequence
		case state == escaped && key == 'O':
			state = lastByte
		case key == keyEscape:
			state = escaped
		case key == keyCtrlD:
			return 0, errCancelled
		case key >= '1' && int(key-'0') <= n:
			return int(key - '0'), nil
		default:
			state = plain
		}
	}
}
