package ssh

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"

	"github.com/mikeunge/sshman/pkg/logger"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

// SpawnShell opens an interactive shell and blocks until it ends or ctx is cancelled.
// The optional startupCommand runs in the same terminal, before the shell.
func (s *SSHServer) SpawnShell(ctx context.Context, startupCommand string) error {
	if s.Client == nil {
		return fmt.Errorf("client is not initialized, exiting")
	}

	session, err := s.Client.NewSession()
	if err != nil {
		return fmt.Errorf("cannot open new session: %v", err)
	}
	defer session.Close()

	stop := context.AfterFunc(ctx, func() { s.Client.Close() })
	defer stop()

	fd := int(os.Stdin.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return fmt.Errorf("terminal make raw: %s", err)
	}
	defer term.Restore(fd, state)

	// subscribe before reading the initial size, so no resize is lost in between
	winch := make(chan os.Signal, 1)
	notifyResize(winch)
	defer func() {
		signal.Stop(winch)
		close(winch)
	}()

	w, h, err := term.GetSize(fd)
	if err != nil {
		return fmt.Errorf("terminal get size: %s", err)
	}

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}

	termType := os.Getenv("TERM")
	if termType == "" {
		termType = "xterm-256color"
	}

	s.Logger.Log(logger.DEBUG, fmt.Sprintf("Requesting PTY with TERM=%s, dimensions: %dx%d", termType, h, w), "connect", s.SessionID)
	if err := session.RequestPty(termType, h, w, modes); err != nil {
		return fmt.Errorf("session xterm: %s", err)
	}

	session.Stdout = os.Stdout
	session.Stderr = os.Stderr
	session.Stdin = os.Stdin

	if startupCommand == "" {
		err = session.Shell()
	} else {
		// newline instead of ";", so commands ending in "&" or a comment work too
		err = session.Start(startupCommand + "\nexec $SHELL -l")
	}
	if err != nil {
		return fmt.Errorf("session shell: %s", err)
	}

	go forwardResize(winch, func() (int, int, error) { return term.GetSize(fd) }, session.WindowChange)

	err = session.Wait()
	// the exit status is the one of the last remote command, not an error of the connection
	var exitErr *ssh.ExitError
	if err == nil || errors.As(err, &exitErr) || ctx.Err() != nil {
		return nil
	}
	return fmt.Errorf("ssh: %s", err)
}

// forwardResize sends the current terminal size to the remote PTY on every signal, until winch is closed.
func forwardResize(winch <-chan os.Signal, getSize func() (w, h int, err error), windowChange func(h, w int) error) {
	for range winch {
		if w, h, err := getSize(); err == nil {
			// a failed send means the session is gone, session.Wait reports that
			_ = windowChange(h, w)
		}
	}
}
