//go:build !windows

package ssh

import (
	"os"
	"os/signal"
	"syscall"
)

func notifyResize(winch chan<- os.Signal) {
	signal.Notify(winch, syscall.SIGWINCH)
}
