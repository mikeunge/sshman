package ssh

import "os"

// shortcut: Windows has no SIGWINCH, so resizes are not forwarded; poll term.GetSize if Windows gets supported
func notifyResize(chan<- os.Signal) {}
