package ssh

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// knownHostsFile returns the path of ~/.ssh/known_hosts and creates the file if it is missing.
func knownHostsFile() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	path := filepath.Join(home, ".ssh", "known_hosts")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "", err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0600)
	if err != nil {
		return "", err
	}
	return path, file.Close()
}

// hostKeyCheck returns the callback that verifies addr against the known_hosts file, and the
// key algorithms to request. Without those the server may present a key type that is not in the
// file, which looks like a changed key.
// shortcut: hosts trusted only through @cert-authority lines are refused, extend knownAlgorithms if needed
func hostKeyCheck(file, addr string, confirm func(host, fingerprint string) bool) (ssh.HostKeyCallback, []string, error) {
	check, err := knownhosts.New(file)
	if err != nil {
		return nil, nil, err
	}
	algorithms, err := knownAlgorithms(check, addr)
	if err != nil {
		return nil, nil, err
	}

	callback := func(host string, remote net.Addr, key ssh.PublicKey) error {
		err := check(host, remote, key)
		var keyErr *knownhosts.KeyError
		if !errors.As(err, &keyErr) {
			return err
		}

		name := knownhosts.Normalize(host)
		fingerprint := ssh.FingerprintSHA256(key)
		if len(keyErr.Want) > 0 {
			return fmt.Errorf("host key of %s has changed (now %s), someone may be intercepting the connection. If the change is expected, run: ssh-keygen -R '%s'", name, fingerprint, name)
		}
		if confirm == nil || !confirm(name, fingerprint) {
			return fmt.Errorf("host key of %s is not trusted", name)
		}
		return addKnownHost(file, host, key)
	}
	return callback, algorithms, nil
}

// knownAlgorithms returns the algorithms of the keys stored for addr, nil if there are none.
func knownAlgorithms(check ssh.HostKeyCallback, addr string) ([]string, error) {
	// a throw-away key never matches, so the error lists all stored keys
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	probe, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}

	var keyErr *knownhosts.KeyError
	if !errors.As(check(addr, &net.TCPAddr{}, probe), &keyErr) {
		return nil, nil
	}
	var algorithms []string
	for _, known := range keyErr.Want {
		if known.Key.Type() == ssh.KeyAlgoRSA {
			algorithms = append(algorithms, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
		}
		algorithms = append(algorithms, known.Key.Type())
	}
	return algorithms, nil
}

func addKnownHost(path, host string, key ssh.PublicKey) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	line := knownhosts.Line([]string{host}, key) + "\n"
	if len(data) > 0 && !bytes.HasSuffix(data, []byte("\n")) {
		line = "\n" + line
	}

	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	_, err = file.WriteString(line)
	return errors.Join(err, file.Close())
}
