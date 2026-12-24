package ssh

import (
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/mikeunge/sshman/pkg/helpers"
	"github.com/mikeunge/sshman/pkg/logger"
	"golang.org/x/crypto/ssh"
)

const dialTimeout = 20 * time.Second

type SSHServer struct {
	User string
	Host string // host or host:port
	// ConfirmHostKey decides if the key of a host that is not in known_hosts gets trusted
	ConfirmHostKey func(host, fingerprint string) bool
	Client         *ssh.Client
	Logger         *logger.Logger
	SessionID      string
}

func (s *SSHServer) ConnectSSHServerWithPrivateKey(privateKey []byte) error {
	signer, err := ssh.ParsePrivateKey(privateKey)
	if err != nil {
		s.Logger.LogError("Failed to parse private key", "connect", s.SessionID, err)
		return err
	}
	return s.dial(ssh.PublicKeys(signer))
}

func (s *SSHServer) ConnectSSHServerWithPassword(password string) error {
	return s.dial(ssh.Password(password))
}

func (s *SSHServer) dial(auth ssh.AuthMethod) error {
	host, port, err := helpers.SplitHostPort(s.Host)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(host, strconv.Itoa(int(port)))

	file, err := knownHostsFile()
	if err != nil {
		return fmt.Errorf("cannot open known_hosts: %v", err)
	}
	callback, algorithms, err := hostKeyCheck(file, addr, s.ConfirmHostKey)
	if err != nil {
		return fmt.Errorf("cannot read known_hosts: %v", err)
	}

	s.Client, err = ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:              s.User,
		Auth:              []ssh.AuthMethod{auth},
		Timeout:           dialTimeout,
		HostKeyCallback:   callback,
		HostKeyAlgorithms: algorithms,
	})
	if err != nil {
		s.Logger.LogError("Failed to establish SSH connection", "connect", s.SessionID, err)
		return err
	}
	s.Logger.Log(logger.INFO, "SSH connection established", "connect", s.SessionID)
	return nil
}
