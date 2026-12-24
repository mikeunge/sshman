package ssh

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net"
	"testing"

	"golang.org/x/crypto/ssh"
)

// startServer accepts the password "s3cret" and presents all given host keys.
func startServer(t *testing.T, keys ...any) string {
	t.Helper()
	config := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if string(password) != "s3cret" {
			return nil, errors.New("wrong password")
		}
		return nil, nil
	}}
	for _, key := range keys {
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		config.AddHostKey(signer)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go ssh.NewServerConn(conn, config)
		}
	}()
	return listener.Addr().String()
}

func TestConnectVerifiesHost(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	_, edKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	connect := func(addr string, trust bool) (asked bool, err error) {
		server := SSHServer{User: "u", Host: addr, ConfirmHostKey: func(string, string) bool {
			asked = true
			return trust
		}}
		if err = server.ConnectSSHServerWithPassword("s3cret"); err == nil {
			server.Client.Close()
		}
		return asked, err
	}

	addr := startServer(t, edKey, ecKey)
	if asked, err := connect(addr, false); !asked || err == nil {
		t.Fatalf("declined host: asked %t, err %v", asked, err)
	}
	if asked, err := connect(addr, true); !asked || err != nil {
		t.Fatalf("new host: asked %t, err %v", asked, err)
	}
	if asked, err := connect(addr, false); asked || err != nil {
		t.Fatalf("known host: asked %t, err %v", asked, err)
	}
}

// only the ed25519 key is stored, the server also offers ecdsa which Go would prefer
func TestConnectUsesStoredKeyType(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	_, edKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	addr := startServer(t, edKey, ecKey)

	file, err := knownHostsFile()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(edKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := addKnownHost(file, addr, signer.PublicKey()); err != nil {
		t.Fatal(err)
	}

	server := SSHServer{User: "u", Host: addr}
	if err := server.ConnectSSHServerWithPassword("s3cret"); err != nil {
		t.Fatal(err)
	}
	server.Client.Close()
}
