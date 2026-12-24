package ssh

import (
	"crypto/ed25519"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"
)

func newKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestHostKeyCheck(t *testing.T) {
	const addr = "example.com:2222"
	file := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(file, []byte("# no newline at the end"), 0600); err != nil {
		t.Fatal(err)
	}
	remote := &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 2222}
	key := newKey(t)

	verify := func(key ssh.PublicKey, answer bool) (asked bool, err error) {
		callback, _, err := hostKeyCheck(file, addr, func(string, string) bool {
			asked = true
			return answer
		})
		if err != nil {
			t.Fatal(err)
		}
		return asked, callback(addr, remote, key)
	}

	if asked, err := verify(key, false); !asked || err == nil {
		t.Fatalf("a declined key must be refused, asked %t, err %v", asked, err)
	}
	if asked, err := verify(key, true); !asked || err != nil {
		t.Fatalf("a confirmed key must be accepted, asked %t, err %v", asked, err)
	}
	if asked, err := verify(key, false); asked || err != nil {
		t.Fatalf("a stored key must be accepted silently, asked %t, err %v", asked, err)
	}
	if asked, err := verify(newKey(t), true); asked || err == nil {
		t.Fatalf("a changed key must be refused without asking, asked %t, err %v", asked, err)
	}

	_, algorithms, err := hostKeyCheck(file, addr, nil)
	if err != nil || !slices.Equal(algorithms, []string{ssh.KeyAlgoED25519}) {
		t.Fatalf("got algorithms %v, %v", algorithms, err)
	}
}
