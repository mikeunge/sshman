package helpers

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestEncryptDecrypt(t *testing.T) {
	enc, err := EncryptString("s3cret", "key")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecryptString(enc, "key"); err != nil || got != "s3cret" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := DecryptString(enc, "wrong"); err == nil {
		t.Fatal("wrong key must fail")
	}
}

// profiles encrypted before v2.0.0 must stay readable
func TestDecryptLegacy(t *testing.T) {
	enc := legacyEncrypt(t, "s3cret", "key")
	if got, err := DecryptString(enc, "key"); err != nil || got != "s3cret" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := DecryptString(enc, "wrong"); err == nil {
		t.Fatal("wrong key must fail")
	}
}

func TestDecryptPlaintextFails(t *testing.T) {
	for _, data := range []string{"", "ab", "hunter2", "v2:", "v2:abcd", "-----BEGIN OPENSSH PRIVATE KEY-----"} {
		if _, err := DecryptString(data, "key"); err == nil {
			t.Errorf("%q must fail", data)
		}
	}
}

func TestSplitHostPort(t *testing.T) {
	valid := map[string]struct {
		host string
		port uint16
	}{
		"example.com":      {"example.com", 22},
		"example.com:2222": {"example.com", 2222},
		"myserver":         {"myserver", 22},
		"db.internal":      {"db.internal", 22},
		"10.0.0.1:23":      {"10.0.0.1", 23},
		"::1":              {"::1", 22},
		"[::1]:2222":       {"::1", 2222},
	}
	for in, want := range valid {
		if host, port, err := SplitHostPort(in); err != nil || host != want.host || port != want.port {
			t.Errorf("%q: got %q %d %v", in, host, port, err)
		}
	}
	for _, in := range []string{"", ":22", "https://example.com", "user@host", "host:0", "host:70000", "host:abc", "-host"} {
		if _, _, err := SplitHostPort(in); err == nil {
			t.Errorf("%q must fail", in)
		}
	}
}

// legacyEncrypt writes the format used before v2.0.0.
func legacyEncrypt(t *testing.T, data, password string) string {
	t.Helper()
	key := sha256.Sum256([]byte(password))
	aesGCM, err := newGCM(key[:])
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, nonceSize)
	return hex.EncodeToString(aesGCM.Seal(nonce, nonce, []byte(data), nil))
}
