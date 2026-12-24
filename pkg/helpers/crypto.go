package helpers

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	// values without this prefix were written before v2.0.0: unsalted sha256 as key
	v2Prefix  = "v2:"
	saltSize  = 16
	nonceSize = 12
	tagSize   = 16
)

var errNotEncrypted = errors.New("data is not in an encrypted format")

// EncryptString encrypts data with AES-GCM, the key is derived from the password with argon2id.
func EncryptString(data string, password string) (string, error) {
	prefix := make([]byte, saltSize+nonceSize)
	if _, err := rand.Read(prefix); err != nil {
		return "", err
	}
	salt, nonce := prefix[:saltSize], prefix[saltSize:]

	aesGCM, err := newGCM(deriveKey(password, salt))
	if err != nil {
		return "", err
	}
	return v2Prefix + hex.EncodeToString(aesGCM.Seal(prefix, nonce, []byte(data), nil)), nil
}

func DecryptString(data string, password string) (string, error) {
	enc, isV2, err := parseEncrypted(data)
	if err != nil {
		return "", err
	}

	var key []byte
	if isV2 {
		key = deriveKey(password, enc[:saltSize])
		enc = enc[saltSize:]
	} else {
		sum := sha256.Sum256([]byte(password))
		key = sum[:]
	}

	aesGCM, err := newGCM(key)
	if err != nil {
		return "", err
	}
	plaintext, err := aesGCM.Open(nil, enc[:nonceSize], enc[nonceSize:], nil)
	if err != nil {
		return "", errors.New("wrong encryption key")
	}
	return string(plaintext), nil
}

// IsEncrypted reports if data has the format EncryptString (of any version) writes.
func IsEncrypted(data string) bool {
	_, _, err := parseEncrypted(data)
	return err == nil
}

func parseEncrypted(data string) (enc []byte, isV2 bool, err error) {
	raw, isV2 := strings.CutPrefix(data, v2Prefix)
	minSize := nonceSize + tagSize
	if isV2 {
		minSize += saltSize
	}
	if enc, err = hex.DecodeString(raw); err != nil || len(enc) < minSize {
		return nil, isV2, errNotEncrypted
	}
	return enc, isV2, nil
}

func deriveKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 1, 64*1024, 4, 32)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
