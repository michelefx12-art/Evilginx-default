package core

import (
	"crypto/aes"
	"crypto/cipher"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"

	"golang.org/x/crypto/pbkdf2"
)

// -----------------------------------------------------------------------------
// Lure parameter encryption
//
// Wire format (AES-256-GCM):
//   base64url( 0x02 | salt[16] | nonce[12] | ciphertext+tag )
//
// Key derivation:
//   PBKDF2-HMAC-SHA256(secret, salt, 100000, 32) -> 32-byte AES key
//
// The same secret (cfg.GetLureEncKey()) is used by:
//   - terminal.createPhishUrl  -> EncryptLureParams(secret, URL-encoded query)
//   - Parser.encryptParams     -> EncryptLureParams(secret, JSON blob)
//   - Parser.decryptParams     -> DecryptLureParams, falls through to
//                                 Parser.decryptParamsLegacy on failure
// -----------------------------------------------------------------------------

const (
	lureCipherVersion = 0x02
	lureSaltLen       = 16
	lureNonceLen      = 12
	lureKeyLen        = 32
	lurePBKDF2Iter    = 100000
)

// EncryptLureParams produces base64url( 0x02 | salt | nonce | ct+tag ).
func EncryptLureParams(secret []byte, plain []byte) (string, error) {
	salt := make([]byte, lureSaltLen)
	if _, err := io.ReadFull(crand.Reader, salt); err != nil {
		return "", fmt.Errorf("lure: salt: %w", err)
	}

	key := pbkdf2.Key(secret, salt, lurePBKDF2Iter, lureKeyLen, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("lure: aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("lure: gcm: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(crand.Reader, nonce); err != nil {
		return "", fmt.Errorf("lure: nonce: %w", err)
	}

	ct := gcm.Seal(nil, nonce, plain, nil)

	out := make([]byte, 0, 1+lureSaltLen+len(nonce)+len(ct))
	out = append(out, lureCipherVersion)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, ct...)

	return base64.RawURLEncoding.EncodeToString(out), nil
}

// DecryptLureParams reverses EncryptLureParams. Returns an error for any
// payload that is not the current AES-GCM format — the caller is expected
// to try legacy RC4 as a fallback.
func DecryptLureParams(secret []byte, s string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("lure: base64: %w", err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("lure: empty payload")
	}
	if raw[0] != lureCipherVersion {
		return nil, fmt.Errorf("lure: unsupported version 0x%02x", raw[0])
	}
	if len(raw) < 1+lureSaltLen+lureNonceLen {
		return nil, fmt.Errorf("lure: truncated payload")
	}

	salt := raw[1 : 1+lureSaltLen]
	nonce := raw[1+lureSaltLen : 1+lureSaltLen+lureNonceLen]
	ct := raw[1+lureSaltLen+lureNonceLen:]

	key := pbkdf2.Key(secret, salt, lurePBKDF2Iter, lureKeyLen, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("lure: aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("lure: gcm: %w", err)
	}

	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("lure: gcm open: %w", err)
	}
	return plain, nil
}

// maskLureKey returns the first 8 chars of the key + ellipsis for terminal
// display so the full secret never lands in scrollback.
func maskLureKey(k string) string {
	if len(k) <= 8 {
		return "****"
	}
	return k[:8] + "..."
}
