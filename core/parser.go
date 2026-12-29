package core

import (
    "crypto/rc4"
    "encoding/base64"
    "encoding/json"
    "fmt"
)

type Parser struct {
    // TODO fill from p.X grep
}

// -----------------------------------------------------------------------------
// Lure parameter crypto
//
// Two on-wire formats are handled:
//
//   1. AES-256-GCM (current):
//      base64url( 0x02 | salt[16] | nonce[12] | ct )
//      plaintext inside is either JSON (from encryptParams) or URL-encoded
//      query (from terminal.createPhishUrl), depending on which producer made
//      the value. decryptParams handles both.
//
//   2. Legacy RC4 (pre-phase-1):
//      <8-char alphanum>+base64url( CRC byte | rc4(plaintext) )
//      CRC is the sum of plaintext bytes mod 256. Plaintext again may be
//      JSON or URL-encoded.
//
// Both paths share the same key (cfg.GetLureEncKey()) and converge on
// package-level EncryptLureParams / DecryptLureParams from terminal.go.
// -----------------------------------------------------------------------------

// encryptParams marshals params to JSON and encrypts with AES-256-GCM.
package core

func (p *Parser) encryptParams(params map[string]string) (string, error) {
	b, err := json.Marshal(params)
	if err != nil {
		return "", err
	}
	return EncryptLureParams([]byte(p.config.GetLureEncKey()), b)
}

// decryptParams tries AES-GCM first, then legacy RC4. Plaintext can be JSON
// (from encryptParams) or URL-encoded (from terminal.createPhishUrl) — both
// are normalized to map[string]string by parseParamsPlaintext.
func (p *Parser) decryptParams(s string) (map[string]string, error) {
	secret := []byte(p.config.GetLureEncKey())

	if b, err := DecryptLureParams(secret, s); err == nil {
		return parseParamsPlaintext(b)
	}

	if b, err := p.decryptParamsLegacy(s); err == nil {
		return parseParamsPlaintext(b)
	}

	return nil, fmt.Errorf("lure: unable to decrypt (tried AES-GCM and legacy RC4)")
}

// decryptParamsLegacy handles the pre-phase-1 format:
//
//   <8-char alphanum key> + base64url( CRC byte | rc4(plaintext) )
//
// where CRC = sum of plaintext bytes mod 256.
func (p *Parser) decryptParamsLegacy(s string) ([]byte, error) {
	if len(s) < 8+4 {
		return nil, fmt.Errorf("lure: legacy payload too short")
	}

	encKey := s[:8]
	rest := s[8:]

	raw, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return nil, fmt.Errorf("lure: legacy base64: %w", err)
	}
	if len(raw) < 2 {
		return nil, fmt.Errorf("lure: legacy payload truncated")
	}

	crc := raw[0]
	ciphertext := raw[1:]

	c, err := rc4.NewCipher([]byte(encKey))
	if err != nil {
		return nil, fmt.Errorf("lure: legacy rc4 init: %w", err)
	}

	plain := make([]byte, len(ciphertext))
	c.XORKeyStream(plain, ciphertext)

	var computed byte
	for _, b := range plain {
		computed += b
	}
	if computed != crc {
		return nil, fmt.Errorf("lure: legacy CRC mismatch (got 0x%02x, want 0x%02x)", computed, crc)
	}

	return plain, nil
}

// parseParamsPlaintext normalizes decrypted bytes to map[string]string.
// Tries JSON first (encryptParams producer), falls back to URL-encoded query
// (createPhishUrl producer).
func parseParamsPlaintext(b []byte) (map[string]string, error) {
	var m map[string]string
	if err := json.Unmarshal(b, &m); err == nil {
		return m, nil
	}

	vals, err := url.ParseQuery(string(b))
	if err != nil {
		return nil, fmt.Errorf("lure: plaintext is neither JSON nor URL query: %w", err)
	}

	out := make(map[string]string, len(vals))
	for k, v := range vals {
		if len(v) > 0 {
			out[k] = v[0]
		}
	}
	return out, nil
}
