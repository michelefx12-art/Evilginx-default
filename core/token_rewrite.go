package core

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
)

const tokenMapCap = 500

// mintToken generates a random /r/<hex> path for realFull and registers
// token -> realFull in the session. Returns the token path.
func mintToken(s *Session, realFull string) string {
	if s == nil {
		return ""
	}
	if s.Tokens == nil {
		s.Tokens = make(map[string]string)
	}
	if len(s.Tokens) >= tokenMapCap {
		s.Tokens = make(map[string]string)
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	token := hex.EncodeToString(b)
	s.Tokens[token] = realFull
	return "/r/" + token
}

// resolveToken checks if path is /r/<token> and returns the real full path
// (including any query string) from the session's token map.
func resolveToken(s *Session, path string) (string, bool) {
	if s == nil || s.Tokens == nil {
		return "", false
	}
	if !strings.HasPrefix(path, "/r/") {
		return "", false
	}
	token := strings.TrimPrefix(path, "/r/")
	if token == "" {
		return "", false
	}
	real, ok := s.Tokens[token]
	return real, ok
}
