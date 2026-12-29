package core

import (
"crypto/tls"
"os"
"path/filepath"
"strings"
"sync"

"github.com/sys/engine/log"
)

var (
wildcardOnce sync.Once
wildcardCert *tls.Certificate
)

// initWildcardCert loads ~/.config/crt/wildcard/{fullchain,privkey}.pem once.
// Missing files are not an error — wildcard mode becomes a no-op.
func initWildcardCert() {
home, err := os.UserHomeDir()
if err != nil {
return
}
base := filepath.Join(home, ".config", "crt", "wildcard")
certFile := filepath.Join(base, "fullchain.pem")
keyFile := filepath.Join(base, "privkey.pem")

if _, err := os.Stat(certFile); err != nil {
return
}
if _, err := os.Stat(keyFile); err != nil {
return
}

c, err := tls.LoadX509KeyPair(certFile, keyFile)
if err != nil {
log.Error("wildcard: load failed: %s", err)
return
}
wildcardCert = &c
log.Info("wildcard: loaded %s", certFile)
}

// GetWildcardCert returns the loaded wildcard cert, or nil if not present.
func GetWildcardCert() *tls.Certificate {
wildcardOnce.Do(initWildcardCert)
return wildcardCert
}

// matchesWildcard reports whether serverName is covered by a *.baseDomain wildcard.
// Wildcard certs cover exactly one label: login.example.com matches,
// a.b.example.com does not.
func matchesWildcard(serverName, baseDomain string) bool {
if baseDomain == "" || serverName == "" {
return false
}
if serverName == baseDomain {
return true
}
if !strings.HasSuffix(serverName, "."+baseDomain) {
return false
}
rest := strings.TrimSuffix(serverName, "."+baseDomain)
return !strings.Contains(rest, ".")
}

// wildcardAwareGetCertificate is the tls.Config.GetCertificate hook.
// When wildcard mode is enabled and SNI matches, returns the wildcard cert;
// otherwise falls through to certmagic (per-host ACME).
func (p *HttpProxy) wildcardAwareGetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
if p.cfg.GetWildcards() {
if wc := GetWildcardCert(); wc != nil {
if matchesWildcard(hello.ServerName, p.cfg.GetBaseDomain()) {
return wc, nil
}
}
}
return p.crt_db.magic.GetCertificate(hello)
}

// reloadWildcard resets the wildcard cert cache so the next GetWildcardCert()
// re-reads from disk. Call after issuing a fresh cert.
func reloadWildcard() {
wildcardOnce = sync.Once{}
wildcardCert = nil
}
