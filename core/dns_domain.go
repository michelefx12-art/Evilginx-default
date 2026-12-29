package core

import (
"context"
"crypto/ecdsa"
"crypto/rsa"
"crypto/tls"
"crypto/x509"
"encoding/pem"
"fmt"
"os"
"path/filepath"
"time"

"github.com/caddyserver/certmagic"
"github.com/libdns/cloudflare"
"github.com/libdns/libdns"
"github.com/sys/engine/log"
)

// DomainConfig holds DNS provider config for a base domain.
type DomainConfig struct {
Provider    string            `mapstructure:"provider" json:"provider" yaml:"provider"`
Credentials map[string]string `mapstructure:"credentials" json:"credentials" yaml:"credentials"`
}

// dnsProvider is the interface certmagic's DNS-01 solver needs.
type dnsProvider interface {
libdns.RecordAppender
libdns.RecordDeleter
libdns.RecordGetter
}

// buildDNSProvider constructs a libdns provider from config.
func buildDNSProvider(cfg *DomainConfig) (dnsProvider, error) {
switch cfg.Provider {
case "cloudflare":
token := cfg.Credentials["api_token"]
if token == "" {
return nil, fmt.Errorf("cloudflare: api_token is required")
}
return &cloudflare.Provider{APIToken: token}, nil
default:
return nil, fmt.Errorf("dns provider %q not supported", cfg.Provider)
}
}

// IssueWildcardCert obtains a wildcard cert via DNS-01 for domain and
// writes ~/.config/crt/wildcard/{fullchain,privkey}.pem for the loader.
func IssueWildcardCert(domain string, cfg *DomainConfig) error {
provider, err := buildDNSProvider(cfg)
if err != nil {
return err
}

home, err := os.UserHomeDir()
if err != nil {
return err
}

certmagicDir := filepath.Join(home, ".config", "certmagic-dns01")
if err := os.MkdirAll(certmagicDir, 0700); err != nil {
return err
}

storage := &certmagic.FileStorage{Path: certmagicDir}

var magicConfig *certmagic.Config
cache := certmagic.NewCache(certmagic.CacheOptions{
GetConfigForCert: func(cert certmagic.Certificate) (*certmagic.Config, error) {
return magicConfig, nil
},
})

dnsSolver := &certmagic.DNS01Solver{
	DNSProvider:        provider,
	PropagationTimeout: 120 * time.Second,
	TTL:                30 * time.Second,
}

issuer := &certmagic.ACMEIssuer{
CA:          certmagic.LetsEncryptProductionCA,
Email:       "admin@" + domain,
DNS01Solver: dnsSolver,
Agreed:      true,
}

magicConfig = certmagic.New(cache, certmagic.Config{
Storage: storage,
Issuers: []certmagic.Issuer{issuer},
})

ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
defer cancel()

if err := magicConfig.ManageSync(ctx, []string{domain, "*." + domain}); err != nil {
return fmt.Errorf("certmagic ManageSync: %w", err)
}

cert, err := magicConfig.GetCertificate(&tls.ClientHelloInfo{ServerName: domain})
if err != nil {
// fallback: try the wildcard name
cert, err = magicConfig.GetCertificate(&tls.ClientHelloInfo{ServerName: "*." + domain})
if err != nil {
return fmt.Errorf("GetCertificate: %w", err)
}
}

if err := writeWildcardPEM(cert, home); err != nil {
return err
}

reloadWildcard()
log.Info("wildcard: issued cert for %s via %s", domain, cfg.Provider)
return nil
}

// writeWildcardPEM writes the tls.Certificate to ~/.config/crt/wildcard/.
func writeWildcardPEM(cert *tls.Certificate, home string) error {
dir := filepath.Join(home, ".config", "crt", "wildcard")
if err := os.MkdirAll(dir, 0700); err != nil {
return err
}

var certPEM []byte
for _, der := range cert.Certificate {
certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{
Type:  "CERTIFICATE",
Bytes: der,
})...)
}

var keyPEM []byte
switch k := cert.PrivateKey.(type) {
case *rsa.PrivateKey:
keyPEM = pem.EncodeToMemory(&pem.Block{
Type:  "RSA PRIVATE KEY",
Bytes: x509.MarshalPKCS1PrivateKey(k),
})
case *ecdsa.PrivateKey:
b, err := x509.MarshalECPrivateKey(k)
if err != nil {
return err
}
keyPEM = pem.EncodeToMemory(&pem.Block{
Type:  "EC PRIVATE KEY",
Bytes: b,
})
default:
return fmt.Errorf("unsupported private key type: %T", cert.PrivateKey)
}

if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), certPEM, 0600); err != nil {
return err
}
if err := os.WriteFile(filepath.Join(dir, "privkey.pem"), keyPEM, 0600); err != nil {
return err
}
return nil
}
