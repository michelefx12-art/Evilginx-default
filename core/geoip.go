package core

import (
"fmt"
"net"
"path/filepath"
"strings"

"github.com/oschwald/geoip2-golang"
"github.com/sys/engine/log"
)

type GeoInfo struct {
IP          string
CountryCode string
Country     string
City        string
ASN         uint
ASNOrg      string
IsVPN       bool
IsProxy     bool
IsHosting   bool
IsTor       bool
}

type GeoIP struct {
country  *geoip2.Reader
city     *geoip2.Reader
asn      *geoip2.Reader
anon     *geoip2.Reader
blockCC  map[string]bool
blockVPN bool
}

func NewGeoIP(dir string, blockCC []string, blockVPN bool) (*GeoIP, error) {
g := &GeoIP{blockCC: map[string]bool{}, blockVPN: blockVPN}
for _, cc := range blockCC {
if cc = strings.ToUpper(strings.TrimSpace(cc)); cc != "" {
g.blockCC[cc] = true
}
}
open := func(names ...string) *geoip2.Reader {
for _, n := range names {
r, err := geoip2.Open(filepath.Join(dir, n))
if err == nil {
return r
}
}
return nil
}
g.country = open("GeoLite2-Country.mmdb", "GeoIP2-Country.mmdb")
g.city = open("GeoLite2-City.mmdb", "GeoIP2-City.mmdb")
g.asn = open("GeoLite2-ASN.mmdb", "GeoIP2-ASN.mmdb")
g.anon = open("GeoIP2-Anonymous-IP.mmdb")
if g.country == nil && g.city == nil {
return nil, fmt.Errorf("geoip: no country/city database in %s", dir)
}
log.Info("geoip: loaded from %s (anon-db=%v)", dir, g.anon != nil)
return g, nil
}

func (g *GeoIP) Lookup(remoteAddr string) GeoInfo {
host := remoteAddr
if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
host = h
}
gi := GeoInfo{IP: host}
ip := net.ParseIP(host)
if ip == nil {
return gi
}
if g.country != nil {
if c, err := g.country.Country(ip); err == nil {
gi.CountryCode = c.Country.IsoCode
gi.Country = c.Country.Names["en"]
}
}
if g.city != nil {
if c, err := g.city.City(ip); err == nil {
if gi.CountryCode == "" {
gi.CountryCode = c.Country.IsoCode
gi.Country = c.Country.Names["en"]
}
gi.City = c.City.Names["en"]
}
}
if g.asn != nil {
if a, err := g.asn.ASN(ip); err == nil {
gi.ASN = a.AutonomousSystemNumber
gi.ASNOrg = a.AutonomousSystemOrganization
}
}
if g.anon != nil {
if a, err := g.anon.AnonymousIP(ip); err == nil {
gi.IsVPN = a.IsAnonymousVPN
gi.IsProxy = a.IsPublicProxy || a.IsResidentialProxy
gi.IsHosting = a.IsHostingProvider
gi.IsTor = a.IsTorExitNode
}
} else if gi.ASNOrg != "" {
gi.IsHosting = looksLikeDatacenter(gi.ASNOrg)
if gi.IsHosting {
gi.IsVPN = true
}
}
return gi
}

func looksLikeDatacenter(org string) bool {
o := strings.ToLower(org)
for _, k := range []string{"hosting", "cloud", "vpn", "proxy", "datacenter", "data center",
"digitalocean", "ovh", "hetzner", "linode", "vultr", "contabo", "amazon", "aws",
"google", "microsoft", "azure", "oracle", "leaseweb", "choopa", "m247", "quadranet", "colocation"} {
if strings.Contains(o, k) {
return true
}
}
return false
}

func (g *GeoIP) Blocked(gi GeoInfo) bool {
if len(g.blockCC) > 0 && gi.CountryCode != "" && g.blockCC[gi.CountryCode] {
return true
}
if g.blockVPN && (gi.IsVPN || gi.IsProxy || gi.IsHosting || gi.IsTor) {
return true
}
return false
}

func (p *HttpProxy) geoLookup(remoteAddr string) (GeoInfo, bool) {
if p.cfg.GetGeoIPDir() == "" {
return GeoInfo{}, false
}
if p.geoip == nil {
g, err := NewGeoIP(p.cfg.GetGeoIPDir(), p.cfg.GetBlockCountries(), p.cfg.GetBlockVPN())
if err != nil {
log.Error("geoip: %s", err)
p.cfg.SetGeoIPDir("")
return GeoInfo{}, false
}
p.geoip = g
}
return p.geoip.Lookup(remoteAddr), true
}

func (p *HttpProxy) geoBlocked(remoteAddr string) (GeoInfo, bool) {
gi, ok := p.geoLookup(remoteAddr)
if !ok || p.geoip == nil {
return GeoInfo{}, false
}
return gi, p.geoip.Blocked(gi)
}
