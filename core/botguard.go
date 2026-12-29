package core

import (
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/kgretzky/evilginx2/log"
)

type Botguard struct {
	cfg    *Config
	ipHits map[string]*ipActivity
	mtx    sync.Mutex
}

type ipActivity struct {
	paths map[string]int64
}

var botUARegex = regexp.MustCompile(`(?i)headless|phantomjs|selenium|webdriver|puppeteer|playwright|crawl|bot|spider|slurp|python-requests|python-urllib|curl/|wget/|java/|go-http-client|postman|nmap|masscan|zgrab|nikto|sqlmap|nessus|msie 6|trident/4`)

var staticAssetExtensions = map[string]bool{
	".js": true, ".css": true, ".png": true, ".jpg": true, ".jpeg": true,
	".gif": true, ".svg": true, ".ico": true, ".woff": true, ".woff2": true,
	".ttf": true, ".webp": true, ".map": true, ".wasm": true, ".avif": true,
}

const (
	velocityWindowSeconds = 30
	velocityPathThreshold = 20
	maxTrackedIPs         = 4096
)

func NewBotguard(cfg *Config) *Botguard {
	return &Botguard{cfg: cfg, ipHits: make(map[string]*ipActivity)}
}

func isStaticAssetPath(path string) bool {
	p := strings.ToLower(path)
	for ext := range staticAssetExtensions {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

func isDocumentNavigation(req *http.Request) bool {
	if req.Method != "GET" {
		return false
	}
	dest := req.Header.Get("Sec-Fetch-Dest")
	return dest == "document" || dest == "iframe"
}

func (b *Botguard) Check(ip string, req *http.Request, whitelisted bool) (bool, string) {
	if whitelisted {
		return false, ""
	}
	if isStaticAssetPath(req.URL.Path) {
		return false, ""
	}
	ua := req.Header.Get("User-Agent")
	if strings.TrimSpace(ua) == "" {
		return true, "empty user-agent"
	}
	if botUARegex.MatchString(ua) {
		return true, "automation user-agent"
	}
	if isDocumentNavigation(req) {
		if req.Header.Get("Accept") == "" {
			return true, "missing header Accept"
		}
		if req.Header.Get("Accept-Language") == "" {
			return true, "missing header Accept-Language"
		}
	}
	if b.checkVelocity(ip, req.URL.Path) {
		return true, "high path velocity"
	}
	return false, ""
}

func (b *Botguard) checkVelocity(ip, path string) bool {
	b.mtx.Lock()
	defer b.mtx.Unlock()
	if len(b.ipHits) > maxTrackedIPs {
		b.ipHits = make(map[string]*ipActivity)
	}
	now := time.Now().Unix()
	act, ok := b.ipHits[ip]
	if !ok {
		act = &ipActivity{paths: make(map[string]int64)}
		b.ipHits[ip] = act
	}
	cutoff := now - velocityWindowSeconds
	for p, ts := range act.paths {
		if ts < cutoff {
			delete(act.paths, p)
		}
	}
	act.paths[path] = now
	return len(act.paths) > velocityPathThreshold
}

func (b *Botguard) logBlock(reason, ip, host string) {
	log.Warning("botguard: blocked %s (%s) -> %s", ip, reason, host)
}
