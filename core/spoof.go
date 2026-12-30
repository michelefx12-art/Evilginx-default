package core

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/elazarl/goproxy"
)

var (
	decoyMu   sync.Mutex
	decoyBody []byte
	decoyAt   time.Time
	decoySrc  string
)

const decoyTTL = 10 * time.Minute

// fetchDecoy returns the reverse-proxied decoy page (unauth_url) with a
// <base href> injected so relative assets resolve to the decoy origin.
func (p *HttpProxy) fetchDecoy() []byte {
	u := p.cfg.general.UnauthUrl
	if u == "" {
		return nil
	}
	decoyMu.Lock()
	defer decoyMu.Unlock()
	if decoyBody != nil && decoySrc == u && time.Since(decoyAt) < decoyTTL {
		return decoyBody
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(u)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil || len(b) == 0 {
		return nil
	}
	s := string(b)
	low := strings.ToLower(s)
	if i := strings.Index(low, "<head"); i >= 0 {
		if j := strings.Index(s[i:], ">"); j >= 0 {
			at := i + j + 1
			s = s[:at] + `<base href="` + u + `">` + s[at:]
		}
	}
	decoyBody = []byte(s)
	decoySrc = u
	decoyAt = time.Now()
	return decoyBody
}

// blockRequestSpoof serves the decoy page when spoof is enabled, else blocks.
func (p *HttpProxy) blockRequestSpoof(req *http.Request) (*http.Request, *http.Response) {
	if p.cfg.GetSpoof() {
		if body := p.fetchDecoy(); body != nil {
			return req, goproxy.NewResponse(req, "text/html", http.StatusOK, string(body))
		}
	}
	return p.blockRequest(req)
}
