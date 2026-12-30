package core

import (
	"regexp"
	"strings"
)

var reUrl = regexp.MustCompile(`https?://[^\s"'<>)]+`)

// ApplyUrlRewrites runs after sub_filters. For every absolute URL whose host
// is a phished host, apply the phishlet's path remap table. When s != nil,
// mint a random /r/<token> per URL instead of the static rw.To string.
func (p *HttpProxy) ApplyUrlRewrites(pl *Phishlet, body []byte, s *Session) []byte {
	if !p.cfg.GetUrlRewrite() {
		return body
	}
	if len(pl.UrlRewrites) == 0 {
		return body
	}
	baseDomain := strings.ToLower(p.cfg.GetBaseDomain())
	return reUrl.ReplaceAllFunc(body, func(m []byte) []byte {
		u := string(m)
		idx := strings.Index(u, "://")
		if idx < 0 {
			return m
		}
		rest := u[idx+3:]
		slash := strings.IndexByte(rest, '/')
		if slash < 0 {
			return m
		}
		host, path := rest[:slash], rest[slash:]

		if baseDomain != "" {
			hl := strings.ToLower(host)
			if hl != baseDomain && !strings.HasSuffix(hl, "."+baseDomain) {
				return m
			}
		}

		newPath := ""
		matched := false
		for _, rw := range pl.UrlRewrites {
			if strings.HasPrefix(path, rw.From) {
				matched = true
				if s != nil {
					if tp := mintToken(s, path); tp != "" {
						newPath = tp
					} else {
						newPath = rw.To + strings.TrimPrefix(path, rw.From)
					}
				} else {
					newPath = rw.To + strings.TrimPrefix(path, rw.From)
				}
				break
			}
		}
		if !matched {
			return m
		}
		return []byte(u[:idx+3] + host + newPath)
	})
}
