package core

import (
"regexp"
"strings"
)

var reUrl = regexp.MustCompile(`https?://[^\s"'<>)]+`)

// ApplyUrlRewrites runs after sub_filters. For every absolute URL whose host
// is a phished host, apply the phishlet's path remap table.
func (p *HttpProxy) ApplyUrlRewrites(pl *Phishlet, body []byte) []byte {
if len(pl.UrlRewrites) == 0 {
return body
}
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
newPath := path
for _, rw := range pl.UrlRewrites {
if strings.HasPrefix(path, rw.From) {
newPath = rw.To + strings.TrimPrefix(path, rw.From)
break
}
}
return []byte(u[:idx+3] + host + newPath)
})
}
