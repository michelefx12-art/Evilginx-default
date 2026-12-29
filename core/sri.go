package core

import "regexp"

var (
reIntegrityAttr   = regexp.MustCompile(`(?i)\s+integrity\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
reCrossoriginAttr = regexp.MustCompile(`(?i)\s+crossorigin(\s*=\s*("[^"]*"|'[^']*'|[^\s>]+))?`)
)

// StripSriAttributes removes integrity/crossorigin attributes so rewritten
// JS/CSS loads without SRI mismatch errors. HTML only.
func StripSriAttributes(body []byte) []byte {
body = reIntegrityAttr.ReplaceAll(body, []byte(""))
body = reCrossoriginAttr.ReplaceAll(body, []byte(""))
return body
}
