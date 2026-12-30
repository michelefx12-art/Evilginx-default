package core

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
)

var (
	reHtmlComment   = regexp.MustCompile(`(?s)<!--.*?-->`)
	reWsBetweenTags = regexp.MustCompile(`>\s+<`)
)

// ObfuscateJS transforms a script based on level:
//
// off    : no change
// low    : minify (strip blank lines + comments, trim each line)
// medium : low + base64 eval wrapper
// high   : medium with randomized var name (per call)
//
// The medium/high wrappers use eval(atob("...")) which defeats static string
// matching against the source. Dynamic analysis still sees behaviour.
func ObfuscateJS(script, level string) string {
	switch strings.ToLower(level) {
	case "", "off":
		return script
	case "low":
		return minifyJS(script)
	case "medium":
		return wrapEvalBase64(minifyJS(script), false)
	case "high", "ultra":
		return wrapEvalBase64(minifyJS(script), true)
	default:
		return script
	}
}

func minifyJS(s string) string {
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "//") {
			continue
		}
		out = append(out, t)
	}
	return strings.Join(out, "\n")
}

func wrapEvalBase64(js string, randomVar bool) string {
	b64 := base64.StdEncoding.EncodeToString([]byte(js))
	if !randomVar {
		return `eval(atob("` + b64 + `"));`
	}
	varName := randIdent(8)
	return `(function(){var ` + varName + `=atob("` + b64 + `");eval(` + varName + `);})();`
}

func randIdent(n int) string {
	b := make([]byte, n/2+1)
	if _, err := rand.Read(b); err != nil {
		return "_x"
	}
	h := hex.EncodeToString(b)
	return "_" + h[:n]
}

// ObfuscateHTML strips HTML comments and collapses whitespace between tags.
// Safe to apply on any HTML body — no-ops on non-HTML (no comment matches).
func ObfuscateHTML(body []byte) []byte {
	s := reHtmlComment.ReplaceAllString(string(body), "")
	s = reWsBetweenTags.ReplaceAllString(s, "><")
	return []byte(s)
}
