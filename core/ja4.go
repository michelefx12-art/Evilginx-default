package core

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

type Ja4Fingerprint struct {
	Raw     string
	A       string
	B       string
	C       string
	ALPN    string
	Version uint16
}

func ja4IsGrease(v uint16) bool { return (v & 0x0f0f) == 0x0a0a }
func ja4Hex4(v uint16) string   { return fmt.Sprintf("%04x", v) }

// ComputeJA4 parses a raw TLS ClientHello record (record header included)
// and returns the FoxIO JA4 fingerprint (a_b_c).
func ComputeJA4(b []byte) (*Ja4Fingerprint, error) {
	if len(b) < 5 || b[0] != 0x16 {
		return nil, fmt.Errorf("ja4: not a TLS handshake record")
	}
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	if recLen < 4 || len(b) < 5+recLen {
		return nil, fmt.Errorf("ja4: truncated record")
	}
	hs := b[5 : 5+recLen]
	if hs[0] != 0x01 {
		return nil, fmt.Errorf("ja4: not a ClientHello")
	}
	hl := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hl < 41 || len(hs) < 4+hl {
		return nil, fmt.Errorf("ja4: truncated ClientHello")
	}
	ch := hs[4 : 4+hl]

	legacyVer := binary.BigEndian.Uint16(ch[0:2])
	pos := 2 + 32
	if pos >= len(ch) {
		return nil, fmt.Errorf("ja4: short hello")
	}
	sidLen := int(ch[pos])
	pos += 1 + sidLen
	if pos+2 > len(ch) {
		return nil, fmt.Errorf("ja4: short hello")
	}
	csLen := int(binary.BigEndian.Uint16(ch[pos : pos+2]))
	pos += 2
	if pos+csLen > len(ch) {
		return nil, fmt.Errorf("ja4: short hello")
	}
	ciphers := make([]uint16, 0, csLen/2)
	for i := 0; i+2 <= csLen; i += 2 {
		ciphers = append(ciphers, binary.BigEndian.Uint16(ch[pos+i:pos+i+2]))
	}
	pos += csLen
	if pos >= len(ch) {
		return nil, fmt.Errorf("ja4: short hello")
	}
	cmLen := int(ch[pos])
	pos += 1 + cmLen
	if pos+2 > len(ch) {
		return nil, fmt.Errorf("ja4: short hello")
	}
	extLen := int(binary.BigEndian.Uint16(ch[pos : pos+2]))
	pos += 2
	end := pos + extLen
	if end > len(ch) {
		end = len(ch)
	}

	var exts []uint16
	var sigAlgs []uint16
	var supVers []uint16
	hasSNI := false
	alpnFirst := ""

	for pos+4 <= end {
		et := binary.BigEndian.Uint16(ch[pos : pos+2])
		el := int(binary.BigEndian.Uint16(ch[pos+2 : pos+4]))
		pos += 4
		if pos+el > end {
			break
		}
		data := ch[pos : pos+el]
		pos += el
		exts = append(exts, et)
		switch et {
		case 0x0000:
			if len(data) >= 5 && data[2] == 0 {
				nl := int(binary.BigEndian.Uint16(data[3:5]))
				if nl > 0 && 5+nl <= len(data) {
					hasSNI = true
				}
			}
		case 0x0010:
			if len(data) >= 3 {
				p := 2
				l := int(data[p])
				p++
				if l > 0 && p+l <= len(data) {
					alpnFirst = string(data[p : p+l])
				}
			}
		case 0x000d:
			if len(data) >= 2 {
				n := int(binary.BigEndian.Uint16(data[:2]))
				p := 2
				for i := 0; i+2 <= n && p+2 <= len(data); i += 2 {
					sigAlgs = append(sigAlgs, binary.BigEndian.Uint16(data[p:p+2]))
					p += 2
				}
			}
		case 0x002b:
			if len(data) >= 1 {
				n := int(data[0])
				p := 1
				for i := 0; i+2 <= n && p+2 <= len(data); i += 2 {
					supVers = append(supVers, binary.BigEndian.Uint16(data[p:p+2]))
					p += 2
				}
			}
		}
	}

	ver := legacyVer
	if len(supVers) > 0 {
		best := uint16(0)
		for _, v := range supVers {
			if ja4IsGrease(v) {
				continue
			}
			if v > best {
				best = v
			}
		}
		if best != 0 {
			ver = best
		}
	}
	verStr := "00"
	switch ver {
	case 0x0304:
		verStr = "13"
	case 0x0303:
		verStr = "12"
	case 0x0302:
		verStr = "11"
	case 0x0301:
		verStr = "10"
	}

	cc := 0
	var cHex []string
	for _, c := range ciphers {
		if ja4IsGrease(c) {
			continue
		}
		cc++
		cHex = append(cHex, ja4Hex4(c))
	}
	ec := 0
	var eHex []string
	for _, e := range exts {
		if ja4IsGrease(e) {
			continue
		}
		ec++
		if e == 0x0000 || e == 0x0010 {
			continue
		}
		eHex = append(eHex, ja4Hex4(e))
	}
	if cc > 99 {
		cc = 99
	}
	if ec > 99 {
		ec = 99
	}

	sni := "i"
	if hasSNI {
		sni = "d"
	}
	alpn := "00"
	if alpnFirst != "" {
		clean := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
				return r
			}
			return -1
		}, strings.ToLower(alpnFirst))
		if len(clean) >= 2 {
			alpn = string(clean[0]) + string(clean[len(clean)-1])
		}
	}

	sort.Strings(cHex)
	sort.Strings(eHex)

	hB := sha256.Sum256([]byte(strings.Join(cHex, ",")))
	B := hex.EncodeToString(hB[:])[:12]

	cInput := strings.Join(eHex, ",")
	if len(sigAlgs) > 0 {
		sHex := make([]string, 0, len(sigAlgs))
		for _, s := range sigAlgs {
			sHex = append(sHex, ja4Hex4(s))
		}
		cInput += "_" + strings.Join(sHex, ",")
	}
	hC := sha256.Sum256([]byte(cInput))
	C := hex.EncodeToString(hC[:])[:12]

	A := fmt.Sprintf("t%s%s%02d%02d%s", verStr, sni, cc, ec, alpn)
	return &Ja4Fingerprint{Raw: A + "_" + B + "_" + C, A: A, B: B, C: C, ALPN: alpnFirst, Version: ver}, nil
}

// ── phishlet ja4: block ────────────────────────────────────────

type Ja4Match struct {
	B string `mapstructure:"b" yaml:"b" json:"b"`
	R string `mapstructure:"r" yaml:"r" json:"r"`
}

func (m *Ja4Match) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var s string
	if err := unmarshal(&s); err == nil {
		m.B = s
		return nil
	}
	var raw map[string]string
	if err := unmarshal(&raw); err != nil {
		return err
	}
	m.B = raw["b"]
	m.R = raw["r"]
	return nil
}

type Ja4Config struct {
	Allow []Ja4Match `yaml:"allow" mapstructure:"allow"`
	Deny  []Ja4Match `yaml:"deny" mapstructure:"deny"`
}

func ja4MatchList(list []Ja4Match, fp *Ja4Fingerprint) bool {
	raw := strings.ToLower(fp.Raw)
	for _, m := range list {
		if m.B != "" && strings.Contains(raw, strings.ToLower(m.B)) {
			return true
		}
		if m.R != "" {
			if re, err := regexp.Compile(m.R); err == nil && re.MatchString(fp.Raw) {
				return true
			}
		}
	}
	return false
}

// Match returns true when the fingerprint is allowed to proceed.
// If allow is defined -> whitelist mode (only matching fps pass).
func (c *Ja4Config) Match(fp *Ja4Fingerprint) bool {
	if c == nil || fp == nil {
		return true
	}
	if len(c.Allow) > 0 {
		return ja4MatchList(c.Allow, fp)
	}
	if len(c.Deny) > 0 && ja4MatchList(c.Deny, fp) {
		return false
	}
	return true
}
