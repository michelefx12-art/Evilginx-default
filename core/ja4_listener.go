package core

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/sys/engine/log"
)

var (
	ja4Mu     sync.RWMutex
	ja4ByAddr = map[string]*Ja4Fingerprint{}
)

func GetJa4ForAddr(remoteAddr string) (*Ja4Fingerprint, bool) {
	ja4Mu.RLock()
	fp, ok := ja4ByAddr[remoteAddr]
	ja4Mu.RUnlock()
	return fp, ok
}

func setJa4ForAddr(addr string, fp *Ja4Fingerprint) {
	ja4Mu.Lock()
	if len(ja4ByAddr) > 16384 {
		ja4ByAddr = map[string]*Ja4Fingerprint{}
	}
	ja4ByAddr[addr] = fp
	ja4Mu.Unlock()
}

func delJa4ForAddr(addr string) {
	ja4Mu.Lock()
	delete(ja4ByAddr, addr)
	ja4Mu.Unlock()
}

type ja4Listener struct{ net.Listener }

func newJa4Listener(ln net.Listener) net.Listener { return &ja4Listener{ln} }

type ja4Conn struct {
	net.Conn
	r    io.Reader
	addr string
}

func (c *ja4Conn) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *ja4Conn) Close() error {
	delJa4ForAddr(c.addr)
	return c.Conn.Close()
}

func (l *ja4Listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	addr := c.RemoteAddr().String()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReaderSize(c, 16384)
	hdr, err := br.Peek(5)
	if err != nil || hdr[0] != 0x16 {
		c.SetReadDeadline(time.Time{})
		return &ja4Conn{Conn: c, r: br, addr: addr}, nil
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	total := 5 + recLen
	if total > 16384 {
		total = 16384
	}
	buf := make([]byte, total)
	n, rerr := io.ReadFull(br, buf)
	c.SetReadDeadline(time.Time{})
	if rerr == nil || rerr == io.ErrUnexpectedEOF {
		if fp, e := ComputeJA4(buf[:n]); e == nil {
			setJa4ForAddr(addr, fp)
			log.Debug("ja4: %s -> %s", addr, fp.Raw)
		}
	}
	var replay io.Reader = br
	if n > 0 {
		replay = io.MultiReader(bytes.NewReader(buf[:n]), br)
	}
	return &ja4Conn{Conn: c, r: replay, addr: addr}, nil
}

// checkJa4 evaluates the phishlet's ja4: block for this request's connection.
// Returns (true, "") when allowed, (false, reason) when the fingerprint is denied.
func (p *HttpProxy) checkJa4(remoteAddr, host string) (bool, string) {
	if !p.cfg.GetJa4Enabled() {
		return true, ""
	}
	fp, ok := GetJa4ForAddr(remoteAddr)
	if !ok {
		return true, ""
	}
	h := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h = hh
	}
	pl := p.getPhishletByPhishHost(strings.ToLower(h))
	if pl == nil || pl.Ja4 == nil {
		return true, ""
	}
	if !pl.Ja4.Match(fp) {
		return false, "ja4 " + fp.Raw
	}
	return true, ""
}
