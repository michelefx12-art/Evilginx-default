package core

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// UpstreamTransport wraps either an HTTP/1.1 or HTTP/2 transport,
// both dialing upstream through a uTLS ClientHello.
type UpstreamTransport struct {
	fingerprint utls.ClientHelloID
	useH2       bool
	h1          *http.Transport
	h2          *http2.Transport
	dialer      *net.Dialer
}

func NewUpstreamTransport(fingerprint string, useH2 bool) *UpstreamTransport {
	t := &UpstreamTransport{
		fingerprint: resolveFingerprint(fingerprint),
		useH2:       useH2,
		dialer:      &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second},
	}

	t.h1 = &http.Transport{
		DialTLSContext:        t.dialTLS,
		ForceAttemptHTTP2:     false, // we handle h2 explicitly below
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	t.h2 = &http2.Transport{
		DialTLSContext:    t.dialTLSH2,
		AllowHTTP:         false,
		MaxReadFrameSize:  1 << 20,
	}

	return t
}

func (t *UpstreamTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.useH2 {
		return t.h2.RoundTrip(req)
	}
	return t.h1.RoundTrip(req)
}

func (t *UpstreamTransport) dialTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	raw, err := t.dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}

	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("utls: bad addr %q: %w", addr, err)
	}

	cfg := &utls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	}
	if t.useH2 {
		cfg.NextProtos = []string{"h2", "http/1.1"}
	} else {
		cfg.NextProtos = []string{"http/1.1"}
	}

	uconn := utls.UClient(raw, cfg, t.fingerprint)
	if err := uconn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("utls handshake: %w", err)
	}
	return uconn, nil
}

func (t *UpstreamTransport) dialTLSH2(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
	return t.dialTLS(ctx, network, addr)
}

func resolveFingerprint(name string) utls.ClientHelloID {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "firefox":
		return utls.HelloFirefox_Auto
	case "safari":
		return utls.HelloSafari_Auto
	case "ios":
		return utls.HelloIOS_Auto
	case "randomized", "random":
		return utls.HelloRandomized
	case "chrome", "":
		return utls.HelloChrome_Auto
	default:
		return utls.HelloChrome_Auto
	}
}
