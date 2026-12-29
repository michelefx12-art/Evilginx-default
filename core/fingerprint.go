package core

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/sys/engine/log"
)

var FINGERPRINT_TYPES = []string{"chrome", "firefox", "safari", "ios", "randomized"}

func fingerprintHelloID(fp string) utls.ClientHelloID {
	switch fp {
	case "firefox":
		return utls.HelloFirefox_Auto
	case "safari":
		return utls.HelloSafari_Auto
	case "ios":
		return utls.HelloIOS_Auto
	case "randomized":
		return utls.HelloRandomized
	default:
		return utls.HelloChrome_Auto
	}
}

func newFingerprintedTransport(proxyDial func(network, addr string) (net.Conn, error), fp string, upstreamH2 bool) *http.Transport {
	hello := fingerprintHelloID(fp)
	dialTLS := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var rawConn net.Conn
		if proxyDial != nil {
			rawConn, err = proxyDial(network, addr)
		} else {
			rawConn, err = (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, network, addr)
		}
		if err != nil {
			return nil, err
		}
		nextProtos := []string{"h2", "http/1.1"}
                        if !upstreamH2 {
                                nextProtos = []string{"http/1.1"}
                        }
                        uc := utls.UClient(rawConn, &utls.Config{InsecureSkipVerify: true, ServerName: host, NextProtos: nextProtos}, hello)
		uc.SetSNI(host)
		if err := uc.HandshakeContext(ctx); err != nil {
			rawConn.Close()
			return nil, err
		}
		return uc, nil
	}
	dialCtx := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if proxyDial != nil {
			return proxyDial(network, addr)
		}
		return (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, network, addr)
	}
	return &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		DialTLSContext:        dialTLS,
		DialContext:           dialCtx,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     upstreamH2,
	}
}

func (p *HttpProxy) setupFingerprint() error {
	fp := p.cfg.GetFingerprint()
	if fp == "" || fp == "off" {
		return nil
	}
	if !stringExists(fp, FINGERPRINT_TYPES) {
		return fmt.Errorf("invalid fingerprint type: %s", fp)
	}
	var proxyDial func(network, addr string) (net.Conn, error)
	if p.Proxy != nil && p.Proxy.Tr != nil && p.Proxy.Tr.Dial != nil {
		proxyDial = p.Proxy.Tr.Dial
	}
	p.Proxy.Tr = newFingerprintedTransport(proxyDial, fp, p.cfg.GetUpstreamH2())
	log.Info("tls fingerprint impersonation: %s", fp)
	return nil
}
