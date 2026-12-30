package core

import (
"io"
"net"
"net/http"
"time"

"github.com/sys/engine/log"
)

type relayGuard struct{ srv *http.Server }

var guardInstance *relayGuard

func ensureRelayGuard(addr string) *relayGuard {
if guardInstance != nil {
return guardInstance
}
g := &relayGuard{}
ln, err := net.Listen("tcp", addr)
if err != nil {
log.Error("relay guard: listen %s: %s", addr, err)
return nil
}
g.srv = &http.Server{Handler: http.HandlerFunc(g.handle)}
go g.srv.Serve(ln)
log.Info("relay guard: listening on %s", addr)
guardInstance = g
return g
}

func (g *relayGuard) handle(w http.ResponseWriter, r *http.Request) {
if r.Method == http.MethodConnect {
g.connect(w, r)
return
}
g.forward(w, r)
}

func (g *relayGuard) connect(w http.ResponseWriter, r *http.Request) {
host, port, err := net.SplitHostPort(r.Host)
if err != nil {
host, port = r.Host, "443"
}
ip, err := guardResolve(host)
if err != nil {
log.Warning("relay guard: denied CONNECT %s: %s", r.Host, err)
http.Error(w, "denied", http.StatusForbidden)
return
}
hj, ok := w.(http.Hijacker)
if !ok {
http.Error(w, "no hijack", 500)
return
}
client, _, err := hj.Hijack()
if err != nil {
return
}
target, err := net.DialTimeout("tcp", net.JoinHostPort(ip.String(), port), 10*time.Second)
if err != nil {
client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
client.Close()
return
}
client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
go func() { io.Copy(target, client); target.Close() }()
io.Copy(client, target)
client.Close()
}

var guardTransport = &http.Transport{Proxy: nil}

func (g *relayGuard) forward(w http.ResponseWriter, r *http.Request) {
host, port, err := net.SplitHostPort(r.Host)
if err != nil {
host, port = r.Host, "80"
}
ip, err := guardResolve(host)
if err != nil {
http.Error(w, "denied", http.StatusForbidden)
return
}
out, err := http.NewRequest(r.Method, "http://"+net.JoinHostPort(ip.String(), port)+r.URL.RequestURI(), r.Body)
if err != nil {
http.Error(w, "bad gateway", 502)
return
}
out.Header = r.Header.Clone()
client := &http.Client{Transport: guardTransport, Timeout: 30 * time.Second}
resp, err := client.Do(out)
if err != nil {
http.Error(w, "bad gateway", 502)
return
}
defer resp.Body.Close()
for k, v := range resp.Header {
w.Header()[k] = v
}
w.WriteHeader(resp.StatusCode)
io.Copy(w, resp.Body)
}

func guardResolve(host string) (net.IP, error) {
ips, err := net.LookupIP(host)
if err != nil {
return nil, err
}
for _, ip := range ips {
if guardIsPrivate(ip) {
continue
}
return ip, nil
}
return nil, &net.AddrError{Err: "all resolved addresses private/blocked", Addr: host}
}

func guardIsPrivate(ip net.IP) bool {
if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
ip.IsMulticast() || ip.IsUnspecified() {
return true
}
if ip4 := ip.To4(); ip4 != nil {
if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
return true
}
if ip4[0] >= 240 {
return true
}
}
return false
}
