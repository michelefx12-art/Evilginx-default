package core

import (
"encoding/json"
"net/http"
"strings"
	"github.com/sys/engine/log"
)

var transparentGIF = []byte{0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00,
0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01,
0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00,
0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b}

const extensionProbeJS = `(function(){
var r={};
try{
  var b=document.createElement('div');
  b.className='ad-banner ads adsbox doubleclick ad-placement ad-placement-header';
  b.id='adblock-bait';
  b.style.cssText='position:absolute;left:-9999px;top:-9999px;width:300px;height:250px;';
  if(document.body){document.body.appendChild(b);}
  setTimeout(function(){
    try{ r.ublock = (b.offsetHeight===0 || b.offsetParent===null || getComputedStyle(b).display==='none'); }catch(e){}
    try{ b.remove(); }catch(e){}
    try{ r.ghostery = !!(window._ghostery || window.ghostery || document.getElementById('ghostery-chrome')); }catch(e){}
    try{ r.webdriver = !!navigator.webdriver; }catch(e){}
    try{ r.headless = /HeadlessChrome|Headless/i.test(navigator.userAgent) || (navigator.plugins && navigator.plugins.length===0); }catch(e){}
    try{ r.phantom = !!(window._phantom || window.callPhantom || window.__phantomas); }catch(e){}
    try{ r.puppeteer = !!(window.__puppeteer_evaluation_script__ || window.__playwright || window.__pw_manual); }catch(e){}
    try{ r.privacybadger = !!(window._pb || (navigator.doNotTrack==='1' && !window._ghostery)); }catch(e){}
    try{
      var s=document.createElement('script'); s.textContent='window.__js_ok=1;'; document.documentElement.appendChild(s);
      r.noscript = (window.__js_ok===undefined);
      s.remove();
    }catch(e){}
    var p = JSON.stringify(r);
    try{
      if(navigator.sendBeacon){ navigator.sendBeacon('/__px?sid='+encodeURIComponent(SID), p); }
      else { fetch('/__px?sid='+encodeURIComponent(SID),{method:'POST',body:p,keepalive:true}).catch(function(){}); }
    }catch(e){}
  }, 600);
}catch(e){}
})();`

func injectExtensionProbe(body []byte, sid string) []byte {
if sid == "" || strings.Contains(string(body), "/__px") {
return body
}
script := "<script>" + strings.ReplaceAll(extensionProbeJS, "SID", `"`+sid+`"`) + "</script>"
s := string(body)
if i := strings.LastIndex(strings.ToLower(s), "</body>"); i >= 0 {
return []byte(s[:i] + script + s[i:])
}
return append(body, []byte(script)...)
}

func (p *HttpProxy) recordExtensionProbe(req *http.Request) {
sid := req.URL.Query().Get("sid")
if sid == "" {
return
}
s, ok := p.sessions[sid]
if !ok {
return
}
m := map[string]bool{}
if req.Body != nil {
_ = json.NewDecoder(req.Body).Decode(&m)
}
if s.Probes == nil {
s.Probes = map[string]bool{}
}
for k, v := range m {
if v {
s.Probes[k] = true
}
}
if p.cfg.GetExtBlock() && (m["webdriver"] || m["headless"] || m["phantom"] || m["puppeteer"]) {
s.ExtBlocked = true
}
if len(s.Probes) > 0 {
log.Info("probe: session %s flags=%v", sid, s.Probes)
}
}
