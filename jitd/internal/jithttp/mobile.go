package jithttp

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/atoonk/tailscale-jit/jitd/internal/jit"
)

// Private only. Use the same WhoIs, host, CSP and same-site middleware as
// the dashboard. A non-simple header also blocks cross-origin form POSTs.
func (s *Server) mobileRoutes(mux *http.ServeMux) {
	handle := func(pattern string, f func(http.ResponseWriter, *http.Request, jit.Identity)) {
		mux.HandleFunc(pattern, s.withID(func(w http.ResponseWriter, r *http.Request, id jit.Identity) {
			w.Header().Set("Cache-Control", "no-store")
			if id.Tagged() || id.Via != "" || !strings.Contains(id.Login, "@") || r.Method == http.MethodPost && r.Header.Get("X-JIT-Mobile") != "1" {
				http.Error(w, "Forbidden", 403)
				return
			}
			f(w, r, id)
		}))
	}
	handle("GET /settings/mobile", func(w http.ResponseWriter, r *http.Request, id jit.Identity) {
		s.render(w, r, "mobile", "Mobile approvals", "mobile", struct{ Login, Policy string }{id.Login, s.Mobile.AuthPolicy()})
	})
	handle("GET /settings/mobile.js", func(w http.ResponseWriter, r *http.Request, id jit.Identity) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		io.WriteString(w, mobileScript)
	})
	adminOK := func(w http.ResponseWriter, r *http.Request, id jit.Identity) bool {
		scheme := "http://"
		if r.TLS != nil {
			scheme = "https://"
		}
		origin := r.Header.Get("Origin")
		if id.DeviceID == "" || !s.Svc.IsAdmin(r.Context(), id) || origin != "" && !strings.EqualFold(origin, scheme+r.Host) {
			http.Error(w, "Forbidden", 403)
			return false
		}
		return true
	}
	// Deployment-wide authentication policy for decisions. The app enforces
	// it; the server does not attest to what the phone does.
	handle("GET /api/mobile/auth-policy", func(w http.ResponseWriter, r *http.Request, id jit.Identity) {
		if adminOK(w, r, id) {
			writeJSON(w, 200, map[string]string{"auth_policy": s.Mobile.AuthPolicy()})
		}
	})
	handle("POST /api/mobile/auth-policy", func(w http.ResponseWriter, r *http.Request, id jit.Identity) {
		if !adminOK(w, r, id) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		var in struct {
			Policy  string `json:"auth_policy"`
			Confirm bool   `json:"confirm"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if dec.Decode(&in) != nil || dec.Decode(&struct{}{}) != io.EOF || in.Policy != jit.MobileScreenLock && in.Policy != jit.MobileBiometric {
			http.Error(w, "auth_policy must be screen_lock or biometric", 400)
			return
		}
		current := s.Mobile.AuthPolicy()
		// An unchanged policy still goes to SetAuthPolicy: after a 5xx the
		// in-memory value may be ahead of the stored one, and this retries it.
		if in.Policy != current && !in.Confirm {
			http.Error(w, "Changing the policy invalidates pairing codes and requires confirmation", 409)
			return
		}
		err := s.Mobile.SetAuthPolicy(id, in.Policy)
		s.Log.Info("mobile auth policy", "actor", id.Login, "from", current, "to", in.Policy, "persisted", err == nil)
		if err != nil {
			http.Error(w, "Authentication policy change failed", 500)
			return
		}
		writeJSON(w, 200, map[string]string{"auth_policy": s.Mobile.AuthPolicy()})
	})
	admin := func(w http.ResponseWriter, r *http.Request, id jit.Identity) {
		if !adminOK(w, r, id) {
			return
		}
		if r.Method == http.MethodPost {
			disabled := r.URL.Path == "/api/mobile/disable"
			err := s.Mobile.SetDisabled(id, disabled)
			s.Log.Info("mobile emergency switch", "actor", id.Login, "disabled", disabled, "persisted", err == nil)
			if err != nil {
				http.Error(w, "Mobile switch persistence failed", 500)
				return
			}
		}
		disabled, _ := s.Mobile.SwitchState()
		writeJSON(w, 200, map[string]bool{"disabled": disabled, "admin": true})
	}
	handle("GET /api/mobile/status", admin)
	handle("POST /api/mobile/disable", admin)
	handle("POST /api/mobile/enable", admin)
	handle("POST /api/mobile/pair", func(w http.ResponseWriter, r *http.Request, id jit.Identity) {
		p, err := s.Mobile.Pair(id)
		s.reply(w, 200, p, err)
	})
	handle("GET /api/mobile/devices", func(w http.ResponseWriter, r *http.Request, id jit.Identity) {
		writeJSON(w, 200, map[string]any{"devices": s.Mobile.Devices(id.Login)})
	})
	handle("POST /api/mobile/devices/{id}/revoke", func(w http.ResponseWriter, r *http.Request, id jit.Identity) {
		err := s.Mobile.Revoke(id.Login, r.PathValue("id"))
		if err != nil && jit.MobileStatus(err) >= 500 {
			s.Log.Error("mobile revocation persistence failed; device may regain access after restart", "actor", id.Login)
			http.Error(w, "Revocation not persisted; access may return after restart", 500)
			return
		}
		s.reply(w, 200, struct{}{}, err)
	})
}

const mobileScript = `const el=id=>document.getElementById(id);
async function call(path,post=false){
 const res=await fetch('/api/mobile/'+path,{method:post?'POST':'GET',mode:'same-origin',redirect:'error',cache:'no-store',headers:{'X-JIT-Mobile':'1'}});
 if(res.status===500&&path.endsWith('/revoke')) throw Error('Revocation was not saved. Access may return after restart. Contact your administrator immediately.');
 if(!res.ok) throw Error('Request failed ('+res.status+')');return res.json();
}
function say(msg,bad){const s=el('status');s.textContent=msg;s.className='mobile-status'+(bad?' bad':'')}
function run(fn){return async()=>{say('');try{await fn()}catch(e){say(e.message,true)}}}
let timer;
function clearPair(){clearTimeout(timer);el('code').value='';el('origin').textContent='';el('manual').hidden=true}
window.addEventListener('pagehide',clearPair);
window.addEventListener('pageshow',e=>{if(e.persisted)clearPair()});
el('hide').onclick=clearPair;
el('copy').onclick=async()=>{const c=el('code'),b=el('copy');c.select();let ok=false;
 try{if(navigator.clipboard&&window.isSecureContext){await navigator.clipboard.writeText(c.value);ok=true}else ok=document.execCommand('copy')}catch(e){ok=false}
 b.textContent=ok?'Copied':'Select and copy it yourself';setTimeout(()=>{b.textContent='Copy'},2000)};
el('pair').onclick=run(async()=>{
 clearPair();const p=await call('pair',true);
 el('origin').textContent=p.login+' on '+p.origin+' · instance '+p.instance;
 el('code').value=JSON.stringify(p);el('manual').hidden=false;timer=setTimeout(clearPair,300000);
});
async function refresh(){
 const list=el('devices');list.replaceChildren();const {devices}=await call('devices');
 if(!devices.length){const li=document.createElement('li');li.className='muted';li.textContent='No active devices.';list.append(li)}
 for(const d of devices){const row=document.createElement('li'),info=document.createElement('span'),button=document.createElement('button'),name=d.name||d.node||'Phone';
 button.type='button';button.className='btn sm danger';button.textContent='Revoke';button.setAttribute('aria-label','Revoke '+name+' '+d.id);
 button.onclick=run(async()=>{await call('devices/'+encodeURIComponent(d.id)+'/revoke',true);await refresh();say('Device revoked.')});
 const b=document.createElement('b');b.textContent=name;const m=document.createElement('span');m.className='muted small';
 m.textContent=d.id+' · expires '+new Date(d.expires*1000).toLocaleString();info.append(b,document.createElement('br'),m);
 row.append(info,button);list.append(row)}
}
el('refresh').onclick=run(refresh);run(refresh)();`
