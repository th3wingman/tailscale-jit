package jithttp

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/atoonk/tailscale-jit/jitd/internal/jit"
)

func TestMobileSettingsInPortalShell(t *testing.T) {
	srv, _, _ := newTestServerWith(t, func(s *Server) {
		m, err := jit.NewMobile(s.Svc, "https://jit.example.ts.net:8443")
		if err != nil {
			t.Fatal(err)
		}
		s.Mobile = m
	})
	get := func(user, path string) (*http.Response, string) {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Header.Set("X-Test-User", user)
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}
	res, body := get("alice", "/settings/mobile")
	if res.StatusCode != 200 {
		t.Fatal(res.StatusCode)
	}
	for _, w := range []string{
		`<aside class="side">`, `/static/style.css`, `/static/prefs.js`, `class="theme"`,
		`<a href="/settings/mobile" class="on" aria-current="page">Mobile approvals`,
		`<h1>Mobile approvals</h1>`, `id="pair"`, `id="code"`, `readonly`, `<script src="/settings/mobile.js" defer>`,
		`alice@example.com`,
	} {
		if !strings.Contains(body, w) {
			t.Errorf("page lacks %q", w)
		}
	}
	if strings.Contains(body, `Admin overview`) {
		t.Error("non-admin sees admin nav")
	}
	if cc := res.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("Cache-Control %q", cc)
	}
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-eval") {
		t.Errorf("CSP %q", csp)
	}
	if strings.Contains(body, "<style>") || strings.Contains(body, " onclick=") {
		t.Error("inline style or handler")
	}
	if _, adm := get("root", "/settings/mobile"); !strings.Contains(adm, "Admin overview") {
		t.Error("admin controls missing from shell")
	}
	// Other pages link to it without marking it active.
	if _, home := get("alice", "/help"); !strings.Contains(home, `<a href="/settings/mobile" >Mobile approvals`) {
		t.Error("nav link missing elsewhere")
	}
	// Script: authenticated, no-store, no raw JSON placed in HTML.
	res, js := get("alice", "/settings/mobile.js")
	if res.StatusCode != 200 || !strings.Contains(res.Header.Get("Cache-Control"), "no-store") || !strings.Contains(js, "X-JIT-Mobile") || !strings.Contains(js, "Revocation was not saved") || !strings.Contains(js, "pageshow") {
		t.Errorf("script %d", res.StatusCode)
	}
	if strings.Contains(js, "innerHTML") {
		t.Error("unsafe rendering")
	}
	// Same restrictions as before: unknown and non-human callers are refused.
	for _, u := range []string{"nobody", "agent"} {
		if r, _ := get(u, "/settings/mobile"); r.StatusCode == 200 {
			t.Errorf("%s allowed", u)
		}
	}
	// A pairing response is never cached or embedded in the page.
	req, _ := http.NewRequest("POST", srv.URL+"/api/mobile/pair", nil)
	req.Header.Set("X-Test-User", "alice")
	req.Header.Set("X-JIT-Mobile", "1")
	pr, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	pr.Body.Close()
	if pr.StatusCode != 200 || !strings.Contains(pr.Header.Get("Cache-Control"), "no-store") {
		t.Errorf("pair %d %q", pr.StatusCode, pr.Header.Get("Cache-Control"))
	}
}
