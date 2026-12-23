package jithttp

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/atoonk/tailscale-jit/jitd/internal/jit"
)

func TestAuthPolicyAdminRoute(t *testing.T) {
	srv, _, s := newTestServerWith(t, func(s *Server) {
		m, err := jit.NewMobile(s.Svc, "https://jit.example.ts.net:8443")
		if err != nil {
			t.Fatal(err)
		}
		s.Mobile = m
	})
	do := func(method, user, hdr, origin, body string) (int, string) {
		req, _ := http.NewRequest(method, srv.URL+"/api/mobile/auth-policy", strings.NewReader(body))
		req.Header.Set("X-Test-User", user)
		if hdr != "" {
			req.Header.Set("X-JIT-Mobile", hdr)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	if got := s.Mobile.AuthPolicy(); got != jit.MobileScreenLock {
		t.Fatalf("default = %q", got)
	}
	if c, b := do("GET", "root", "", "", ""); c != 200 || !strings.Contains(b, `"screen_lock"`) {
		t.Errorf("admin GET: %d %s", c, b)
	}
	if c, _ := do("GET", "alice", "", "", ""); c != 403 {
		t.Errorf("non-admin GET: %d", c)
	}
	const tighten = `{"auth_policy":"biometric","confirm":true}`
	for name, tc := range map[string]struct {
		user, hdr, origin, body string
		want                    int
	}{
		"non-admin":     {"alice", "1", "", tighten, 403},
		"no header":     {"root", "", "", tighten, 403},
		"cross origin":  {"root", "1", "https://evil.invalid", tighten, 403},
		"unknown value": {"root", "1", "", `{"auth_policy":"none","confirm":true}`, 400},
		"unknown field": {"root", "1", "", `{"auth_policy":"biometric","confirm":true,"x":1}`, 400},
		"trailing json": {"root", "1", "", tighten + `{}`, 400},
		"empty":         {"root", "1", "", ``, 400},
		"needs confirm": {"root", "1", "", `{"auth_policy":"biometric"}`, 409},
	} {
		if c, _ := do("POST", tc.user, tc.hdr, tc.origin, tc.body); c != tc.want {
			t.Errorf("%s: %d want %d", name, c, tc.want)
		}
		if got := s.Mobile.AuthPolicy(); got != jit.MobileScreenLock {
			t.Fatalf("%s changed policy to %q", name, got)
		}
	}
	if c, b := do("POST", "root", "1", "", tighten); c != 200 || !strings.Contains(b, `"biometric"`) {
		t.Fatalf("tighten: %d %s", c, b)
	}
	if got := s.Mobile.AuthPolicy(); got != jit.MobileBiometric {
		t.Errorf("policy = %q", got)
	}
	if c, _ := do("POST", "root", "1", "", `{"auth_policy":"screen_lock","confirm":true}`); c != 200 || s.Mobile.AuthPolicy() != jit.MobileScreenLock {
		t.Errorf("loosen: %d", c)
	}
}

func TestAuthPolicyPages(t *testing.T) {
	srv, _, s := newTestServerWith(t, func(s *Server) {
		m, err := jit.NewMobile(s.Svc, "https://jit.example.ts.net:8443")
		if err != nil {
			t.Fatal(err)
		}
		s.Mobile = m
	})
	_, user := getPage(t, srv, "alice", "/settings/mobile")
	for _, w := range []string{"Required unlock: screen lock", "does not verify", "VPN", `id="policy"`} {
		if !strings.Contains(user, w) {
			t.Errorf("user page lacks %q", w)
		}
	}
	if strings.Contains(user, "policy-form") || strings.Contains(user, "mobile-policy.js") {
		t.Error("selector shown to a non-admin")
	}
	if err := s.Mobile.SetAuthPolicy(jit.Identity{Login: "root@example.com", DeviceID: "nROOT"}, jit.MobileBiometric); err != nil {
		t.Fatal(err)
	}
	if _, user = getPage(t, srv, "alice", "/settings/mobile"); !strings.Contains(user, "strong biometric only") {
		t.Error("tightened policy not shown")
	}
	code, admin := getPage(t, srv, "root", "/admin/integrations/notifications")
	for _, w := range []string{`id="policy-form"`, `value="screen_lock"`, `value="biometric"`, "mobile-policy.js", "cannot attest", "pair again"} {
		if code != 200 || !strings.Contains(admin, w) {
			t.Errorf("admin page lacks %q", w)
		}
	}
	if c, b := getPage(t, srv, "alice", "/admin/integrations/notifications"); c != 403 || strings.Contains(b, "policy-form") {
		t.Errorf("non-admin: %d", c)
	}
	if c, b := getPage(t, srv, "root", "/static/mobile-policy.js"); c != 200 || !strings.Contains(b, "X-JIT-Mobile") || strings.Contains(b, "innerHTML") {
		t.Errorf("script %d", c)
	}
}
