package jithttp

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/atoonk/tailscale-jit/jitd/internal/jit"
)

func postForm(t *testing.T, srv *httptest.Server, user, path string, form url.Values) int {
	t.Helper()
	req, _ := http.NewRequest("POST", srv.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Test-User", user)
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestMobileNotificationToggle(t *testing.T) {
	srv, _, h := newTestServerWith(t, func(s *Server) {
		m, err := jit.NewMobile(s.Svc, "https://jit.example.ts.net:8443")
		if err != nil {
			t.Fatal(err)
		}
		s.Mobile = m
	})
	const page = "/admin/integrations/notifications"
	const post = page + "/mobile"
	st := h.Svc.Store
	on := func() bool { v, err := st.NotificationsEnabled(jit.MobileNotifications); must(t, err); return v }

	// Defaults on, admin only; the nav tab appears for admins.
	if !on() {
		t.Fatal("default must be enabled")
	}
	if code, body := getPage(t, srv, "alice", page); code != 403 || !strings.Contains(body, "Admins only") {
		t.Errorf("non-admin page: %d", code)
	}
	code, body := getPage(t, srv, "root", page)
	if code != 200 || !strings.Contains(body, `aria-checked="true"`) || !strings.Contains(body, "Tailscale Android") || strings.Contains(body, ">Slack<") {
		t.Fatalf("admin page %d: %s", code, body)
	}
	if !strings.Contains(body, "/admin/integrations/notifications") || !strings.Contains(body, "/settings/mobile") {
		t.Error("missing tab or mobile link")
	}
	if code, _ := getPage(t, srv, "alice", "/"); code != 200 {
		t.Fatal(code)
	}

	// Non-admins cannot change it; bad input is refused; nothing changes.
	for _, tc := range []struct {
		user string
		form url.Values
		want int
	}{
		{"alice", url.Values{"enabled": {"false"}}, 403},
		{"root", url.Values{"enabled": {"maybe"}}, 400},
		{"root", url.Values{}, 400},
		{"root", url.Values{"enabled": {"false"}, "x": {"1"}}, 400},
		{"root", url.Values{"enabled": {"false", "true"}}, 400},
	} {
		if got := postForm(t, srv, tc.user, post, tc.form); got != tc.want {
			t.Errorf("%s %v: %d want %d", tc.user, tc.form, got, tc.want)
		}
		if !on() {
			t.Fatalf("%s %v changed the setting", tc.user, tc.form)
		}
	}

	// Pause persists, shows as Off, and unpairing is not involved.
	if got := postForm(t, srv, "root", post, url.Values{"enabled": {"false"}}); got != http.StatusSeeOther {
		t.Fatalf("pause: %d", got)
	}
	if on() {
		t.Error("not paused")
	}
	if _, body := getPage(t, srv, "root", page); !strings.Contains(body, `aria-checked="false"`) || !strings.Contains(body, "Paused") {
		t.Error("page does not show paused")
	}
	if got := postForm(t, srv, "root", post, url.Values{"enabled": {"true"}}); got != http.StatusSeeOther || !on() {
		t.Errorf("resume: %d", got)
	}
	// No Slack here: its route does not exist.
	if got := postForm(t, srv, "root", page+"/slack", url.Values{"enabled": {"false"}}); got == http.StatusSeeOther {
		t.Error("slack toggle exists without Slack")
	}
}

func TestNotificationKeysIndependent(t *testing.T) {
	_, _, h := newTestServerWith(t, nil)
	st := h.Svc.Store
	if err := st.PutSetting(jit.SlackNotifications, false); err != nil {
		t.Fatal(err)
	}
	if v, _ := st.NotificationsEnabled(jit.SlackNotifications); v {
		t.Error("slack should be paused")
	}
	if v, err := st.NotificationsEnabled(jit.MobileNotifications); err != nil || !v {
		t.Errorf("mobile affected by slack key: %v %v", v, err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestEmergencyCardOnlyWithMobile(t *testing.T) {
	srv, _, _ := newTestServerWith(t, nil)
	if _, body := getPage(t, srv, "root", "/admin/integrations/tailscale"); strings.Contains(body, "mobile-emergency") {
		t.Error("emergency control without Mobile")
	}
	srv2, _, _ := newTestServerWith(t, func(s *Server) {
		m, err := jit.NewMobile(s.Svc, "https://jit.example.ts.net:8443")
		must(t, err)
		s.Mobile = m
	})
	_, body := getPage(t, srv2, "root", "/admin/integrations/notifications")
	for _, w := range []string{`id="mobile-emergency"`, "/static/mobile-emergency.js", "normal expiry"} {
		if !strings.Contains(body, w) {
			t.Errorf("missing %q", w)
		}
	}
	if code, _ := getPage(t, srv2, "alice", "/admin/integrations/notifications"); code != 403 {
		t.Error(code)
	}
}

func TestEmergencyScriptServed(t *testing.T) {
	srv, _ := newTestServer(t)
	if code, body := getPage(t, srv, "root", "/static/mobile-emergency.js"); code != 200 || !strings.Contains(body, "X-JIT-Mobile") {
		t.Errorf("script: %d", code)
	}
}
