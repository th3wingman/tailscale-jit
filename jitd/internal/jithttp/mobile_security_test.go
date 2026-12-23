package jithttp

import (
	"net/http"
	"testing"

	"github.com/atoonk/tailscale-jit/jitd/internal/jit"
)

func TestMobileEmergencyAccess(t *testing.T) {
	srv, _, s := newTestServerWith(t, func(s *Server) {
		var err error
		s.Mobile, err = jit.NewMobile(s.Svc, "https://jit.example.ts.net:8443")
		if err != nil {
			t.Fatal(err)
		}
	})
	for _, tc := range []struct {
		user, route, header, origin string
		want                        int
	}{
		{"alice", "status", "", "", 403}, {"alice", "disable", "1", "", 403}, {"root", "disable", "", "", 403},
		{"root", "disable", "1", "https://other.invalid", 403}, {"root", "status", "", "", 200}, {"root", "disable", "1", srv.URL, 200},
		{"alice", "enable", "1", "", 403}, {"root", "enable", "1", srv.URL, 200},
	} {
		method := "POST"
		if tc.route == "status" {
			method = "GET"
		}
		req, err := http.NewRequest(method, srv.URL+"/api/mobile/"+tc.route, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Test-User", tc.user)
		req.Header.Set("X-JIT-Mobile", tc.header)
		req.Header.Set("Origin", tc.origin)
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != tc.want {
			t.Fatalf("%+v: %d", tc, res.StatusCode)
		}
		if disabled, _ := s.Mobile.SwitchState(); disabled != (tc.route == "disable" && tc.want == 200 || tc.route == "enable" && tc.want != 200) {
			t.Fatal("wrong switch state", tc)
		}
	}
}
