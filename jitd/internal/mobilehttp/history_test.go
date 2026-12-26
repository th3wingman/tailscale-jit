package mobilehttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/tailscale-jit/jitd/internal/jit"
)

type historyBackend struct {
	Backend
	result jit.MobileHistory
	err    error
	calls  int
	rich   bool
}

func (b *historyBackend) History(_ context.Context, d jit.MobileDevice) (jit.MobileHistory, error) {
	b.rich = d.HistoryContext
	b.calls++
	return b.result, b.err
}

func TestHistoryContextHeader(t *testing.T) {
	_, h := testMobile(t)
	backend := h.B
	for _, tc := range []struct {
		values []string
		want   bool
	}{
		{nil, false}, {[]string{"1"}, true}, {[]string{"0"}, false},
		{[]string{"1", "1"}, false}, {[]string{"1, 1"}, false},
	} {
		b := &historyBackend{Backend: backend}
		h.B = b
		r := httptest.NewRequest("GET", "/mobile/v1/history", nil)
		r.Header["X-Jit-History-Context"] = tc.values
		w := httptest.NewRecorder()
		h.history(w, r, jit.MobileDevice{ID: "synthetic"})
		if w.Code != 200 || b.calls != 1 || b.rich != tc.want {
			t.Fatal("unexpected history capability", tc.values)
		}
	}
}

func TestHistoryHTTPBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, method, path, body, credential string
		want                                 int
	}{
		{"empty history", "GET", "/mobile/v1/history", "", "valid", 200},
		{"no token", "GET", "/mobile/v1/history", "", "no token", 401},
		{"no cert", "GET", "/mobile/v1/history", "", "no cert", 401},
		{"wrong token", "GET", "/mobile/v1/history", "", "wrong token", 401},
		{"extra cert", "GET", "/mobile/v1/history", "", "extra cert", 401},
		{"wrong host", "GET", "/mobile/v1/history", "", "wrong host", 421},
		{"wrong method", "POST", "/mobile/v1/history", "", "valid", 405},
		{"query", "GET", "/mobile/v1/history?limit=200", "", "valid", 400},
		{"empty query", "GET", "/mobile/v1/history?", "", "valid", 400},
		{"object body", "GET", "/mobile/v1/history", "{}", "valid", 400},
		{"blank body", "GET", "/mobile/v1/history", " ", "valid", 400},
		{"large body", "GET", "/mobile/v1/history", strings.Repeat("x", maxBody+1), "valid", 400},
		{"unknown route", "GET", "/mobile/v1/history/request-id", "", "valid", 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, h := testMobile(t)
			token, leaf := privatePair(t, m, h)
			cert, err := x509.ParseCertificate(leaf.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(tc.method, "https://example.com"+tc.path, strings.NewReader(tc.body))
			r.Header.Set("Authorization", "Bearer "+token)
			r.TLS.PeerCertificates = []*x509.Certificate{cert}
			switch tc.credential {
			case "no token":
				r.Header.Del("Authorization")
			case "no cert":
				r.TLS.PeerCertificates = nil
			case "wrong token":
				r.Header.Set("Authorization", "Bearer "+strings.Repeat("x", 43))
			case "extra cert":
				r.TLS.PeerCertificates = append(r.TLS.PeerCertificates, cert)
			case "wrong host":
				r.Host = "other.example.com"
			}
			w := httptest.NewRecorder()
			h.Handler().ServeHTTP(w, r)
			if w.Code != tc.want || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatalf("history status=%d want=%d with privacy headers", w.Code, tc.want)
			}
			if tc.want == 200 && w.Body.String() != "{\"requests\":[],\"truncated\":false}\n" {
				t.Fatal("empty history is not exact wire shape")
			}
		})
	}
}

func TestHistoryHTTPShapeRateAndSurface(t *testing.T) {
	m, h := testMobile(t)
	token, leaf := privatePair(t, m, h)
	cert, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	b := &historyBackend{Backend: h.B, result: jit.MobileHistory{Requests: []jit.MobileHistoryEntry{{ID: "synthetic", Workflow: "Flow", Requester: "requester", Status: "declined", At: time.Now().Unix(), Duration: "1h0m0s"}}}}
	h.B = b
	handler := h.Handler()
	call := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "https://example.com"+path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		r.TLS.PeerCertificates = []*x509.Certificate{cert}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	w := call("/mobile/v1/history")
	var root map[string]json.RawMessage
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &root) != nil || len(root) != 2 || root["truncated"] == nil {
		t.Fatal("wrong history root shape")
	}
	var rows []map[string]json.RawMessage
	if json.Unmarshal(root["requests"], &rows) != nil || len(rows) != 1 || len(rows[0]) != 9 || string(rows[0]["actor"]) != `""` || string(rows[0]["access"]) != `""` || string(rows[0]["expires"]) != "0" {
		t.Fatal("wrong history row shape/defaults")
	}
	if w := call("/mobile/v1/requests"); w.Code != 200 || w.Body.String() != "{\"requests\":[]}\n" {
		t.Fatal("history changed inbox JSON")
	}
	for range 118 {
		if call("/mobile/v1/history").Code != 200 {
			t.Fatal("early read limit")
		}
	}
	if call("/mobile/v1/requests").Code != 429 || call("/mobile/v1/requests/synthetic").Code != 429 || call("/mobile/v1/history").Code != 429 || b.calls != 119 {
		t.Fatal("history, inbox and detail do not share read limit")
	}
	r := httptest.NewRequest("GET", "https://example.com/mobile/v1/history", nil)
	w = httptest.NewRecorder()
	h.EnrollmentHandler(nil).ServeHTTP(w, r)
	if w.Code != 404 {
		t.Fatal("history added to private enrollment listener")
	}
}

func TestHistorySafeBoundedOperationalLogging(t *testing.T) {
	m, h := testMobile(t)
	token, leaf := privatePair(t, m, h)
	cert, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	h.Log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	b := &historyBackend{Backend: h.B, err: errors.New("synthetic-private-backend-details")}
	h.B = b
	handler := h.Handler()
	for i := range 10 {
		r := httptest.NewRequest("GET", "https://example.com/mobile/v1/history", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		r.TLS.PeerCertificates = []*x509.Certificate{cert}
		if i >= 5 {
			r.Header.Set("Authorization", "Bearer synthetic-private-credential")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if strings.Contains(w.Body.String(), "synthetic-private") {
			t.Fatal("raw error reached client")
		}
	}
	for _, forbidden := range []string{token, "synthetic-private", "user@example.com", "example.com", "client_cert", "requester", "actor"} {
		if strings.Contains(logs.String(), forbidden) {
			t.Fatal("sensitive content reached operational log")
		}
	}
	if strings.Count(logs.String(), "level=WARN") != 2 {
		t.Fatal("generic warnings were missing or unbounded")
	}
}

func TestHistoryFunnelMTLS(t *testing.T) {
	m, h := testMobile(t)
	token, leaf := privatePair(t, m, h)
	other, _ := privatePair(t, m, h)
	srv := httptest.NewUnstartedServer(h.Handler())
	srv.Config.ErrorLog = quietHTTPLog
	srv.Config.ConnState = connectionGuard(m)
	srv.Config.ConnContext = connContext
	srv.TLS = funnelTLS(h, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil })
	srv.StartTLS()
	defer srv.Close()
	get := func(certs []tls.Certificate, bearer string) (int, error) {
		cfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		cfg.Certificates, cfg.ServerName = certs, h.Host
		tr := &http.Transport{TLSClientConfig: cfg}
		defer tr.CloseIdleConnections()
		r, err := http.NewRequest("GET", srv.URL+"/mobile/v1/history", nil)
		if err != nil {
			return 0, err
		}
		r.Host = h.Host
		r.Header.Set("Authorization", "Bearer "+bearer)
		res, err := (&http.Client{Transport: tr, Timeout: 3 * time.Second}).Do(r)
		if err != nil {
			return 0, err
		}
		defer res.Body.Close()
		io.Copy(io.Discard, res.Body)
		return res.StatusCode, nil
	}
	if status, err := get([]tls.Certificate{leaf}, token); err != nil || status != 200 {
		t.Fatal("history mTLS route unavailable")
	}
	if status, err := get(nil, token); err == nil || status != 0 {
		t.Fatal("history accepted missing client certificate")
	}
	if status, err := get([]tls.Certificate{leaf}, other); err != nil || status != 401 {
		t.Fatal("history accepted mismatched bearer")
	}
}
