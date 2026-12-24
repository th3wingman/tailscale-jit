package mobilehttp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/tailscale-jit/jitd/internal/jit"
	"github.com/coder/websocket"
)

func TestRenewalEnrollmentNegotiation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header []string
		ttl    int64
	}{
		{"legacy", nil, 86400},
		{"renewal v1", []string{"1"}, 7776000},
		{"unsupported", []string{"2"}, 86400},
		{"empty", []string{""}, 86400},
		{"duplicate", []string{"1", "1"}, 86400},
		{"comma list", []string{"1, 1"}, 86400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, h := testMobile(t)
			before := time.Now().Unix()
			_, leaf := privatePair(t, m, h, tc.header...)
			cert, err := x509.ParseCertificate(leaf.Certificate[0])
			if err != nil || cert.NotAfter.Unix() < before+tc.ttl || cert.NotAfter.Unix() > time.Now().Unix()+tc.ttl {
				t.Fatal("negotiated enrollment lifetime incorrect")
			}
		})
	}
}

func TestRenewalHTTPBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, method, path, body string
		credential               string
		want                     int
	}{
		{"legacy upgrade", "POST", "/mobile/v1/renew", `{}`, "valid", 200},
		{"no token", "POST", "/mobile/v1/renew", `{}`, "no token", 401},
		{"no cert", "POST", "/mobile/v1/renew", `{}`, "no cert", 401},
		{"wrong token", "POST", "/mobile/v1/renew", `{}`, "wrong token", 401},
		{"extra cert", "POST", "/mobile/v1/renew", `{}`, "extra cert", 401},
		{"wrong method", "GET", "/mobile/v1/renew", `{}`, "valid", 405},
		{"query", "POST", "/mobile/v1/renew?token=synthetic", `{}`, "valid", 400},
		{"null", "POST", "/mobile/v1/renew", `null`, "valid", 400},
		{"array", "POST", "/mobile/v1/renew", `[]`, "valid", 400},
		{"missing body", "POST", "/mobile/v1/renew", ``, "valid", 400},
		{"new key", "POST", "/mobile/v1/renew", `{"transport_key":"synthetic"}`, "valid", 400},
		{"extra field", "POST", "/mobile/v1/renew", `{"expires":1}`, "valid", 400},
		{"trailing object", "POST", "/mobile/v1/renew", `{} {}`, "valid", 400},
		{"malformed", "POST", "/mobile/v1/renew", `{`, "valid", 400},
		{"too large", "POST", "/mobile/v1/renew", strings.Repeat(" ", maxBody) + `{}`, "valid", 400},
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
			}
			w := httptest.NewRecorder()
			h.Handler().ServeHTTP(w, r)
			if w.Code != tc.want || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status %d; want %d with no-store", w.Code, tc.want)
			}
			if tc.want == 200 {
				var fields map[string]json.RawMessage
				if json.Unmarshal(w.Body.Bytes(), &fields) != nil || len(fields) != 2 || fields["expires"] == nil || fields["client_cert"] == nil {
					t.Fatal("response is not the exact renewal shape")
				}
			}
		})
	}
}

func TestRenewalHTTPRetryRateAndLogging(t *testing.T) {
	m, h := testMobile(t)
	token, leaf := privatePair(t, m, h)
	cert, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	h.Log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	handler := h.Handler()
	call := func(cert *x509.Certificate) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://example.com/mobile/v1/renew", strings.NewReader(`{}`))
		r.Header.Set("Authorization", "Bearer "+token)
		r.TLS.PeerCertificates = []*x509.Certificate{cert}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	var first jit.MobileRenewal
	for i := 0; i < 20; i++ {
		w := call(cert)
		var res jit.MobileRenewal
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &res) != nil {
			t.Fatal("safe retry failed", w.Code)
		}
		if i == 0 {
			first = res
		} else if res != first {
			t.Fatal("retry reissued the replacement")
		}
	}
	if call(cert).Code != 429 {
		t.Fatal("renewal rate limit missing")
	}
	if strings.Contains(logs.String(), token) || strings.Contains(logs.String(), first.ClientCert) || strings.Contains(logs.String(), "client_cert") {
		t.Fatal("credential or response material leaked to logs")
	}
	der, err := base64.RawURLEncoding.DecodeString(first.ClientCert)
	if err != nil {
		t.Fatal("invalid encoding")
	}
	current, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal("invalid replacement DER")
	}
	// Independent limiter window to test early renewal with the new leaf.
	h.renewRL = limiter{}
	if call(current).Code != 409 {
		t.Fatal("new leaf allowed early renewal")
	}
	// The renewal route is public mTLS only, not added to the private mux.
	r := httptest.NewRequest("POST", "https://example.com/mobile/v1/renew", strings.NewReader(`{}`))
	w := httptest.NewRecorder()
	h.EnrollmentHandler(nil).ServeHTTP(w, r)
	if w.Code != 404 {
		t.Fatal("renewal added to private enrollment surface")
	}
}

// A locally generated, pinned fixture with a short original lifetime lets
// the real TLS and WebSocket guards be checked without sleeping for 24 hours.
// No private key or bearer is written to disk or emitted in failure messages.
func expiringMobile(t *testing.T) (*jit.Mobile, *Handler, string, tls.Certificate, time.Time) {
	t.Helper()
	store, err := jit.Open(filepath.Join(t.TempDir(), "expiry.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	transport, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&decision.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Unix(time.Now().Unix()+4, 0)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: expires, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &transport.PublicKey, transport)
	if err != nil {
		t.Fatal(err)
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	token := enc(random[:])
	hash := func(b []byte) string { h := sha256.Sum256(b); return enc(h[:]) }
	state := map[string]any{
		"Instance": "synthetic-instance", "Origin": Origin("jit.example.ts.net"), "AuthPolicy": jit.MobileScreenLock,
		"Devices": map[string]any{hash([]byte(token)): map[string]any{
			"ID": "synthetic-enrollment", "Login": "user@example.com", "PublicKey": enc(pub), "CertHash": hash(der), "Expires": expires.Unix(), "AuthPolicy": jit.MobileScreenLock,
		}},
	}
	if err := store.PutSetting("mobile.v1", state); err != nil {
		t.Fatal(err)
	}
	m, err := jit.NewMobile(&jit.Service{Store: store, TS: testTailnet{}}, Origin("jit.example.ts.net"))
	if err != nil {
		t.Fatal(err)
	}
	return m, &Handler{B: m, Host: "example.com", Log: slog.Default()}, token, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: transport}, expires
}

func TestRenewalPresentedLeafClosesTLSAndWebSocket(t *testing.T) {
	m, h, token, leaf, expires := expiringMobile(t)
	srv := httptest.NewUnstartedServer(h.Handler())
	srv.Config.ErrorLog = quietHTTPLog
	srv.Config.ConnState = connectionGuard(m)
	srv.TLS = funnelTLS(h, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil })
	srv.StartTLS()
	defer srv.Close()
	cfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	cfg.ServerName = h.Host
	cfg.Certificates = []tls.Certificate{leaf}
	tr := &http.Transport{TLSClientConfig: cfg}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 6 * time.Second}
	ws, _, err := websocket.Dial(t.Context(), srv.URL+"/push/v1/events", &websocket.DialOptions{HTTPClient: client, Host: h.Host, HTTPHeader: http.Header{"Authorization": {"Bearer " + token}}})
	if err != nil {
		t.Fatal("initial stream unavailable", err)
	}
	defer ws.CloseNow()
	if _, data, err := ws.Read(t.Context()); err != nil || string(data) != "changed" {
		t.Fatal("initial stream frame missing")
	}
	c, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	req, err := http.NewRequest("POST", srv.URL+"/mobile/v1/renew", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = h.Host
	req.Header.Set("Authorization", "Bearer "+token)
	if err := req.Write(c); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(c)
	response, err := http.ReadResponse(reader, req)
	if err != nil || response.StatusCode != 200 {
		t.Fatal("renewal unavailable", err)
	}
	var res jit.MobileRenewal
	if err := json.NewDecoder(response.Body).Decode(&res); err != nil {
		t.Fatal("invalid renewal JSON")
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if res.Expires <= expires.Unix() {
		t.Fatal("replacement did not extend enrollment")
	}
	// Backend Run is deliberately absent: the idle TLS watcher must enforce
	// its own original deadline even though the enrollment remains valid.
	c.SetReadDeadline(expires.Add(time.Second))
	if _, err := reader.ReadByte(); err == nil {
		t.Fatal("idle TLS leaf did not close")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("idle TLS survived original leaf expiry")
	}
	streamCtx, cancel := context.WithDeadline(t.Context(), expires.Add(time.Second))
	defer cancel()
	if _, _, err := ws.Read(streamCtx); err == nil || streamCtx.Err() != nil {
		t.Fatal("WebSocket survived original leaf expiry")
	}
	der, err := base64.RawURLEncoding.DecodeString(res.ClientCert)
	if err != nil {
		t.Fatal("invalid replacement encoding")
	}
	newCfg := cfg.Clone()
	newCfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: leaf.PrivateKey}}
	newTr := &http.Transport{TLSClientConfig: newCfg}
	defer newTr.CloseIdleConnections()
	newClient := &http.Client{Transport: newTr, Timeout: 3 * time.Second}
	get, _ := http.NewRequest("GET", srv.URL+"/mobile/v1/requests", nil)
	get.Host = h.Host
	get.Header.Set("Authorization", "Bearer "+token)
	got, err := newClient.Do(get)
	if err != nil {
		t.Fatal("replacement TLS did not retain transport key", err)
	}
	defer got.Body.Close()
	io.Copy(io.Discard, got.Body)
	if got.StatusCode != 200 {
		t.Fatal("replacement unavailable after original expiry", got.StatusCode)
	}
	// A fresh old-leaf handshake cannot recover access after its expiry.
	if stale, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg); err == nil {
		defer stale.Close()
		stale.SetDeadline(time.Now().Add(time.Second))
		if err := req.Write(stale); err == nil {
			if _, err := http.ReadResponse(bufio.NewReader(stale), req); err == nil {
				t.Fatal("expired old leaf reached HTTP")
			}
		}
	}
}
