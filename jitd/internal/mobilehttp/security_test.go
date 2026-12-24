package mobilehttp

import (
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
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/tailscale-jit/jitd/internal/jit"
	"github.com/atoonk/tailscale-jit/jitd/internal/tsapi"
	"github.com/coder/websocket"
	"tailscale.com/ipn"
)

type testTailnet struct{ tsapi.Client }

func (testTailnet) ListDevices(context.Context) ([]tsapi.Device, error) {
	return []tsapi.Device{{NodeID: "n1", Authorized: true, User: "user@example.com"}}, nil
}

func testMobile(t *testing.T) (*jit.Mobile, *Handler) {
	t.Helper()
	store, err := jit.Open(filepath.Join(t.TempDir(), "mobile.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	m, err := jit.NewMobile(&jit.Service{Store: store, TS: testTailnet{}}, Origin("jit.example.ts.net"))
	if err != nil {
		t.Fatal(err)
	}
	return m, &Handler{Host: "example.com", B: m, Log: slog.Default()}
}

func privatePair(t *testing.T, m *jit.Mobile, h *Handler, renewal ...string) (string, tls.Certificate) {
	t.Helper()
	id := jit.Identity{Login: "user@example.com", DeviceID: "n1"}
	p, err := m.Pair(id)
	if err != nil {
		t.Fatal(err)
	}
	key := func() (*ecdsa.PrivateKey, string) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		return k, base64.RawURLEncoding.EncodeToString(der)
	}
	bio, pub := key()
	transport, tk := key()
	digest := sha256.Sum256([]byte(strings.Join([]string{"jit-enroll-v3", p.Origin, p.Instance, p.Login, p.Secret, pub, tk, p.AuthPolicy}, "\n")))
	sign := func(k *ecdsa.PrivateKey) string {
		sig, err := ecdsa.SignASN1(rand.Reader, k, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(sig)
	}
	body, err := json.Marshal(map[string]string{"secret": p.Secret, "public_key": pub, "signature": sign(bio), "transport_key": tk, "transport_signature": sign(transport)})
	if err != nil {
		t.Fatal(err)
	}
	handler := h.EnrollmentHandler(jit.ResolverFunc(func(context.Context, *http.Request) (jit.Identity, error) { return id, nil }))
	for _, url := range []string{"http://example.com", "https://example.com"} {
		req := httptest.NewRequest("POST", url+EnrollmentPath, bytes.NewReader(body))
		if renewal != nil {
			req.Header["X-Jit-Renewal"] = renewal
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if req.TLS == nil {
			if w.Code != 403 {
				t.Fatal("plain enrollment")
			}
			continue
		}
		if w.Code != 200 {
			t.Fatal("private enrollment", w.Code)
		}
		var e jit.MobileEnrollment
		if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		der, err := base64.RawURLEncoding.DecodeString(e.ClientCert)
		if err != nil {
			t.Fatal(err)
		}
		return e.Token, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: transport}
	}
	t.Fatal("missing TLS")
	return "", tls.Certificate{}
}

type tcpPeer struct {
	net.Conn
	addr string
}

func (c tcpPeer) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(c.addr))
}

func TestMobileConnectionSource(t *testing.T) {
	direct := tcpPeer{addr: "100.64.0.1:1234"}
	for _, tc := range []struct {
		name string
		conn net.Conn
		want string
	}{
		{"direct", direct, "100.64.0.1"},
		{"direct IPv6", tcpPeer{addr: "[fd7a:115c:a1e0::42]:1234"}, "fd7a:115c:a1e0::42"},
		{"Funnel", &ipn.FunnelConn{Conn: direct, Src: netip.MustParseAddrPort("192.0.2.1:5678")}, "192.0.2.1"},
		{"missing Funnel source", &ipn.FunnelConn{Conn: direct}, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := connContext(t.Context(), tls.Server(tc.conn, &tls.Config{}))
			r := httptest.NewRequestWithContext(ctx, "GET", "/mobile/v1/requests", nil)
			r.Header.Set("X-Forwarded-For", "192.0.2.99")
			if got := srcKey(r); got != tc.want {
				t.Fatalf("source = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestConnectionLimit(t *testing.T) {
	guard := connectionGuard(nil)
	for i := 0; i <= 32; i++ {
		c, peer := net.Pipe()
		defer c.Close()
		defer peer.Close()
		guard(c, http.StateNew)
		if i == 32 {
			peer.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
				t.Fatal("source cap not enforced", err)
			}
		}
	}
}

func TestEmergencyListener(t *testing.T) {
	m, h := testMobile(t)
	switchTo := func(disabled bool) {
		t.Helper()
		if err := m.SetDisabled(jit.Identity{Login: "admin@example.com", DeviceID: "n2"}, disabled); err != nil {
			t.Fatal(err)
		}
	}
	switchTo(true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	opened := make(chan net.Listener, 3)
	done := make(chan error, 1)
	go func() {
		done <- serveWhileEnabled(ctx, h, slog.Default(), func() (net.Listener, error) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err == nil {
				opened <- ln
			}
			return ln, err
		})
	}()
	select {
	case <-opened:
		t.Fatal("started disabled")
	case <-time.After(30 * time.Millisecond):
	}
	for range 2 {
		switchTo(false)
		var ln net.Listener
		select {
		case ln = <-opened:
		case <-time.After(time.Second):
			t.Fatal("not restarted")
		}
		switchTo(true)
		deadline := time.Now().Add(time.Second)
		for {
			c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
			if err != nil {
				break
			}
			c.Close()
			if time.Now().After(deadline) {
				t.Fatal("listener still accepting")
			}
			time.Sleep(time.Millisecond)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestFunnelSecurity(t *testing.T) {
	m, h := testMobile(t)
	token, cert := privatePair(t, m, h)
	other, second := privatePair(t, m, h)
	srv := httptest.NewUnstartedServer(h.Handler())
	srv.Config.ErrorLog = quietHTTPLog
	srv.Config.ConnState = connectionGuard(m)
	srv.Config.ConnContext = connContext
	srv.TLS = funnelTLS(h, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil })
	srv.StartTLS()
	defer srv.Close()
	client := func(certs ...tls.Certificate) *http.Client {
		cfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		cfg.Certificates = certs
		cfg.ServerName = h.Host
		tr := &http.Transport{TLSClientConfig: cfg}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 3 * time.Second}
	}
	get := func(c *http.Client, tok, path string) int {
		req, err := http.NewRequest("GET", srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = h.Host
		req.Header.Set("Authorization", "Bearer "+tok)
		res, err := c.Do(req)
		if err != nil {
			var remote *net.OpError
			if !errors.As(err, &remote) || remote.Op != "remote error" || !strings.Contains(remote.Err.Error(), "tls:") {
				t.Fatalf("not a TLS alert: %v", err)
			}
			return 0
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		return res.StatusCode
	}
	const inbox = "/mobile/v1/requests"
	c := client(cert)
	if got := get(c, token, inbox); got != 200 {
		t.Fatal("valid credential", got)
	}
	if get(client(), token, inbox) != 0 {
		t.Fatal("no cert reached HTTP")
	}
	extra := cert
	extra.Certificate = [][]byte{cert.Certificate[0], second.Certificate[0]}
	if get(client(extra), token, inbox) != 0 {
		t.Fatal("extra cert reached HTTP")
	}
	if get(c, other, inbox) != 401 || get(c, "", inbox) != 401 {
		t.Fatal("missing or mismatched token")
	}
	for _, path := range []string{EnrollmentPath, "/admin", "/api/mobile/status"} {
		if get(c, token, path) != 404 {
			t.Fatal("public route", path)
		}
	}
	stream := func(c *http.Client, tok string) *websocket.Conn {
		ws, _, err := websocket.Dial(t.Context(), srv.URL+"/push/v1/events", &websocket.DialOptions{HTTPClient: c, Host: h.Host, HTTPHeader: http.Header{"Authorization": {"Bearer " + tok}}})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		if _, data, err := ws.Read(ctx); err != nil || string(data) != "changed" {
			t.Fatal("initial hint", err)
		}
		return ws
	}
	closed := func(ws *websocket.Conn) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		defer ws.CloseNow()
		_, _, err := ws.Read(ctx)
		if err == nil || ctx.Err() != nil || websocket.CloseStatus(err) == websocket.StatusPolicyViolation {
			t.Fatal("wrong stream shutdown", err)
		}
	}
	ws := stream(c, token)
	d, err := m.Authenticate(token, cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Revoke("user@example.com", d.ID); err != nil {
		t.Fatal(err)
	}
	closed(ws)
	if get(client(cert), token, inbox) != 0 || get(c, token, inbox) == 200 {
		t.Fatal("revoked leaf accepted")
	}
	ws = stream(client(second), other)
	admin := jit.Identity{Login: "admin@example.com", DeviceID: "n2"}
	if err := m.SetAuthPolicy(admin, jit.MobileBiometric); err != nil {
		t.Fatal(err)
	}
	closed(ws)
	if get(client(second), other, inbox) != 0 {
		t.Fatal("policy-revoked leaf reached HTTP")
	}
	other, second = privatePair(t, m, h)
	ws = stream(client(second), other)
	if err := m.SetDisabled(admin, true); err != nil {
		t.Fatal(err)
	}
	closed(ws)
	if get(client(second), other, inbox) != 0 {
		t.Fatal("disabled leaf reached HTTP")
	}
}
