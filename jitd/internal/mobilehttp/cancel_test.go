package mobilehttp

import (
	"crypto/x509"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCancelNegotiation(t *testing.T) {
	m, h := testMobile(t)
	token, leaf := privatePair(t, m, h)
	cert, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	handler := h.Handler()
	// Only a paired opt-in request with the exact body shape can reach
	// the real stale-challenge rejection (409). Negotiation never signs it.
	const body = `{"nonce":"invalid","signature":"invalid"}`
	for _, tc := range []struct {
		name, header, body        string
		missingCert, missingToken bool
		want                      int
	}{
		{"legacy", "", body, false, false, 404},
		{"unsupported", "2", body, false, false, 404},
		{"no cert", "1", body, true, false, 401},
		{"no bearer", "1", body, false, true, 401},
		{"note", "1", `{"nonce":"invalid","signature":"invalid","note":"reason"}`, false, false, 400},
		{"null note", "1", `{"nonce":"invalid","signature":"invalid","note":null}`, false, false, 400},
		{"unsigned", "1", body, false, false, 409},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "https://example.com/mobile/v1/requests/test/cancel", strings.NewReader(tc.body))
			if !tc.missingCert {
				r.TLS.PeerCertificates = []*x509.Certificate{cert}
			}
			if !tc.missingToken {
				r.Header.Set("Authorization", "Bearer "+token)
			}
			if tc.header != "" {
				r.Header.Set("X-JIT-Own-Cancel", tc.header)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("got %d want %d", w.Code, tc.want)
			}
		})
	}
}
