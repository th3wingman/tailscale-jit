package jit

import (
	"bytes"
	"context"
	"crypto/x509"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func renewalLeaf(t *testing.T, res MobileRenewal) *x509.Certificate {
	t.Helper()
	der, err := mobileEncoding.DecodeString(res.ClientCert)
	if err != nil {
		t.Fatal("replacement encoding invalid")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || cert.NotAfter.Unix() != res.Expires {
		t.Fatal("replacement expiry invalid")
	}
	return cert
}

func TestMobileRenewalThreshold(t *testing.T) {
	h, m := mobileHarness(t)
	p, err := m.Pair(bob)
	if err != nil || p.Expires != h.now.Unix()+300 {
		t.Fatal("pairing lifetime changed")
	}
	d, _, e, leaf := enrollWithCert(t, m, bob, true)
	if e.Expires != h.now.Unix()+mobileRenewalTTL {
		t.Fatal("new enrollment did not opt in")
	}
	h.now = time.Unix(e.Expires-mobileRenewalWindow-1, 0)
	if _, err := m.Renew(ctx, d, leaf.Raw); MobileStatus(err) != 409 {
		t.Fatal("early renewal accepted")
	}
	h.now = h.now.Add(time.Second)
	res, err := m.Renew(ctx, d, leaf.Raw)
	if err != nil || res.Expires != h.now.Unix()+mobileRenewalTTL {
		t.Fatal("threshold renewal rejected or incorrect expiry", err)
	}
	if !bytes.Equal(renewalLeaf(t, res).RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) {
		t.Fatal("transport key changed")
	}
	newDevice, err := m.Authenticate(e.Token, renewalLeaf(t, res).Raw)
	if err != nil || newDevice.ID != d.ID || newDevice.Expires != res.Expires {
		t.Fatal("replacement lost enrollment identity")
	}
	if _, err := m.Renew(ctx, newDevice, renewalLeaf(t, res).Raw); MobileStatus(err) != 409 {
		t.Fatal("replacement renewed early")
	}
	// The next cycle rotates the previous pin only after it has expired.
	h.now = time.Unix(res.Expires-mobileRenewalWindow, 0)
	next, err := m.Renew(ctx, newDevice, renewalLeaf(t, res).Raw)
	if err != nil || next.Expires != h.now.Unix()+mobileRenewalTTL {
		t.Fatal("second renewal cycle failed", err)
	}
	if _, err := m.Authenticate(e.Token, leaf.Raw); MobileStatus(err) != 401 {
		t.Fatal("superseded original leaf survived")
	}
	retry, err := m.Renew(ctx, newDevice, renewalLeaf(t, res).Raw)
	if err != nil || retry != next {
		t.Fatal("second cycle retry changed response")
	}
}

func TestMobileRenewalLegacyLostResponse(t *testing.T) {
	h, m := mobileHarness(t)
	d, key, e, leaf := enrollWithCert(t, m, bob)
	before := m.devices[d.tokenHash]
	if e.Expires != h.now.Unix()+86400 {
		t.Fatal("legacy enrollment TTL changed")
	}
	oldStream, stop, err := m.Subscribe(d)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	const count = 12
	results := make(chan MobileRenewal, count)
	errors := make(chan error, count)
	var wg sync.WaitGroup
	for range count {
		wg.Go(func() {
			res, err := m.Renew(ctx, d, leaf.Raw)
			results <- res
			errors <- err
		})
	}
	wg.Wait()
	close(results)
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal("concurrent renewal failed", err)
		}
	}
	var res MobileRenewal
	for got := range results {
		if res == (MobileRenewal{}) {
			res = got
		}
		if got != res {
			t.Fatal("concurrent retries returned different replacements")
		}
	}
	if res.Expires != h.now.Unix()+mobileRenewalTTL {
		t.Fatal("legacy upgrade expiry incorrect")
	}
	after := m.devices[d.tokenHash]
	if before.ID != after.ID || before.Login != after.Login || before.PublicKey != after.PublicKey || before.AuthPolicy != after.AuthPolicy || before.Node != after.Node || before.Name != after.Name || len(m.devices) != 1 {
		t.Fatal("renewal changed enrollment identity or policy")
	}
	if after.PreviousExpires != e.Expires || after.PreviousCertHash != before.CertHash || after.ClientCert != res.ClientCert {
		t.Fatal("incomplete recovery record")
	}
	// Renewal cannot authorize decisions without the existing per-use proof.
	r := mobileSubmit(t, h, rdpFlow(false))
	newLeaf := renewalLeaf(t, res)
	current, err := m.Authenticate(e.Token, newLeaf.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Decide(ctx, current, r.ID, "approve", "invalid", "invalid", ""); MobileStatus(err) != 409 {
		t.Fatal("renewal bypassed decision proof")
	}
	nonce, sig := mobileSigned(t, m, current, key, r.ID, "approve", "")
	if _, err := m.Decide(ctx, current, r.ID, "approve", nonce, sig, ""); err != nil {
		t.Fatal("existing decision key stopped working", err)
	}
	// A fresh backend must return the exact persisted DER, not reissue it.
	h.now = h.now.Add(time.Hour)
	again, err := NewMobile(h.svc, mobileOrigin)
	if err != nil || again.instance != m.instance || again.origin != m.origin {
		t.Fatal("restart failed or identity changed", err)
	}
	previous, err := again.Authenticate(e.Token, leaf.Raw)
	if err != nil || previous.Expires != e.Expires {
		t.Fatal("previous leaf inherited replacement lifetime")
	}
	retry, err := again.Renew(ctx, previous, leaf.Raw)
	if err != nil || retry != res {
		t.Fatal("restart retry changed committed response", err)
	}
	h.now = time.Unix(e.Expires-1, 0)
	if _, err := m.Authenticate(e.Token, leaf.Raw); err != nil || m.VerifyClient(leaf) != nil {
		t.Fatal("old leaf expired early")
	}
	h.now = h.now.Add(time.Second)
	if _, err := m.Authenticate(e.Token, leaf.Raw); MobileStatus(err) != 401 || m.VerifyClient(leaf) == nil {
		t.Fatal("old leaf accepted at original expiry")
	}
	if _, err := m.record(d); MobileStatus(err) != 401 {
		t.Fatal("old request capability inherited new lifetime")
	}
	if _, err := m.Renew(ctx, d, leaf.Raw); MobileStatus(err) != 401 {
		t.Fatal("expired previous leaf renewed")
	}
	m.mu.Lock()
	m.closeInvalidLocked()
	m.mu.Unlock()
	if _, open := <-oldStream; open {
		t.Fatal("expired old stream survived")
	}
	if _, err := m.Authenticate(e.Token, newLeaf.Raw); err != nil || m.VerifyClient(newLeaf) != nil {
		t.Fatal("new leaf invalidated with old leaf")
	}
	h.now = time.Unix(res.Expires, 0)
	if _, err := m.Renew(ctx, current, newLeaf.Raw); MobileStatus(err) != 401 {
		t.Fatal("expired current leaf renewed")
	}
}

func TestMobileRenewalReopenStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "renewal.db")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := t0
	svc := &Service{Store: store, TS: &mobileTS{users: []Identity{bob}}, Now: func() time.Time { return now }}
	m, err := NewMobile(svc, mobileOrigin)
	if err != nil {
		t.Fatal(err)
	}
	d, _, e, oldLeaf := enrollWithCert(t, m, bob)
	res, err := m.Renew(ctx, d, oldLeaf.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	svc.Store = store
	now = now.Add(time.Hour)
	again, err := NewMobile(svc, mobileOrigin)
	if err != nil {
		t.Fatal(err)
	}
	previous, err := again.Authenticate(e.Token, oldLeaf.Raw)
	if err != nil || previous.Expires != e.Expires {
		t.Fatal("reopened store lost previous leaf")
	}
	retry, err := again.Renew(ctx, previous, oldLeaf.Raw)
	if err != nil || retry != res {
		t.Fatal("reopened store lost exact replacement")
	}
	if _, err := again.Authenticate(e.Token, renewalLeaf(t, res).Raw); err != nil {
		t.Fatal("reopened store lost replacement pin")
	}
}

func TestMobileRenewalPersistenceFailure(t *testing.T) {
	h, m := mobileHarness(t)
	d, _, e, leaf := enrollWithCert(t, m, bob)
	before := m.devices[d.tokenHash]
	if _, err := h.svc.Store.db.Exec("PRAGMA query_only=ON"); err != nil {
		t.Fatal(err)
	}
	res, err := m.Renew(ctx, d, leaf.Raw)
	if err == nil || res != (MobileRenewal{}) || m.devices[d.tokenHash] != before {
		t.Fatal("failed persistence activated a replacement")
	}
	var stored mobileState
	if _, err := h.svc.Store.GetSetting(mobileSetting, &stored); err != nil || stored.Devices[d.tokenHash] != before {
		t.Fatal("failed persistence changed durable record")
	}
	if _, err := m.Authenticate(e.Token, leaf.Raw); err != nil || m.VerifyClient(leaf) != nil {
		t.Fatal("failed renewal invalidated old enrollment")
	}
	if _, err := h.svc.Store.db.Exec("PRAGMA query_only=OFF"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Renew(ctx, d, leaf.Raw); err != nil {
		t.Fatal("retry after storage recovery failed", err)
	}
}

func TestMobileRenewalInvalidation(t *testing.T) {
	for _, mode := range []string{"revoke", "disable", "policy", "membership", "mismatched leaf", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			h, m := mobileHarness(t)
			d, _, e, leaf := enrollWithCert(t, m, bob)
			res, err := m.Renew(ctx, d, leaf.Raw)
			if err != nil {
				t.Fatal(err)
			}
			currentLeaf := renewalLeaf(t, res)
			current, err := m.Authenticate(e.Token, currentLeaf.Raw)
			if err != nil {
				t.Fatal(err)
			}
			requestContext := ctx
			want := 401
			switch mode {
			case "revoke":
				err = m.Revoke(bob.Login, d.ID)
			case "disable":
				err = m.SetDisabled(carol, true)
				want = 503
			case "policy":
				err = m.SetAuthPolicy(carol, MobileBiometric)
			case "membership":
				h.svc.TS.(*mobileTS).users = nil
				want = 403
			case "mismatched leaf":
				_, _, _, other := enrollWithCert(t, m, alice)
				leaf, currentLeaf = other, other
			case "canceled":
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				requestContext = canceled
				want = 500
			}
			if err != nil {
				t.Fatal(err)
			}
			for i, device := range []MobileDevice{d, current} {
				cert := []*x509.Certificate{leaf, currentLeaf}[i]
				if _, err := m.Renew(requestContext, device, cert.Raw); MobileStatus(err) != want {
					t.Fatalf("invalidated renewal status %d; want %d", MobileStatus(err), want)
				}
				if mode == "revoke" || mode == "disable" || mode == "policy" {
					if _, err := m.Authenticate(e.Token, cert.Raw); err == nil || m.VerifyClient(cert) == nil {
						t.Fatal("invalidated pin accepted")
					}
				}
			}
		})
	}
}

func TestMobileRenewalRechecksAfterMembership(t *testing.T) {
	for _, mode := range []string{"revoke", "disable", "policy", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			h, m := mobileHarness(t)
			d, _, _, leaf := enrollWithCert(t, m, bob)
			before := m.devices[d.tokenHash]
			want := 401
			if mode == "disable" {
				want = 503
			}
			h.svc.TS = &interruptMembership{h.svc.TS.(*mobileTS), func() {
				var err error
				switch mode {
				case "revoke":
					err = m.Revoke(bob.Login, d.ID)
				case "disable":
					err = m.SetDisabled(carol, true)
				case "policy":
					err = m.SetAuthPolicy(carol, MobileBiometric)
				case "expiry":
					h.now = time.Unix(d.Expires, 0)
				}
				if err != nil {
					t.Fatal(err)
				}
			}}
			if _, err := m.Renew(ctx, d, leaf.Raw); MobileStatus(err) != want {
				t.Fatal("interrupted renewal committed")
			}
			if r, ok := m.devices[d.tokenHash]; ok && r != before {
				t.Fatal("interrupted renewal changed record")
			}
		})
	}
}
