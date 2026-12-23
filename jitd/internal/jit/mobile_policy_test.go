package jit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"strings"
	"testing"
)

func TestMobileEnrollmentFixture(t *testing.T) {
	fields := enrollmentFields(mobileOrigin, "instance", "user@example.com", "fixture", "decision", "transport", MobileScreenLock)
	const want = "jit-enroll-v3\nhttps://jit.example.ts.net:8443\ninstance\nuser@example.com\nfixture\ndecision\ntransport\nscreen_lock"
	if strings.Join(fields, "\n") != want {
		t.Fatal("v3 field order mismatch")
	}
}

func TestMobilePolicySignatures(t *testing.T) {
	_, m := mobileHarness(t)
	p, err := m.Pair(bob)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(p)
	if err != nil || !strings.Contains(string(encoded), `"auth_policy":"screen_lock"`) {
		t.Fatal("missing default policy")
	}
	gen := func() (*ecdsa.PrivateKey, string) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		b, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		return k, mobileEncoding.EncodeToString(b)
	}
	decision, pub := gen()
	transport, tk := gen()
	fields := enrollmentFields(p.Origin, p.Instance, p.Login, p.Secret, pub, tk, p.AuthPolicy)
	wrong := enrollmentFields(p.Origin, p.Instance, p.Login, p.Secret, pub, tk, MobileBiometric)
	old := []string{"jit-enroll-v2", p.Origin, p.Instance, p.Login, p.Secret, pub, tk}
	enroll := func(a, b []string) int {
		_, err := m.Enroll(bob, p.Secret, pub, signMobile(t, decision, a...), tk, signMobile(t, transport, b...))
		return MobileStatus(err)
	}
	if enroll(old, old) != 403 || enroll(wrong, fields) != 403 || enroll(fields, wrong) != 403 {
		t.Fatal("accepted unbound or tampered policy")
	}
	if err := m.SetAuthPolicy(carol, MobileBiometric); err != nil {
		t.Fatal(err)
	}
	if err := m.SetAuthPolicy(carol, MobileScreenLock); err != nil {
		t.Fatal(err)
	}
	if enroll(fields, fields) != 401 {
		t.Fatal("old pairing code revived")
	}
}

func TestMobilePolicyTransitions(t *testing.T) {
	h, m := mobileHarness(t)
	if m.AuthPolicy() != MobileScreenLock {
		t.Fatal("wrong default")
	}
	for _, bad := range []string{"", "pin", "BIOMETRIC", "screen_lock "} {
		if MobileStatus(m.SetAuthPolicy(carol, bad)) != 400 {
			t.Fatal("invalid policy accepted")
		}
	}
	if MobileStatus(m.SetAuthPolicy(agent, MobileBiometric)) != 403 {
		t.Fatal("nonhuman policy change")
	}
	set := func(policy string) {
		t.Helper()
		if err := m.SetAuthPolicy(carol, policy); err != nil {
			t.Fatal(err)
		}
	}
	set(MobileBiometric)
	strong, _, e, cert := enrollWithCert(t, m, bob)
	set(MobileScreenLock)
	if m.VerifyClient(cert) != nil {
		t.Fatal("loosening revoked strong device")
	}
	weak, _, w, other := enrollWithCert(t, m, bob)
	set(MobileBiometric)
	select {
	case <-weak.Revoked():
	default:
		t.Fatal("weak session survived")
	}
	select {
	case <-strong.Revoked():
		t.Fatal("strong session interrupted")
	default:
	}
	if _, err := m.Authenticate(w.Token, other.Raw); MobileStatus(err) != 401 || m.VerifyClient(other) == nil {
		t.Fatal("weak credential survived")
	}
	if err := m.SetDisabled(carol, true); err != nil {
		t.Fatal(err)
	}
	_, change := m.SwitchState()
	set(MobileScreenLock)
	set(MobileBiometric)
	select {
	case <-change:
		t.Fatal("policy change toggled listener")
	default:
	}
	again, err := NewMobile(h.svc, mobileOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if disabled, _ := again.SwitchState(); !disabled || again.AuthPolicy() != MobileBiometric || again.VerifyClient(cert) == nil {
		t.Fatal("restart lost suspension or policy")
	}
	if last := again.switchAudit[len(again.switchAudit)-1]; last.Actor != carol.Login || last.AuthPolicy != MobileBiometric || !last.Disabled {
		t.Fatal("missing policy audit")
	}
	if err := again.SetDisabled(carol, false); err != nil {
		t.Fatal(err)
	}
	d, err := again.Authenticate(e.Token, cert.Raw)
	if err != nil || d.Expires != strong.Expires {
		t.Fatal("strong credential changed")
	}
	if again.VerifyClient(other) == nil {
		t.Fatal("weak credential revived")
	}
}

func TestMobileLegacyPolicyMigration(t *testing.T) {
	h, m := mobileHarness(t)
	d, _, _, cert := enrollWithCert(t, m, bob)
	rec := m.devices[d.tokenHash]
	rec.AuthPolicy = ""
	state := mobileState{Instance: m.instance, Origin: m.origin, Devices: map[string]mobileRecord{d.tokenHash: rec}}
	save := func() {
		t.Helper()
		if err := h.svc.Store.PutSetting(mobileSetting, state); err != nil {
			t.Fatal(err)
		}
	}
	save()
	again, err := NewMobile(h.svc, mobileOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if again.AuthPolicy() != MobileScreenLock || again.devices[d.tokenHash].AuthPolicy != MobileBiometric {
		t.Fatal("legacy migration")
	}
	if err := again.SetAuthPolicy(carol, MobileBiometric); err != nil || again.VerifyClient(cert) != nil {
		t.Fatal("legacy strong device lost")
	}
	state.AuthPolicy = MobileBiometric
	rec.AuthPolicy = MobileScreenLock
	state.Devices[d.tokenHash] = rec
	save()
	again, err = NewMobile(h.svc, mobileOrigin)
	if err != nil || len(again.devices) != 0 {
		t.Fatal("weaker persisted record survived strict start")
	}
	state.AuthPolicy = "unexpected"
	save()
	if _, err := NewMobile(h.svc, mobileOrigin); err == nil {
		t.Fatal("unknown persisted policy defaulted")
	}
}

func TestMobilePolicyStoreFailure(t *testing.T) {
	h, m := mobileHarness(t)
	d, _, _, cert := enrollWithCert(t, m, bob)
	if err := h.svc.Store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := NewMobile(h.svc, mobileOrigin); err == nil {
		t.Fatal("failed read allowed start")
	}
	if err := m.SetAuthPolicy(carol, MobileBiometric); err == nil || m.AuthPolicy() != MobileBiometric || m.VerifyClient(cert) == nil {
		t.Fatal("failed tighten did not deny")
	}
	select {
	case <-d.Revoked():
	default:
		t.Fatal("session still active")
	}
	if err := m.SetAuthPolicy(carol, MobileBiometric); err == nil {
		t.Fatal("false retry success")
	}
	if err := m.SetAuthPolicy(carol, MobileScreenLock); err == nil || m.AuthPolicy() != MobileBiometric {
		t.Fatal("failed loosen relaxed policy")
	}
}
