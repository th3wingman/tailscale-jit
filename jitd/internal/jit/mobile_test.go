package jit

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/tailscale-jit/jitd/internal/tsapi"
)

const mobileOrigin = "https://jit.example.ts.net:8443"

type mobileTS struct {
	*fakeTS
	users []Identity
}

func (f *mobileTS) ListDevices(context.Context) ([]tsapi.Device, error) {
	var out []tsapi.Device
	for _, u := range f.users {
		out = append(out, tsapi.Device{NodeID: u.DeviceID, Authorized: true, User: u.Login})
	}
	return out, nil
}
func mobileHarness(t *testing.T) (*harness, *Mobile) {
	t.Helper()
	h := newHarness(t)
	h.svc.TS = &mobileTS{h.ts, []Identity{alice, bob, carol}}
	m, err := NewMobile(h.svc, mobileOrigin)
	if err != nil {
		t.Fatal(err)
	}
	return h, m
}
func signMobile(t *testing.T, k *ecdsa.PrivateKey, fields ...string) string {
	t.Helper()
	digest := sha256.Sum256([]byte(strings.Join(fields, "\n")))
	sig, err := ecdsa.SignASN1(rand.Reader, k, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(sig)
}
func enrollMobile(t *testing.T, m *Mobile, user Identity) (MobileDevice, *ecdsa.PrivateKey, string) {
	t.Helper()
	d, k, e, _ := enrollWithCert(t, m, user)
	return d, k, e.Token
}
func enrollWithCert(t *testing.T, m *Mobile, user Identity, renewal ...bool) (MobileDevice, *ecdsa.PrivateKey, MobileEnrollment, *x509.Certificate) {
	t.Helper()
	p, err := m.Pair(user)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.RawURLEncoding.EncodeToString(spki)
	transport, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&transport.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	tk := mobileEncoding.EncodeToString(der)
	fields := []string{"jit-enroll-v3", p.Origin, p.Instance, p.Login, p.Secret, pub, tk, p.AuthPolicy}
	sig, proof := signMobile(t, key, fields...), signMobile(t, transport, fields...)
	if _, err := m.Enroll(user, p.Secret, pub, "invalid", tk, proof); MobileStatus(err) != 403 {
		t.Fatal("missing key proof accepted")
	}
	for _, bad := range []Identity{{Login: "other@example.com", DeviceID: "n"}, {Login: user.Login, DeviceID: "n", Tags: []string{"tag:test"}}, {Login: user.Login, Via: ViaMobile, DeviceID: "n"}} {
		if _, err := m.Enroll(bad, p.Secret, pub, sig, tk, proof); MobileStatus(err) != 403 {
			t.Fatal("invalid identity accepted", err)
		}
	}
	if _, err := m.Enroll(user, p.Secret, pub, sig, tk, "invalid"); MobileStatus(err) != 403 {
		t.Fatal("missing transport proof accepted")
	}
	v1 := signMobile(t, key, "jit-enroll-v1", p.Origin, p.Instance, p.Login, p.Secret, pub)
	if _, err := m.Enroll(user, p.Secret, pub, v1, tk, proof); MobileStatus(err) != 403 {
		t.Fatal("legacy accepted")
	}
	same := signMobile(t, key, append(fields[:5:5], pub, pub, p.AuthPolicy)...)
	if _, err := m.Enroll(user, p.Secret, pub, same, pub, same); MobileStatus(err) != 403 {
		t.Fatal("same key accepted")
	}
	e, err := m.EnrollWithRenewal(user, p.Secret, pub, sig, tk, proof, len(renewal) == 1 && renewal[0])
	if err != nil {
		t.Fatal(err)
	}
	if e.Login != user.Login || e.Instance != p.Instance {
		t.Fatal("identity mismatch")
	}
	if _, err := m.Enroll(user, p.Secret, pub, sig, tk, proof); err == nil {
		t.Fatal("pair reused")
	}
	leaf, err := mobileEncoding.DecodeString(e.ClientCert)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(leaf)
	if err != nil {
		t.Fatal(err)
	}
	if !transport.PublicKey.Equal(cert.PublicKey) || cert.NotAfter.Unix() != e.Expires || m.VerifyClient(cert) != nil {
		t.Fatal("wrong leaf")
	}
	d, err := m.Authenticate(e.Token, leaf)
	if err != nil {
		t.Fatal(err)
	}
	return d, key, e, cert
}
func mobileSubmit(t *testing.T, h *harness, w Workflow) *AccessRequest {
	t.Helper()
	flow := h.workflow(t, w)
	r, err := h.svc.Submit(ctx, alice, NewRequest{WorkflowID: flow.ID, Duration: Duration(time.Minute * 30), Reason: "migration"})
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func mobileSigned(t *testing.T, m *Mobile, d MobileDevice, k *ecdsa.PrivateKey, id, action, note string) (string, string) {
	t.Helper()
	detail, err := m.Detail(ctx, d, id)
	if err != nil {
		t.Fatal(err)
	}
	b, err := base64.RawURLEncoding.DecodeString(detail.Review)
	if err != nil {
		t.Fatal(err)
	}
	var v MobileReview
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if v.ID != id || v.Requester != alice.Login || !strings.Contains(v.Access, "windows_rdp") || v.Reason != "migration" {
		t.Fatal("incorrect review")
	}
	digest := sha256.Sum256(b)
	for _, c := range detail.Challenges {
		if c.Action != action {
			continue
		}
		fields := []string{"jit-decision-v1", v.Instance, d.ID, id, base64.RawURLEncoding.EncodeToString(digest[:]), action, c.Nonce, strconv.FormatInt(c.Expires, 10)}
		if action == "decline" {
			fields = append(fields, note)
		}
		return c.Nonce, signMobile(t, k, fields...)
	}
	t.Fatal("no challenge")
	return "", ""
}
func TestMobileEnrollment(t *testing.T) {
	h, m := mobileHarness(t)
	if _, err := m.Pair(agent); err == nil {
		t.Fatal("tagged device paired")
	}
	d, _, e, cert := enrollWithCert(t, m, bob)
	again, err := NewMobile(h.svc, mobileOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if again.instance != m.instance {
		t.Fatal("instance changed")
	}
	if _, err := again.Authenticate(e.Token, cert.Raw); err != nil {
		t.Fatal(err)
	}
	if _, err := NewMobile(h.svc, "https://other.example.ts.net:8443"); err == nil {
		t.Fatal("origin changed")
	}
	if err := m.Revoke(alice.Login, d.ID); MobileStatus(err) != 404 {
		t.Fatal("revoked another login")
	}
	ch, stop, err := m.Subscribe(d)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if err := m.Revoke(bob.Login, d.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := <-ch; ok {
		t.Fatal("stream still open")
	}
	if _, err := m.Authenticate(e.Token, cert.Raw); MobileStatus(err) != 401 || m.VerifyClient(cert) == nil {
		t.Fatal("revoked bearer")
	}
	_, _, e, cert = enrollWithCert(t, m, bob)
	h.now = h.now.Add(24 * time.Hour)
	if _, err := m.Authenticate(e.Token, cert.Raw); MobileStatus(err) != 401 || m.VerifyClient(cert) == nil {
		t.Fatal("expired bearer")
	}
}
func TestMobileSelfApproval(t *testing.T) {
	for _, tc := range []struct {
		name              string
		allowed, approver bool
	}{
		{"allowed", true, true}, {"disabled", false, true}, {"not approver", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, m := mobileHarness(t)
			d, key, _ := enrollMobile(t, m, alice)
			w := rdpFlow(tc.allowed)
			if tc.approver {
				w.Approvers = append(w.Approvers, Principal(alice.Login))
			}
			r := mobileSubmit(t, h, w)
			list, err := m.List(ctx, d)
			if err != nil {
				t.Fatal(err)
			}
			detail, err := m.Detail(ctx, d, r.ID)
			if !tc.allowed || !tc.approver {
				if len(list.Requests) != 0 || MobileStatus(err) != 404 {
					t.Fatal("ineligible self request visible", err)
				}
				return
			}
			if err != nil || len(list.Requests) != 1 || !list.Requests[0].CanApprove || list.Requests[0].CanDecline || len(detail.Challenges) != 1 || detail.Challenges[0].Action != "approve" {
				t.Fatal("incorrect self actions", err)
			}
			nonce, sig := mobileSigned(t, m, d, key, r.ID, "approve", "")
			result, err := m.Decide(ctx, d, r.ID, "approve", nonce, sig, "")
			if err != nil || result.Status != "approved" {
				t.Fatal("self approval failed", err)
			}
		})
	}
}

func TestMobileQuorumAndReplay(t *testing.T) {
	h, m := mobileHarness(t)
	d, key, _ := enrollMobile(t, m, bob)
	w := rdpFlow(false)
	w.ApprovalsRequired = 2
	r := mobileSubmit(t, h, w)
	nonce, sig := mobileSigned(t, m, d, key, r.ID, "approve", "")
	outcomes := make(chan int, 2)
	for range 2 {
		go func() {
			result, err := m.Decide(ctx, d, r.ID, "approve", nonce, sig, "")
			if err == nil && (result.Count != 1 || result.Required != 2 || result.Status != "pending") {
				t.Error("wrong quorum")
			}
			outcomes <- MobileStatus(err)
		}()
	}
	a, b := <-outcomes, <-outcomes
	if min(a, b) != 200 || max(a, b) != 409 {
		t.Fatal(a, b)
	}
	got, err := h.svc.Approve(ctx, bob, r.ID, "")
	if err != nil || len(got.Approvals) != 1 || got.Approvals[0].Via != ViaMobile || got.Approvals[0].Actor != bob.Login || got.Approvals[0].DeviceID != "" {
		t.Fatal("duplicate vote or incorrect provenance", err)
	}
	got, err = h.svc.Approve(ctx, carol, r.ID, "")
	if err != nil || got.Status != StatusApproved {
		t.Fatal("missing grant", err)
	}
}
func TestMobileDecline(t *testing.T) {
	h, m := mobileHarness(t)
	d, key, _ := enrollMobile(t, m, bob)
	r := mobileSubmit(t, h, rdpFlow(false))
	nonce, sig := mobileSigned(t, m, d, key, r.ID, "decline", "not needed")
	for _, note := range []string{"", "\n", "not needed ", "different"} {
		if _, err := m.Decide(ctx, d, r.ID, "decline", nonce, sig, note); err == nil {
			t.Fatal("invalid note accepted")
		}
	}
	if _, err := m.Decide(ctx, d, r.ID, "approve", nonce, sig, ""); err == nil {
		t.Fatal("action swapped")
	}
	result, err := m.Decide(ctx, d, r.ID, "decline", nonce, sig, "not needed")
	if err != nil || result.Status != "declined" {
		t.Fatal(err)
	}
	events := h.svc.Request(r.ID).Timeline
	e := events[len(events)-1]
	if e.Via != ViaMobile || e.Note != "not needed" || e.Actor != bob.Login {
		t.Fatal("audit mismatch")
	}
}
func TestMobileFreshness(t *testing.T) {
	for _, change := range []string{"terms", "expiry", "browser", "membership", "revoked"} {
		t.Run(change, func(t *testing.T) {
			h, m := mobileHarness(t)
			d, k, _ := enrollMobile(t, m, bob)
			r := mobileSubmit(t, h, rdpFlow(false))
			nonce, sig := mobileSigned(t, m, d, k, r.ID, "approve", "")
			switch change {
			case "terms":
				r.Reason = "changed"
				if err := h.svc.save(r); err != nil {
					t.Fatal(err)
				}
			case "expiry":
				h.now = h.now.Add(90 * time.Second)
			case "browser":
				if _, err := h.svc.UpdateWorkflowSlack(r.WorkflowID, bob.Login, func(sl *WorkflowSlack) { sl.BrowserOnly = true }); err != nil {
					t.Fatal(err)
				}
				if _, err := m.Detail(ctx, d, r.ID); MobileStatus(err) != 404 {
					t.Fatal("browser only visible")
				}
			case "membership":
				h.svc.TS.(*mobileTS).users = nil
			case "revoked":
				if err := m.Revoke(bob.Login, d.ID); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := m.Decide(ctx, d, r.ID, "approve", nonce, sig, ""); err == nil {
				t.Fatal("stale grant")
			}
			if len(h.svc.Request(r.ID).Approvals) > 0 {
				t.Fatal("vote persisted")
			}
		})
	}
}
func TestMobileSelfApprovalPush(t *testing.T) {
	h, m := mobileHarness(t)
	d, _, _ := enrollMobile(t, m, alice)
	ch, stop, err := m.Subscribe(d)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	h.svc.Notify = Fanout{nil, m}
	go m.Run(t.Context())
	w := rdpFlow(true)
	w.Approvers = append(w.Approvers, Principal(alice.Login))
	mobileSubmit(t, h, w)
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no eligible self-approval hint")
	}
}

func TestMobilePush(t *testing.T) {
	h, m := mobileHarness(t)
	d, _, _ := enrollMobile(t, m, bob)
	other, _, _ := enrollMobile(t, m, alice)
	ch, stop, _ := m.Subscribe(d)
	defer stop()
	hidden, unsubscribe, _ := m.Subscribe(other)
	defer unsubscribe()
	h.svc.Notify = Fanout{nil, m}
	go m.Run(t.Context())
	r := mobileSubmit(t, h, rdpFlow(false))
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no eligible push")
	}
	select {
	case <-hidden:
		t.Fatal("unrelated hint")
	case <-time.After(20 * time.Millisecond):
	}
	list, err := m.List(ctx, other)
	b, _ := json.Marshal(list)
	if err != nil || string(b) != `{"requests":[]}` {
		t.Fatal("unrelated list")
	}
	if _, err := m.Detail(ctx, other, r.ID); MobileStatus(err) != 404 {
		t.Fatal("unrelated detail")
	}
	if _, err := h.svc.Approve(ctx, carol, r.ID, ""); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no removal hint after another approver acted")
	}
	if list, err := m.List(ctx, d); err != nil || len(list.Requests) != 0 {
		t.Fatal("resolved request still in inbox")
	}
	// This enrollment belongs to the requester: W5's read-only history
	// receives terminal hints even though its legacy inbox stays empty.
	select {
	case <-hidden:
	case <-time.After(time.Second):
		t.Fatal("requester missing history resolution hint")
	}
}

func TestMobileRemovalSeed(t *testing.T) {
	h, m := mobileHarness(t)
	d, _, _ := enrollMobile(t, m, bob)
	r := mobileSubmit(t, h, rdpFlow(false)) // before any notifier or subscription
	ch, stop, err := m.Subscribe(d)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	second, closeSecond, err := m.Subscribe(d)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSecond()
	if _, ok := m.pending[d].versions[r.ID]; !ok {
		t.Fatal("subscription did not seed")
	}
	delete(m.pending, d)
	if _, err := m.List(ctx, d); err != nil || len(m.pending[d].versions) != 1 {
		t.Fatal("sync did not seed")
	}
	h.svc.Notify = m
	go m.Run(t.Context())
	if _, err := h.svc.Decline(ctx, carol, r.ID, "not needed"); err != nil {
		t.Fatal(err)
	}
	for _, stream := range []<-chan struct{}{ch, second} {
		select {
		case <-stream:
		case <-time.After(time.Second):
			t.Fatal("no removal on seeded stream")
		}
	}
	m.notifyInbox(d, newMobileInbox())
	select {
	case <-ch:
		t.Fatal("duplicate terminal hint")
	default:
	}
	next := newMobileInbox()
	next.add(MobileReview{ID: "new"})
	m.notifyInbox(d, next)
	if err := m.Revoke(bob.Login, d.ID); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.pending[d]; ok {
		t.Fatal("revoked enrollment retains inbox")
	}
}
