package jit

import (
	"context"
	"github.com/atoonk/tailscale-jit/jitd/internal/tsapi"
	"testing"
	"time"
)

func TestMobileSwitch(t *testing.T) {
	h, m := mobileHarness(t)
	d, _, e, leaf := enrollWithCert(t, m, bob)
	other, _, e2, leaf2 := enrollWithCert(t, m, bob)
	if leaf.NotBefore.After(h.now.Add(-2*time.Minute)) || leaf.NotAfter.Unix() != h.now.Add(24*time.Hour).Unix() {
		t.Fatal("clock tolerance / expiry")
	}
	if _, err := m.Authenticate(e.Token, leaf2.Raw); MobileStatus(err) != 401 {
		t.Fatal("cross-binding")
	}
	if _, err := m.Authenticate(e.Token, nil); MobileStatus(err) != 401 {
		t.Fatal("token alone")
	}
	if _, err := m.Pair(bob); err != nil {
		t.Fatal(err)
	}
	ch, stop, err := m.Subscribe(d)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	disabled, change := m.SwitchState()
	if disabled {
		t.Fatal("unexpected suspension")
	}
	if err := m.SetDisabled(carol, true); err != nil {
		t.Fatal(err)
	}
	for _, signal := range []<-chan struct{}{ch, d.Revoked(), change} {
		select {
		case <-signal:
		default:
			t.Fatal("session survived suspension")
		}
	}
	if len(m.pairs) != 0 || m.VerifyClient(leaf) == nil {
		t.Fatal("suspension bypass")
	}
	if _, err := m.Pair(bob); MobileStatus(err) != 503 {
		t.Fatal("issued pair while disabled")
	}
	if _, err := m.Authenticate(e.Token, leaf.Raw); MobileStatus(err) != 503 {
		t.Fatal("expected temporary failure")
	}
	if err := m.Revoke(bob.Login, other.ID); err != nil {
		t.Fatal(err)
	}
	again, err := NewMobile(h.svc, mobileOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if disabled, _ := again.SwitchState(); !disabled || again.VerifyClient(leaf) == nil {
		t.Fatal("lost disabled state")
	}
	h.now = h.now.Add(time.Hour)
	if err := again.SetDisabled(carol, false); err != nil {
		t.Fatal(err)
	}
	again, err = NewMobile(h.svc, mobileOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if len(again.switchAudit) != 2 || !again.switchAudit[0].Disabled || again.switchAudit[1].Disabled || again.switchAudit[0].Actor != carol.Login {
		t.Fatal("missing switch audit")
	}
	renewed, err := again.Authenticate(e.Token, leaf.Raw)
	if err != nil || renewed.Expires != d.Expires {
		t.Fatal("did not retain original expiry", err)
	}
	if _, err := again.Authenticate(e2.Token, leaf2.Raw); MobileStatus(err) != 401 {
		t.Fatal("restored revoked device")
	}
	if _, err := again.record(d); err == nil {
		t.Fatal("restored interrupted session")
	}
}

// Decide revalidates membership inside the service's vote check. Interrupt
// it there, after proof validation but before the final active-session check.
type interruptMembership struct {
	*mobileTS
	interrupt func()
}

func (ts *interruptMembership) ListDevices(ctx context.Context) ([]tsapi.Device, error) {
	if f := ts.interrupt; f != nil {
		ts.interrupt = nil
		f()
	}
	return ts.mobileTS.ListDevices(ctx)
}
func TestMobileInterruptedDecision(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
	}{{"revoke", 401}, {"suspend", 503}, {"tighten", 401}} {
		t.Run(tc.name, func(t *testing.T) {
			h, m := mobileHarness(t)
			d, key, _ := enrollMobile(t, m, bob)
			r := mobileSubmit(t, h, rdpFlow(false))
			nonce, sig := mobileSigned(t, m, d, key, r.ID, "approve", "")
			h.svc.TS = &interruptMembership{h.svc.TS.(*mobileTS), func() {
				var err error
				if tc.name == "tighten" {
					err = m.SetAuthPolicy(carol, MobileBiometric)
				} else if tc.name == "revoke" {
					err = m.Revoke(bob.Login, d.ID)
				} else {
					err = m.SetDisabled(carol, true)
				}
				if err != nil {
					t.Fatal(err)
				}
			}}
			if _, err := m.Decide(ctx, d, r.ID, "approve", nonce, sig, ""); MobileStatus(err) != tc.status {
				t.Fatalf("got %v; want %d", err, tc.status)
			}
			if saved := h.svc.Request(r.ID); saved.Status != StatusPending || len(saved.Approvals) != 0 {
				t.Fatal("vote or grant persisted")
			}
			if devices := m.Devices(bob.Login); tc.name == "suspend" && (len(devices) != 1 || devices[0].Expires != d.Expires) {
				t.Fatal("suspension changed enrollment")
			}
		})
	}
}

func TestMobileStoreFailure(t *testing.T) {
	h, m := mobileHarness(t)
	d, _, e, cert := enrollWithCert(t, m, bob)
	_, _, _, other := enrollWithCert(t, m, alice)
	if err := h.svc.Store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m.Revoke(bob.Login, d.ID); err == nil {
		t.Fatal("lost persistence failure")
	}
	if _, err := m.Authenticate(e.Token, cert.Raw); err == nil {
		t.Fatal("still authorized")
	}
	if err := m.SetDisabled(carol, true); err == nil {
		t.Fatal("lost persistence failure")
	}
	if err := m.SetDisabled(carol, false); err == nil {
		t.Fatal("enabled on failure")
	}
	if m.VerifyClient(other) == nil {
		t.Fatal("still serving")
	}
}

func TestMobileLegacyPurge(t *testing.T) {
	h, m := mobileHarness(t)
	m.devices["legacy"] = mobileRecord{Login: bob.Login, ID: "legacy", Expires: h.now.Add(time.Hour).Unix()}
	if err := h.svc.Store.PutSetting(mobileSetting, mobileState{Instance: m.instance, Origin: m.origin, Devices: m.devices}); err != nil {
		t.Fatal(err)
	}
	again, err := NewMobile(h.svc, mobileOrigin)
	if err != nil {
		t.Fatal(err)
	}
	var state mobileState
	if _, err := h.svc.Store.GetSetting(mobileSetting, &state); err != nil || len(state.Devices) != 0 || len(again.Devices(bob.Login)) != 0 {
		t.Fatal("legacy bearer survived")
	}
}
