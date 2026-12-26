package jit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestMobileCancelEligibility(t *testing.T) {
	for _, tc := range []struct {
		name           string
		self, approver bool
	}{
		{"requester only", false, false}, {"self approval disabled", false, true}, {"not approver", true, false}, {"also approver", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, m := mobileHarness(t)
			legacy, key, _ := enrollMobile(t, m, alice)
			own := legacy
			own.OwnCancel = true
			other, _, _ := enrollMobile(t, m, bob)
			other.OwnCancel = true
			w := rdpFlow(tc.self)
			if tc.approver {
				w.Approvers = append(w.Approvers, Principal(alice.Login))
			}
			r := mobileSubmit(t, h, w)
			mayApprove := tc.self && tc.approver
			old, err := m.List(ctx, legacy)
			if err != nil || (len(old.Requests) > 0) != mayApprove {
				t.Fatal("legacy visibility", err)
			}
			b, _ := json.Marshal(old)
			if strings.Contains(string(b), "can_cancel") {
				t.Fatal("legacy wire changed")
			}
			inbox, err := m.List(ctx, own)
			if err != nil || len(inbox.Requests) != 1 {
				t.Fatal("missing own request", err)
			}
			v := inbox.Requests[0]
			if v.CanApprove != mayApprove || !v.CanCancel || v.CanDecline {
				t.Fatal("wrong own actions")
			}
			detail, err := m.Detail(ctx, own, r.ID)
			if err != nil {
				t.Fatal(err)
			}
			actions := map[string]bool{}
			for _, c := range detail.Challenges {
				actions[c.Action] = true
			}
			if actions["approve"] != mayApprove || !actions["cancel"] || actions["decline"] {
				t.Fatal("wrong challenges")
			}
			third, err := m.List(ctx, other)
			if err != nil || len(third.Requests) != 1 || !third.Requests[0].CanDecline || third.Requests[0].CanCancel {
				t.Fatal("different approver actions", err)
			}
			b, _ = json.Marshal(third)
			if strings.Contains(string(b), "can_cancel") {
				t.Fatal("unexpected field on another user's request")
			}
			nonce, sig := mobileSigned(t, m, own, key, r.ID, "cancel", "")
			result, err := m.Decide(ctx, own, r.ID, "cancel", nonce, sig, "")
			if err != nil || result.Status != "cancelled" {
				t.Fatal("cancel failed", err)
			}
			saved := h.svc.Request(r.ID)
			last := saved.Timeline[len(saved.Timeline)-1]
			if saved.Status != StatusCancelled || len(saved.Approvals) != 0 || last.Type != "cancelled" || last.Via != ViaMobile || last.Actor != alice.Login || last.Note != "" {
				t.Fatal("wrong cancellation audit")
			}
			if _, err := m.Decide(ctx, own, r.ID, "cancel", nonce, sig, ""); err == nil {
				t.Fatal("cancel replay")
			}
		})
	}
}

func TestMobileCancelBoundToChallenge(t *testing.T) {
	h, m := mobileHarness(t)
	d, k, _ := enrollMobile(t, m, alice)
	d.OwnCancel = true
	second, _, _ := enrollMobile(t, m, alice)
	second.OwnCancel = true
	approver, ak, _ := enrollMobile(t, m, bob)
	approver.OwnCancel = true
	r := mobileSubmit(t, h, rdpFlow(false))
	nonce, sig := mobileSigned(t, m, d, k, r.ID, "cancel", "")
	legacy := d
	legacy.OwnCancel = false
	for _, bad := range []MobileDevice{legacy, second, approver} {
		if _, err := m.Decide(ctx, bad, r.ID, "cancel", nonce, sig, ""); err == nil {
			t.Fatal("wrong capability, enrollment or actor")
		}
	}
	for _, bad := range []struct{ action, sig, note string }{{"cancel", "bad", ""}, {"cancel", sig, "note"}, {"approve", sig, ""}, {"decline", sig, "reason"}} {
		if _, err := m.Decide(ctx, d, r.ID, bad.action, nonce, bad.sig, bad.note); err == nil {
			t.Fatal("invalid decision")
		}
	}
	decline, proof := mobileSigned(t, m, approver, ak, r.ID, "decline", "reason")
	if _, err := m.Decide(ctx, approver, r.ID, "cancel", decline, proof, ""); err == nil {
		t.Fatal("decline treated as cancel")
	}
	if _, err := m.Decide(ctx, d, r.ID, "cancel", nonce, sig, ""); err != nil {
		t.Fatal("valid cancellation failed", err)
	}
	if _, err := m.Decide(ctx, approver, r.ID, "decline", decline, proof, "reason"); err == nil {
		t.Fatal("decision after cancellation")
	}
}

func TestMobileCancelStale(t *testing.T) {
	for _, mode := range []string{"browser", "membership", "terms", "expired", "revoked", "interrupted", "disabled", "already approved"} {
		t.Run(mode, func(t *testing.T) {
			h, m := mobileHarness(t)
			d, k, _ := enrollMobile(t, m, alice)
			d.OwnCancel = true
			r := mobileSubmit(t, h, rdpFlow(false))
			nonce, sig := mobileSigned(t, m, d, k, r.ID, "cancel", "")
			switch mode {
			case "browser":
				if _, err := h.svc.UpdateWorkflowSlack(r.WorkflowID, bob.Login, func(sl *WorkflowSlack) { sl.BrowserOnly = true }); err != nil {
					t.Fatal(err)
				}
				if _, err := m.Detail(ctx, d, r.ID); MobileStatus(err) != 404 {
					t.Fatal("browser only request visible")
				}
			case "membership":
				h.svc.TS.(*mobileTS).users = nil
			case "terms":
				r.Reason = "changed"
				if err := h.svc.save(r); err != nil {
					t.Fatal(err)
				}
			case "expired":
				h.now = h.now.Add(90 * time.Second)
			case "revoked":
				if err := m.Revoke(alice.Login, d.ID); err != nil {
					t.Fatal(err)
				}
			case "interrupted":
				h.svc.TS = &interruptMembership{h.svc.TS.(*mobileTS), func() {
					if err := m.Revoke(alice.Login, d.ID); err != nil {
						t.Fatal(err)
					}
				}}
			case "disabled":
				h.svc.TS = &interruptMembership{h.svc.TS.(*mobileTS), func() {
					if err := m.SetDisabled(carol, true); err != nil {
						t.Fatal(err)
					}
				}}
			case "already approved":
				if _, err := h.svc.Approve(ctx, bob, r.ID, ""); err != nil {
					t.Fatal(err)
				}
			}
			_, err := m.Decide(ctx, d, r.ID, "cancel", nonce, sig, "")
			want := 409
			switch mode {
			case "membership":
				want = 403
			case "revoked", "interrupted":
				want = 401
			case "disabled":
				want = 503
			}
			if MobileStatus(err) != want || h.svc.Request(r.ID).Status == StatusCancelled {
				t.Fatalf("stale cancellation: got %d want %d", MobileStatus(err), want)
			}
		})
	}
}

func TestMobileCancelStreamIsolation(t *testing.T) {
	h, m := mobileHarness(t)
	legacy, key, _ := enrollMobile(t, m, alice)
	d := legacy
	d.OwnCancel = true
	old, stop, err := m.Subscribe(legacy)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	current, unsubscribe, err := m.Subscribe(d)
	if err != nil {
		t.Fatal(err)
	}
	defer unsubscribe()
	h.svc.Notify = m
	go m.Run(t.Context())
	r := mobileSubmit(t, h, rdpFlow(false))
	select {
	case <-current:
	case <-time.After(time.Second):
		t.Fatal("missing submit hint")
	}
	if _, err := m.List(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	n, s := mobileSigned(t, m, d, key, r.ID, "cancel", "")
	if _, err := m.Decide(ctx, d, r.ID, "cancel", n, s, ""); err != nil {
		t.Fatal(err)
	}
	select {
	case <-current:
	case <-time.After(time.Second):
		t.Fatal("missing removal hint")
	}
	// W5 adds read-only requester history to legacy enrollments too. The
	// generic terminal hint grants no cancellation or pending visibility.
	select {
	case <-old:
	case <-time.After(time.Second):
		t.Fatal("legacy requester missing history resolution hint")
	}
	if out, err := m.List(ctx, legacy); err != nil || len(out.Requests) != 0 {
		t.Fatal("history hint changed legacy pending scope", err)
	}
}
