package jit

import (
	"fmt"
	"testing"
	"time"
)

func TestMobileW5ReadCannotAcknowledgePeerStreams(t *testing.T) {
	h, m := mobileHarness(t)
	d, _, _ := enrollMobile(t, m, bob)
	r := mobileSubmit(t, h, rdpFlow(false))
	a, b := watchMobile(t, m, d), watchMobile(t, m, d)
	if _, err := h.svc.Decline(ctx, carol, r.ID, "synthetic"); err != nil {
		t.Fatal(err)
	}
	if out, err := m.List(ctx, d); err != nil || len(out.Requests) != 0 {
		t.Fatal("HTTP snapshot stale", err)
	}
	if _, seen := m.pending[d].versions[r.ID]; !seen {
		t.Fatal("HTTP read acknowledged all peer streams")
	}
	if !m.fanout(ctx, map[string]bool{r.ID: true}, false) {
		t.Fatal("fanout failed")
	}
	checkMobileHint(t, a, true)
	checkMobileHint(t, b, true)
	if len(m.pending[d].versions) != 0 {
		t.Fatal("stream snapshot not reconciled")
	}
}

func TestMobileW5DroppedResolutionBackstop(t *testing.T) {
	for _, count := range []int{1, mobilePendingLimit + 1} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			h, m := mobileHarness(t)
			d, _, _ := enrollMobile(t, m, bob)
			base := mobileSubmit(t, h, rdpFlow(false))
			if count > 1 {
				if err := h.svc.Store.Update(func(data *Data) error {
					for i := 1; i < count; i++ {
						r := clone(base)
						r.ID = fmt.Sprintf("pending-%d", i)
						data.Requests[r.ID] = r
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			ch := watchMobile(t, m, d)
			// Deliberately do not attach a notifier: no event reaches Run.
			if err := h.svc.Store.Update(func(data *Data) error {
				for _, r := range data.Requests {
					r.Status = StatusDeclined
					r.Timeline = append(r.Timeline, Event{Type: "declined", Actor: bob.Login, At: h.now})
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			var sweep mobileSweep
			m.recheckPage(ctx, &sweep) // exactly one minute backstop tick
			checkMobileHint(t, ch, true)
			if len(m.pending[d].versions) != 0 {
				t.Fatal("resolved seen IDs survived empty pending page")
			}
			m.recheckPage(ctx, &sweep)
			checkMobileHint(t, ch, false)
		})
	}
}

func TestMobileW5OverflowHistoryOnlyIsolation(t *testing.T) {
	h, m := mobileHarness(t)
	requester, _, _ := enrollMobile(t, m, alice)
	unrelated, _, _ := enrollMobile(t, m, carol)
	w := rdpFlow(false)
	w.Approvers = []Principal{Principal(bob.Login)}
	r := mobileSubmit(t, h, w)
	a, quiet := watchMobile(t, m, requester), watchMobile(t, m, unrelated)
	if _, err := h.svc.Decline(ctx, bob, r.ID, "synthetic"); err != nil {
		t.Fatal(err)
	}
	// The full queue has lost the terminal ID, leaving only overflow.
	if !m.fanout(ctx, map[string]bool{"unrelated-id": true}, true) {
		t.Fatal("overflow reconciliation failed")
	}
	checkMobileHint(t, a, true)
	checkMobileHint(t, quiet, false)
}

func TestMobileW5ResolutionHistoryOnlyAndIsolation(t *testing.T) {
	h, m := mobileHarness(t)
	requester, _, _ := enrollMobile(t, m, alice)
	approver, _, _ := enrollMobile(t, m, bob)
	unrelated, _, _ := enrollMobile(t, m, carol)
	w := rdpFlow(false)
	w.Approvers = []Principal{Principal(bob.Login)}
	r := mobileSubmit(t, h, w)
	a, b, quiet := watchMobile(t, m, requester), watchMobile(t, m, approver), watchMobile(t, m, unrelated)
	if _, err := h.svc.Decline(ctx, bob, r.ID, "synthetic"); err != nil {
		t.Fatal(err)
	}
	if !m.fanout(ctx, map[string]bool{r.ID: true}, false) {
		t.Fatal("fanout failed")
	}
	checkMobileHint(t, a, true)
	checkMobileHint(t, b, true)
	checkMobileHint(t, quiet, false)
	// A later status event still refreshes a history-only device, even
	// though every pending digest is already empty.
	r = h.svc.Request(r.ID)
	r.Status = StatusRevoked
	r.Timeline = append(r.Timeline, Event{Type: "revoked", Actor: bob.Login, At: h.now.Add(time.Second)})
	h.now = h.now.Add(time.Second)
	if err := h.svc.save(r); err != nil {
		t.Fatal(err)
	}
	if !m.fanout(ctx, map[string]bool{r.ID: true}, false) {
		t.Fatal("second fanout failed")
	}
	checkMobileHint(t, a, true)
	checkMobileHint(t, b, true)
	checkMobileHint(t, quiet, false)
}
