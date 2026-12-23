package jit

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"
)

func watchMobile(t *testing.T, m *Mobile, d MobileDevice) <-chan struct{} {
	t.Helper()
	ch, cancel, err := m.Subscribe(d)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cancel)
	return ch
}

// Called after synchronous fanout; no sleeps or scheduler assumptions.
func checkMobileHint(t *testing.T, ch <-chan struct{}, want bool) {
	t.Helper()
	select {
	case _, open := <-ch:
		if !open || !want {
			t.Fatal("unexpected hint or closed stream")
		}
	default:
		if want {
			t.Fatal("missing hint")
		}
	}
}

func TestMobileWorkflowPendingEdits(t *testing.T) {
	h, m := mobileHarness(t)
	w := rdpFlow(false)
	w.Approvers = []Principal{Principal(bob.Login)}
	r := mobileSubmit(t, h, w)
	separate := rdpFlow(false)
	separate.Name = "Separate"
	separate.Attribute = "separate"
	mobileSubmit(t, h, separate)
	first, _, _ := enrollMobile(t, m, bob)
	second, _, _ := enrollMobile(t, m, carol)
	a, b := watchMobile(t, m, first), watchMobile(t, m, second)
	rec := new(recorder)
	h.svc.Notify = Fanout{nil, rec, m}
	change := func(wantA, wantB bool) {
		t.Helper()
		if len(m.changed) != 1 || <-m.changed != r.ID {
			t.Fatal("expected exactly one affected pending ID")
		}
		if !m.fanout(ctx, map[string]bool{r.ID: true}, false) {
			t.Fatal("fanout failed")
		}
		checkMobileHint(t, a, wantA)
		checkMobileHint(t, b, wantB)
		if !m.fanout(ctx, map[string]bool{r.ID: true}, false) || !m.fanout(ctx, nil, true) {
			t.Fatal("recheck failed")
		}
		checkMobileHint(t, a, false)
		checkMobileHint(t, b, false)
	}
	w.Approvers = append(w.Approvers, Principal(carol.Login))
	if _, err := h.svc.UpdateWorkflow(r.WorkflowID, w); err != nil {
		t.Fatal(err)
	}
	change(true, true)
	w.ApprovalsRequired = 2
	if _, err := h.svc.UpdateWorkflow(r.WorkflowID, w); err != nil {
		t.Fatal(err)
	}
	change(true, true)
	w.ApprovalsRequired = 1
	w.Approvers = []Principal{Principal(carol.Login)}
	if _, err := h.svc.UpdateWorkflow(r.WorkflowID, w); err != nil {
		t.Fatal(err)
	}
	change(true, true)
	for _, browser := range []bool{true, false} {
		if _, err := h.svc.UpdateWorkflowSlack(r.WorkflowID, "admin", func(sl *WorkflowSlack) { sl.BrowserOnly = browser }); err != nil {
			t.Fatal(err)
		}
		change(false, true)
	}
	w.ApprovalsRequired = MaxApprovalsRequired + 1
	if _, err := h.svc.UpdateWorkflow(r.WorkflowID, w); err == nil || len(m.changed) != 0 {
		t.Fatal("failed edit should not queue")
	}
	if len(rec.list()) != 0 {
		t.Fatal("workflow edit emitted request lifecycle event")
	}
}

func TestMobileMembershipReconcile(t *testing.T) {
	h, m := mobileHarness(t)
	first, _, _ := enrollMobile(t, m, bob)
	second, _, _ := enrollMobile(t, m, carol)
	w := rdpFlow(false)
	w.ApprovalsRequired = 2
	r := mobileSubmit(t, h, w)
	if _, err := h.svc.Approve(ctx, carol, r.ID, ""); err != nil {
		t.Fatal(err)
	}
	a, b := watchMobile(t, m, first), watchMobile(t, m, second)
	for _, members := range [][]string{nil, {carol.Login}} {
		h.now = h.now.Add(time.Minute)
		h.ts.groups = map[string][]string{"group:sre": members}
		if !m.fanout(ctx, nil, true) {
			t.Fatal("reconciliation failed")
		}
		// Bob's review stays visible, but its counted votes change. Carol
		// loses/regains the review without an edit to the request or flow.
		checkMobileHint(t, a, true)
		checkMobileHint(t, b, true)
		if !m.fanout(ctx, nil, true) {
			t.Fatal("repeat failed")
		}
		checkMobileHint(t, a, false)
		checkMobileHint(t, b, false)
	}
}

func TestMobileExternalRecovery(t *testing.T) {
	for _, provider := range []string{"group", "okta"} {
		t.Run(provider, func(t *testing.T) {
			h, f := oktaPrincipalHarness(t)
			h.svc.TS = &mobileTS{h.ts, []Identity{alice, bob, carol}}
			m, err := NewMobile(h.svc, mobileOrigin)
			if err != nil {
				t.Fatal(err)
			}
			d, _, _ := enrollMobile(t, m, carol)
			unrelated, _, _ := enrollMobile(t, m, alice)
			ch, quiet := watchMobile(t, m, d), watchMobile(t, m, unrelated)
			w := rdpFlow(false)
			if provider == "okta" {
				w.Approvers = []Principal{"okta:Eng-Leads"}
			}
			r := mobileSubmit(t, h, w)
			// Fail the resolver during the original event, not during submission.
			failure := errors.New("temporary provider failure")
			if provider == "group" {
				h.svc.PolicyCache = &PolicyCache{TS: h.ts, TTL: time.Minute, Log: h.svc.Log, Now: func() time.Time { return h.now }}
				h.ts.policyEr = failure
			} else {
				f.Fail["usergroups:"+uCarol] = failure
			}
			m.fanout(ctx, map[string]bool{r.ID: true}, false)
			checkMobileHint(t, ch, false)
			checkMobileHint(t, quiet, false)
			h.now = h.now.Add(time.Minute)
			h.ts.policyEr = nil
			delete(f.Fail, "usergroups:"+uCarol)
			// Deliver a manual reconciliation tick; no new event or app refresh.
			ticks := make(chan time.Time)
			run, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() { defer close(done); m.run(run, ticks) }()
			defer func() { cancel(); <-done }()
			ticks <- h.now
			select {
			case <-ch:
			case <-time.After(2 * time.Second):
				t.Fatal("missing recovery hint")
			}
			ticks <- h.now // wait for the first scan to return before checking isolation
			checkMobileHint(t, quiet, false)
		})
	}
}

func TestMobileRecheckPages(t *testing.T) {
	h, m := mobileHarness(t)
	first := rdpFlow(false)
	first.Approvers = []Principal{Principal(bob.Login)}
	r := mobileSubmit(t, h, first)
	if err := h.svc.Store.Update(func(data *Data) error {
		for i := 1; i < mobilePageSize; i++ {
			other := clone(r)
			other.ID = "page-" + strconv.Itoa(i)
			data.Requests[other.ID] = other
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	d, _, _ := enrollMobile(t, m, carol)
	var sweep mobileSweep
	m.recheckPage(ctx, &sweep)
	if sweep != (mobileSweep{}) {
		t.Fatal("advanced a sweep without subscribers")
	}
	ch := watchMobile(t, m, d)
	last := rdpFlow(false)
	last.Name = "Last page"
	last.Attribute = "last_page"
	mobileSubmit(t, h, last)
	m.recheckPage(ctx, &sweep)
	if sweep.after == 0 || sweep.after >= sweep.through {
		t.Fatal("did not stop after the first page")
	}
	checkMobileHint(t, ch, false)
	m.recheckPage(ctx, &sweep)
	if sweep != (mobileSweep{}) {
		t.Fatal("did not wrap cursor")
	}
	checkMobileHint(t, ch, true)
	m.recheckPage(ctx, &sweep)
	m.recheckPage(ctx, &sweep)
	checkMobileHint(t, ch, false)
}

func TestMobileLargeInboxStable(t *testing.T) {
	forward, reverse := newMobileInbox(), newMobileInbox()
	for i := 0; i <= mobilePendingLimit; i++ {
		forward.add(MobileReview{ID: strconv.Itoa(i)})
		reverse.add(MobileReview{ID: strconv.Itoa(mobilePendingLimit - i)})
	}
	if len(forward.versions) != mobilePendingLimit || forward.digest != reverse.digest {
		t.Fatal("unbounded or order-sensitive inbox")
	}
	forward.add(MobileReview{ID: "extra"})
	if forward.digest == reverse.digest {
		t.Fatal("large inbox ignored new item")
	}
}

func TestMobileReconcileCapabilityIsolation(t *testing.T) {
	h, m := mobileHarness(t)
	legacy, _, _ := enrollMobile(t, m, alice)
	opt := legacy
	opt.OwnCancel = true
	a, b := watchMobile(t, m, legacy), watchMobile(t, m, opt)
	mobileSubmit(t, h, rdpFlow(false))
	if !m.fanout(ctx, nil, true) {
		t.Fatal("scan failed")
	}
	checkMobileHint(t, a, false)
	checkMobileHint(t, b, true)
	if !m.fanout(ctx, nil, true) {
		t.Fatal("repeat failed")
	}
	checkMobileHint(t, a, false)
	checkMobileHint(t, b, false)
}
