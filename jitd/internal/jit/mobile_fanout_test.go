package jit

import (
	"context"
	"errors"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/tailscale-jit/jitd/internal/tsapi"
)

type pushContext struct{}
type pushFailure struct {
	*mobileTS
	fail     atomic.Bool
	lookups  atomic.Int32
	observed chan struct{}
}

func (ts *pushFailure) ListDevices(ctx context.Context) ([]tsapi.Device, error) {
	if ctx.Value(pushContext{}) != nil {
		ts.lookups.Add(1)
	}
	if ctx.Value(pushContext{}) != nil && ts.fail.Swap(false) {
		close(ts.observed)
		return nil, errors.New("synthetic owners failure")
	}
	return ts.mobileTS.ListDevices(ctx)
}

func TestMobileQueueOverflow(t *testing.T) {
	for _, mode := range []string{"remove", "submit"} {
		t.Run(mode, func(t *testing.T) {
			h, m := mobileHarness(t)
			d, _, _ := enrollMobile(t, m, bob)
			unrelated, _, _ := enrollMobile(t, m, carol)
			flow := rdpFlow(false)
			flow.Approvers = []Principal{Principal(bob.Login)}
			var r *AccessRequest
			if mode == "remove" {
				r = mobileSubmit(t, h, flow)
			}
			target := flow
			flow.Name = "Separate inbox"
			flow.Attribute = "separate"
			flow.Approvers = []Principal{Principal(carol.Login)}
			other := mobileSubmit(t, h, flow)
			// Place the dropped submission beyond the first pending page; the
			// unrelated enrollment must not be notified about its unchanged inbox.
			const unchanged = 129
			if err := h.svc.Store.Update(func(data *Data) error {
				for i := 1; i < unchanged; i++ {
					copy := clone(other)
					copy.ID = "unchanged-" + strconv.Itoa(i)
					data.Requests[copy.ID] = copy
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			ch, stop, err := m.Subscribe(d)
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			quiet, unsubscribe, err := m.Subscribe(unrelated)
			if err != nil {
				t.Fatal(err)
			}
			defer unsubscribe()
			if len(m.pending[unrelated].versions) != unchanged {
				t.Fatal("invalid isolation fixture")
			}
			h.svc.Notify = m
			// Fill before starting the consumer, so the real event cannot fit.
			for range cap(m.changed) {
				m.RequestChanged(&AccessRequest{ID: "unrelated"}, Event{})
			}
			if mode == "submit" {
				r = mobileSubmit(t, h, target)
			} else if _, err := h.svc.Approve(ctx, bob, r.ID, ""); err != nil {
				t.Fatal(err)
			}
			if len(m.overflow) != 1 {
				t.Fatal("missing coalesced overflow marker")
			}
			run, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() { defer close(done); m.Run(run) }()
			defer func() { cancel(); <-done }()
			select {
			case <-ch:
			case <-time.After(2 * time.Second):
				t.Fatal("missed change after queue saturation")
			}
			select {
			case <-quiet:
				t.Fatal("unrelated enrollment received hint")
			case <-time.After(50 * time.Millisecond):
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			if _, ok := m.pending[d].versions[r.ID]; ok != (mode == "submit") || len(m.pending[unrelated].versions) != unchanged {
				t.Fatal("incorrect pending tracking")
			}
		})
	}
}

func TestTabletSameLogin(t *testing.T) {
	for _, mode := range []string{"two_live", "late_tablet", "self_approval", "owners_failure"} {
		t.Run(mode, func(t *testing.T) {
			h, m := mobileHarness(t)
			user := bob
			flow := rdpFlow(false)
			if mode == "self_approval" {
				user = alice
				flow = rdpFlow(true)
				flow.Approvers = append(flow.Approvers, Principal(alice.Login))
			}
			pixel, k, _ := enrollMobile(t, m, user)
			user.DeviceID = "nTABLET"
			user.DeviceName = "tablet"
			tablet, _, _ := enrollMobile(t, m, user)
			if pixel.ID == tablet.ID || pixel.tokenHash == tablet.tokenHash || len(m.Devices(user.Login)) != 2 {
				t.Fatal("enrollment collision")
			}
			ts := &pushFailure{mobileTS: h.svc.TS.(*mobileTS), observed: make(chan struct{})}
			h.svc.TS = ts
			subscribe := func(d MobileDevice) <-chan struct{} {
				ch, cancel, err := m.Subscribe(d)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(cancel)
				return ch
			}
			hint := func(ch <-chan struct{}, label string) {
				select {
				case _, ok := <-ch:
					if !ok {
						t.Fatal(label, "stream closed")
					}
				case <-time.After(3 * time.Second):
					t.Fatal(label, "no hint")
				}
			}
			pc := subscribe(pixel)
			var tc <-chan struct{}
			if mode != "late_tablet" {
				tc = subscribe(tablet)
			}
			h.svc.Notify = Fanout{nil, m}
			run, cancel := context.WithCancel(context.WithValue(context.Background(), pushContext{}, true))
			stopped := make(chan struct{})
			go func() { defer close(stopped); m.Run(run) }()
			defer func() { cancel(); <-stopped }()
			r := mobileSubmit(t, h, flow)
			hint(pc, "pixel submit")
			if tc == nil {
				tc = subscribe(tablet)
			} else {
				hint(tc, "tablet submit")
			}
			for _, d := range []MobileDevice{pixel, tablet} {
				l, err := m.List(ctx, d)
				if err != nil || len(l.Requests) != 1 || l.Requests[0].ID != r.ID {
					t.Fatal("missing pending", err)
				}
			}
			nonce, sig := mobileSigned(t, m, pixel, k, r.ID, "approve", "")
			ts.fail.Store(mode == "owners_failure")
			result, err := m.Decide(ctx, pixel, r.ID, "approve", nonce, sig, "")
			if err != nil || result.Status != "approved" {
				t.Fatal("not approved", err)
			}
			if mode == "owners_failure" {
				select {
				case <-ts.observed:
				case <-time.After(time.Second):
					t.Fatal("failure not exercised")
				}
			}
			// Recovery must not require another request event or a client poll.
			hint(tc, "tablet removal")
			hint(pc, "pixel removal")
			if mode == "owners_failure" && ts.lookups.Load() != 3 {
				t.Fatal("expected submit, failed terminal lookup and fresh retry")
			}
			for _, d := range []MobileDevice{tablet, pixel} {
				l, err := m.List(ctx, d)
				if err != nil || len(l.Requests) != 0 {
					t.Fatal("stale inbox", err)
				}
				if _, err := m.Detail(ctx, d, r.ID); MobileStatus(err) != 404 {
					t.Fatal("terminal review visible")
				}
			}
		})
	}
}
