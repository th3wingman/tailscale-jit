package jit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/atoonk/tailscale-jit/jitd/internal/tsapi"
)

// All mutations in these fixtures are synthetic local records, not approvals
// against a real provider. The existing mobile harness supplies fake identity.
func historyFixture(t *testing.T, h *harness, base *AccessRequest, id string, status Status, events ...Event) *AccessRequest {
	t.Helper()
	r := clone(base)
	r.ID, r.Status, r.Timeline = id, status, events
	if err := h.svc.save(r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestMobileHistoryProjectionAndWindow(t *testing.T) {
	h, m := mobileHarness(t)
	d, _, _ := enrollMobile(t, m, bob)
	base := mobileSubmit(t, h, rdpFlow(false))
	base.Reason, base.URL, base.LastError = "private-reason", "private-link", "private-error"
	base.Resources = []Resource{{Name: "svc:db", Description: "private-description"}}
	base.OktaGroups = []GroupRef{{Name: "DB readers", ID: "private-group-id"}, {ID: "private-unnamed-id"}}
	base.GoogleGroups = []GroupRef{{Name: "ops@example.com", ID: "private-google-id"}}
	base.Enforcement.Error = "private-enforcement"
	expires := h.now.Add(time.Hour)
	base.ExpiresAt = &expires
	statuses := []Status{StatusApproved, StatusScheduled, StatusDeclined, StatusExpired, StatusRevoked, StatusCancelled}
	for i, status := range statuses {
		eventType := string(status)
		if status == StatusScheduled {
			eventType = "approved"
		}
		at := h.now.Add(-time.Duration(i) * time.Minute)
		historyFixture(t, h, base, fmt.Sprintf("row-%d", i), status,
			Event{Type: "approved", Actor: alice.Login, At: at.Add(-time.Hour)},
			Event{Type: eventType, Actor: carol.Login, At: at, Note: "private-note", SlackUser: "private-slack"},
			Event{Type: "approve_failed", Actor: "private-system-actor", At: h.now},
			Event{Type: EventConfirmed, Actor: "private-system-actor", At: h.now})
	}
	boundary := h.now.Add(-24 * time.Hour)
	historyFixture(t, h, base, "boundary", StatusExpired, Event{Type: "expired", Actor: "system", At: boundary})
	historyFixture(t, h, base, "old", StatusApproved, Event{Type: "approved", At: boundary.Add(-time.Nanosecond)})
	historyFixture(t, h, base, "future", StatusApproved, Event{Type: "approved", At: h.now.Add(time.Second)})
	historyFixture(t, h, base, "no-status-event", StatusDeclined, Event{Type: "submitted", At: h.now})
	before := h.svc.Store.Changes()
	out, err := m.History(ctx, d)
	if err != nil || out.Truncated || len(out.Requests) != 7 {
		t.Fatalf("history projection count=%d truncated=%v error=%v", len(out.Requests), out.Truncated, err)
	}
	if h.svc.Store.Changes() != before {
		t.Fatal("history wrote persistent state")
	}
	for i, row := range out.Requests[:6] {
		if row.ID != fmt.Sprintf("row-%d", i) || row.Status != string(statuses[i]) || row.Actor != carol.Login || row.Workflow != base.WorkflowName || row.Requester != alice.Login || row.At != h.now.Add(-time.Duration(i)*time.Minute).Unix() || row.Expires != expires.Unix() || row.Duration != base.Duration.String() || row.Access != "svc:db, DB readers, ops@example.com" {
			t.Fatal("incorrect projected history fields")
		}
	}
	if out.Requests[6].Actor != "System" || out.Requests[6].At != boundary.Unix() {
		t.Fatal("rolling boundary or system actor incorrect")
	}
	wire, err := json.Marshal(out)
	if err != nil || strings.Contains(string(wire), "private-") {
		t.Fatal("private source fields escaped projection")
	}
	var shape map[string]json.RawMessage
	if json.Unmarshal(wire, &shape) != nil || len(shape) != 2 || shape["requests"] == nil || shape["truncated"] == nil {
		t.Fatal("wrong history top-level shape")
	}
	var rows []map[string]json.RawMessage
	if json.Unmarshal(shape["requests"], &rows) != nil {
		t.Fatal("invalid history rows")
	}
	for _, row := range rows {
		if len(row) != 9 {
			t.Fatal("history row has missing or extra fields")
		}
		for _, key := range []string{"id", "workflow", "requester", "status", "actor", "at", "duration", "expires", "access"} {
			if row[key] == nil {
				t.Fatal("missing required history field")
			}
		}
	}
}

func TestMobileHistoryContext(t *testing.T) {
	h, m := mobileHarness(t)
	d, _, _ := enrollMobile(t, m, bob)
	base := mobileSubmit(t, h, rdpFlow(false))
	base.Reason = "Check\n\tstorage \u202ealerts"
	base.Approvals = []Approval{
		{Actor: "\u202e" + alice.Login, Note: "Ticket reviewed"},
		{Actor: "legacy", Note: "private-unattributed"},
		{Actor: AutoActor, Note: "private-automation"},
		{Actor: "system", Note: "private-system"},
		{Actor: bob.Login, Tags: []string{"tag:bot"}, Note: "private-tagged"},
		{Actor: carol.Login, Note: " "},
		{Actor: bob.Login, Note: "\u200b \u200b"},
	}
	historyFixture(t, h, base, "closed", StatusRevoked,
		Event{Type: "approved", Actor: alice.Login, Note: "private-formatted", At: h.now.Add(-time.Minute)},
		Event{Type: "revoked", Actor: bob.Login, Note: "private-revoke", At: h.now})
	historyFixture(t, h, base, "declined", StatusDeclined,
		Event{Type: "declined", Actor: "\u200b" + carol.Login, Note: "Provide\na ticket", At: h.now.Add(-time.Second)},
		Event{Type: "revoke_failed", Note: "private-failure", At: h.now})
	legacy, err := m.History(ctx, d)
	if err != nil || len(legacy.Requests) != 2 || legacy.Requests[0].Context != nil {
		t.Fatal("legacy history received context", err)
	}
	d.HistoryContext = true
	rich, err := m.History(ctx, d)
	if err != nil || len(rich.Requests) != 2 {
		t.Fatal("missing rich history", err)
	}
	for i, row := range rich.Requests {
		c := row.Context
		if c == nil || c.Reason != "Check storage alerts" || len(c.Notes) != i+1 ||
			c.Notes[0] != (MobileHistoryNote{Actor: alice.Login, Text: "Ticket reviewed"}) {
			t.Fatal("missing or incorrect reason or approval note")
		}
	}
	if rich.Requests[1].Context.Notes[1] != (MobileHistoryNote{Actor: carol.Login, Text: "Provide a ticket", Declined: true}) {
		t.Fatal("decline note not attributed to the decision-maker")
	}
	wire, err := json.Marshal(rich)
	if err != nil || strings.Contains(string(wire), "private-") {
		t.Fatal("non-decision data exposed")
	}
}

func TestMobileHistoryDisplayCompatibility(t *testing.T) {
	h, m := mobileHarness(t)
	d, _, _ := enrollMobile(t, m, bob)
	base := mobileSubmit(t, h, rdpFlow(false))
	bad := "\x00\n\u0085\u200b\u202e\u2066\u2028\u2029"
	base.WorkflowName = "Flow" + bad
	base.Requester.Login = "alice" + bad + "@example.com"
	base.Resources = []Resource{{Name: "svc:db" + bad}}
	base.OktaGroups = []GroupRef{{Name: "readers" + bad}}
	base.GoogleGroups = []GroupRef{{Name: "ops" + bad + "@example.com"}}
	historyFixture(t, h, base, "exact-identifier", StatusApproved, Event{Type: "approved", Actor: "bob" + bad + "@example.com", At: h.now})
	out, err := m.History(ctx, d)
	if err != nil || len(out.Requests) != 1 || out.Requests[0].ID != "exact-identifier" || out.Requests[0].Workflow != "Flow" || out.Requests[0].Requester != alice.Login || out.Requests[0].Actor != bob.Login || out.Requests[0].Access != "svc:db, readers, ops@example.com" {
		t.Fatal("history projection incompatible with Android display validation", err)
	}
	row := out.Requests[0]
	for _, field := range []string{row.Workflow, row.Requester, row.Status, row.Actor, row.Duration, row.Access} {
		if strings.ContainsFunc(field, func(r rune) bool {
			return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
		}) {
			t.Fatal("unsafe display character remains")
		}
	}
	base.ID = "id" + bad
	if got := mobileHistoryEntry(base, Event{Type: "approved", At: h.now}); got.ID != base.ID {
		t.Fatal("projection rewrote an identifier")
	}
}

func TestMobileHistoryLatestStatusActorAndStableOrder(t *testing.T) {
	h, m := mobileHarness(t)
	d, _, _ := enrollMobile(t, m, bob)
	base := mobileSubmit(t, h, rdpFlow(false))
	base.Resources, base.OktaGroups, base.GoogleGroups, base.ExpiresAt = nil, nil, nil, nil
	historyFixture(t, h, base, "b", StatusApproved, Event{Type: "approved", Actor: AutoActor, At: h.now.Add(-time.Hour)}, Event{Type: "started", Actor: "system", At: h.now})
	historyFixture(t, h, base, "a", StatusCancelled, Event{Type: "cancelled", Actor: "internal://unknown-value", At: h.now})
	historyFixture(t, h, base, "newest", StatusApproved, Event{Type: "approved", Actor: AutoActor, At: h.now.Add(time.Nanosecond)})
	// Move now just past the subsecond event without changing its wire second.
	h.now = h.now.Add(2 * time.Nanosecond)
	for range 3 {
		out, err := m.History(ctx, d)
		if err != nil || len(out.Requests) != 3 || out.Requests[0].ID != "newest" || out.Requests[1].ID != "a" || out.Requests[2].ID != "b" {
			t.Fatal("unstable or imprecise newest-first order", err)
		}
		if out.Requests[0].Actor != "Automatic approval" || out.Requests[1].Actor != "" || out.Requests[2].Actor != "System" {
			t.Fatal("wrong latest status actor")
		}
		for _, row := range out.Requests {
			if row.Expires != 0 || row.Access != "" {
				t.Fatal("unknown fields must remain explicit empty/zero")
			}
		}
	}
}

func TestMobileHistoryVisibilityLoss(t *testing.T) {
	for _, mode := range []string{"principal", "membership", "browser-only", "disabled-workflow", "automatic-workflow", "deleted-workflow"} {
		t.Run(mode, func(t *testing.T) {
			h, m := mobileHarness(t)
			d, _, _ := enrollMobile(t, m, carol)
			requester, _, _ := enrollMobile(t, m, alice)
			base := mobileSubmit(t, h, rdpFlow(false))
			historyFixture(t, h, base, "resolved", StatusDeclined, Event{Type: "declined", Actor: bob.Login, At: h.now})
			if out, err := m.History(ctx, d); err != nil || len(out.Requests) != 1 {
				t.Fatal("eligible approver missing history", err)
			}
			switch mode {
			case "principal":
				h.ts.groups = nil
				h.now = h.now.Add(time.Minute)
			case "membership":
				h.svc.TS.(*mobileTS).users = []Identity{alice, bob}
			default:
				if err := h.svc.Store.Update(func(data *Data) error {
					w := data.Workflows[base.WorkflowID]
					switch mode {
					case "browser-only":
						w.Slack = &WorkflowSlack{BrowserOnly: true}
					case "disabled-workflow":
						w.Disabled = true
					case "automatic-workflow":
						w.AutoApprove = true
					case "deleted-workflow":
						delete(data.Workflows, base.WorkflowID)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			out, err := m.History(ctx, d)
			if len(out.Requests) != 0 || (mode == "membership" && MobileStatus(err) != 403) || (mode != "membership" && err != nil) {
				t.Fatal("history survived permission loss", err)
			}
			if out, err := m.History(ctx, requester); err != nil || len(out.Requests) != 1 {
				t.Fatal("requester lost own read-only history", err)
			}
		})
	}
}

func TestMobileHistoryNoAdminWideGrant(t *testing.T) {
	h, m := mobileHarness(t)
	d, _, _ := enrollMobile(t, m, carol)
	w := rdpFlow(false)
	w.Approvers = []Principal{Principal(bob.Login)}
	base := mobileSubmit(t, h, w)
	r := historyFixture(t, h, base, "resolved", StatusDeclined, Event{Type: "declined", Actor: bob.Login, At: h.now})
	h.svc.Admins = []Principal{Principal(carol.Login)}
	if !h.svc.CanView(ctx, carol, r) {
		t.Fatal("invalid admin fixture")
	}
	if out, err := m.History(ctx, d); err != nil || len(out.Requests) != 0 || out.Truncated {
		t.Fatal("admin-wide visibility became mobile history grant", err)
	}
}

func TestMobileHistoryDeviceAndMembershipGuards(t *testing.T) {
	for _, mode := range []string{"revoked", "disabled", "expired", "membership-failure", "interrupted-revoke", "interrupted-disable"} {
		t.Run(mode, func(t *testing.T) {
			h, m := mobileHarness(t)
			d, _, _ := enrollMobile(t, m, bob)
			base := mobileSubmit(t, h, rdpFlow(false))
			historyFixture(t, h, base, "resolved", StatusApproved, Event{Type: "approved", Actor: bob.Login, At: h.now})
			want := 401
			switch mode {
			case "revoked":
				if err := m.Revoke(bob.Login, d.ID); err != nil {
					t.Fatal(err)
				}
			case "disabled":
				want = 503
				if err := m.SetDisabled(carol, true); err != nil {
					t.Fatal(err)
				}
			case "expired":
				h.now = time.Unix(d.Expires, 0)
			case "membership-failure":
				want = 503
				h.svc.TS = &unavailableHistoryMembership{mobileTS: h.svc.TS.(*mobileTS)}
			case "interrupted-revoke", "interrupted-disable":
				if mode == "interrupted-disable" {
					want = 503
				}
				h.svc.TS = &interruptMembership{h.svc.TS.(*mobileTS), func() {
					var err error
					if mode == "interrupted-revoke" {
						err = m.Revoke(bob.Login, d.ID)
					} else {
						err = m.SetDisabled(carol, true)
					}
					if err != nil {
						t.Fatal(err)
					}
				}}
			}
			out, err := m.History(ctx, d)
			if MobileStatus(err) != want || len(out.Requests) != 0 {
				t.Fatalf("history guard got status %d want %d", MobileStatus(err), want)
			}
		})
	}
}

type unavailableHistoryMembership struct{ *mobileTS }

func (*unavailableHistoryMembership) ListDevices(context.Context) ([]tsapi.Device, error) {
	return nil, errors.New("synthetic private provider detail")
}

func TestMobileHistoryBounds(t *testing.T) {
	for _, mode := range []string{"rows", "escaped-bytes", "oversized-newest", "rich-context"} {
		t.Run(mode, func(t *testing.T) {
			h, m := mobileHarness(t)
			d, _, _ := enrollMobile(t, m, bob)
			base := mobileSubmit(t, h, rdpFlow(false))
			d.HistoryContext = mode == "rich-context"
			count, want := 201, 200
			if mode != "rows" {
				count, want = 2, 1
			}
			if mode == "oversized-newest" {
				want = 0
			}
			if err := h.svc.Store.Update(func(data *Data) error {
				for i := range count {
					r := clone(base)
					r.ID, r.Status = fmt.Sprintf("row-%03d", i), StatusApproved
					r.Timeline = []Event{{Type: "approved", Actor: bob.Login, At: h.now}}
					if mode == "rich-context" {
						r.Reason = strings.Repeat("<", 100000)
					}
					if mode == "escaped-bytes" {
						r.WorkflowName = strings.Repeat("<", 100000)
					}
					if mode == "oversized-newest" && i == 0 {
						r.WorkflowName = strings.Repeat("<", 200000)
					}
					data.Requests[r.ID] = r
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			out, err := m.History(ctx, d)
			if err != nil || !out.Truncated || len(out.Requests) != want {
				t.Fatal("incorrect clipping", err)
			}
			var encoded strings.Builder
			if err := json.NewEncoder(&encoded).Encode(out); err != nil || encoded.Len() > 1<<20 {
				t.Fatal("history exceeds byte budget", err)
			}
			for i, row := range out.Requests {
				if row.ID != fmt.Sprintf("row-%03d", i) {
					t.Fatal("clipping skipped a newer row")
				}
			}
		})
	}
}
