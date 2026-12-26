package jit

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"
	"unicode"
)

const (
	mobileHistoryWindow = 24 * time.Hour
	mobileHistoryLimit  = 200
	mobileHistoryBytes  = 1 << 20
)

// MobileHistory is a read-only projection, never a persisted history cache.
// Keep every field explicit: inbox reviews and decision challenges are not
// part of this wire format.
type MobileHistory struct {
	Requests  []MobileHistoryEntry `json:"requests"`
	Truncated bool                 `json:"truncated"`
}

type MobileHistoryEntry struct {
	ID        string                `json:"id"`
	Workflow  string                `json:"workflow"`
	Requester string                `json:"requester"`
	Status    string                `json:"status"`
	Actor     string                `json:"actor"`
	At        int64                 `json:"at"`
	Duration  string                `json:"duration"`
	Expires   int64                 `json:"expires"`
	Access    string                `json:"access"`
	Context   *MobileHistoryContext `json:"context,omitempty"`
}

type MobileHistoryContext struct {
	Reason string              `json:"reason"`
	Notes  []MobileHistoryNote `json:"notes,omitempty"`
}

type MobileHistoryNote struct {
	Actor    string `json:"actor"`
	Text     string `json:"text"`
	Declined bool   `json:"declined"`
}

func mobileHistoryEvent(r *AccessRequest, now time.Time) (Event, bool) {
	switch r.Status {
	case StatusApproved, StatusScheduled, StatusDeclined, StatusExpired, StatusRevoked, StatusCancelled:
	default:
		return Event{}, false
	}
	var latest Event
	for _, e := range r.Timeline {
		switch e.Type {
		case "approved", "started", "declined", "expired", "revoked", "cancelled":
		default:
			continue // not a decision/status change (e.g. delivery, failure or read-back)
		}
		if !e.At.IsZero() && !e.At.After(now) && !e.At.Before(latest.At) {
			latest = e // on equal timestamps the later timeline entry wins
		}
	}
	return latest, !latest.At.IsZero() && !latest.At.Before(now.Add(-mobileHistoryWindow))
}

func mobileHistoryActor(actor string) string {
	switch actor {
	case "system":
		return "System"
	case AutoActor:
		return "Automatic approval"
	}
	// Legacy/unknown system actors need not be human identities. Do not
	// surface arbitrary internal actor strings, URLs or control characters.
	if len(actor) <= 256 && mobileField(actor) && strings.Count(actor, "@") == 1 && !strings.ContainsAny(actor, " /\\:<>\"") {
		return actor
	}
	return ""
}

// Android accepts no ISO controls or Unicode format characters in display
// fields. Stored/legacy names are not necessarily subject to today's input
// validation. Only this read-only display projection is cleaned; IDs stay exact.
func mobileHistoryDisplay(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return -1
		}
		return r
	}, value)
}

// Flatten whitespace before filtering controls so multiline reasons stay legible.
func historyText(value string) string {
	// Stripping invisible characters may leave an otherwise blank note.
	return strings.TrimSpace(mobileHistoryDisplay(strings.Join(strings.Fields(value), " ")))
}

func historyContext(r *AccessRequest, e Event) *MobileHistoryContext {
	out := &MobileHistoryContext{Reason: historyText(r.Reason)}
	add := func(actor, note string, declined bool) {
		// Apply the same identity filter as the row. Skip automatic,
		// system and unidentifiable actors instead of guessing authorship.
		name := mobileHistoryActor(mobileHistoryDisplay(actor))
		text := historyText(note)
		if !strings.Contains(name, "@") || text == "" {
			return
		}
		out.Notes = append(out.Notes, MobileHistoryNote{Actor: name, Text: text, Declined: declined})
	}
	// Approval timeline messages are composed with system text. Only the
	// separate vote record contains the approver's original comment.
	for _, vote := range r.Approvals {
		if len(vote.Tags) == 0 {
			add(vote.Actor, vote.Note, false)
		}
	}
	// A decline is terminal and stores the human reason verbatim. Never
	// project other timeline notes, including expiry and enforcement errors.
	if r.Status == StatusDeclined && e.Type == "declined" {
		add(e.Actor, e.Note, true)
	}
	return out
}

func mobileHistoryEntry(r *AccessRequest, e Event) MobileHistoryEntry {
	out := MobileHistoryEntry{ID: r.ID, Workflow: mobileHistoryDisplay(r.WorkflowName), Requester: mobileHistoryDisplay(r.Requester.Actor()), Status: string(r.Status), Actor: mobileHistoryActor(mobileHistoryDisplay(e.Actor)), At: e.At.UTC().Unix(), Duration: r.Duration.String()}
	if r.ExpiresAt != nil && !r.ExpiresAt.IsZero() {
		out.Expires = r.ExpiresAt.UTC().Unix()
	}
	// Names only: no descriptions, provider IDs, target node IDs, reasons,
	// timeline notes, enforcement errors, URLs or transient provider objects.
	var access []string
	for _, resource := range r.Resources {
		if resource.Name != "" {
			access = append(access, resource.Name)
		}
	}
	for _, groups := range [][]GroupRef{r.OktaGroups, r.GoogleGroups} {
		for _, group := range groups {
			if group.Name != "" {
				access = append(access, group.Name)
			}
		}
	}
	out.Access = mobileHistoryDisplay(strings.Join(access, ", "))
	return out
}

// A matching current workflow approver is the only non-requester mobile
// history role. In particular, the service's admin-wide CanView shortcut is
// not a mobile history grant. Browser-only flows stay off the mobile surface.
func (m *Mobile) historyApprover(ctx context.Context, actor Identity, w *Workflow) bool {
	return w != nil && !w.Disabled && !w.AutoApprove && browserOnly(actor, w) == nil && m.svc.matches(ctx, w.Approvers, actor)
}

func (m *Mobile) History(ctx context.Context, d MobileDevice) (MobileHistory, error) {
	out := MobileHistory{Requests: []MobileHistoryEntry{}}
	rec, err := m.record(d)
	if err != nil {
		return out, err
	}
	actor := rec.actor()
	if err := m.human(ctx, actor); err != nil {
		return out, err
	}
	approves := make(map[string]bool)
	for _, w := range m.svc.ListWorkflows() {
		approves[w.ID] = m.historyApprover(ctx, actor, w)
	}
	now := m.svc.now()
	type historyRow struct {
		entry MobileHistoryEntry
		at    time.Time
	}
	var rows []historyRow
	m.svc.Store.View(func(data *Data) {
		for _, r := range data.Requests {
			// Both roles imply existing per-request CanView. A target-device
			// match alone is deliberately not a mobile history role.
			if !isSelf(actor, r.Requester) && !approves[r.WorkflowID] {
				continue
			}
			if event, ok := mobileHistoryEvent(r, now); ok {
				entry := mobileHistoryEntry(r, event)
				if d.HistoryContext {
					entry.Context = historyContext(r, event)
				}
				rows = append(rows, historyRow{entry, event.At})
			}
		}
	})
	slices.SortFunc(rows, func(a, b historyRow) int {
		return cmp.Or(b.at.Compare(a.at), cmp.Compare(a.entry.ID, b.entry.ID))
	})
	if len(rows) > mobileHistoryLimit {
		rows = rows[:mobileHistoryLimit]
		out.Truncated = true
	}
	for _, row := range rows {
		out.Requests = append(out.Requests, row.entry)
	}
	// Match encoding/json's escaping and include the HTTP encoder's newline.
	// Clip a newest-first prefix; never skip an oversized newer row in favour
	// of older rows or silently clip individual display fields.
	size := len("{\"requests\":[],\"truncated\":false}\n")
	for i, row := range out.Requests {
		encoded, err := json.Marshal(row)
		if err != nil {
			return MobileHistory{}, err
		}
		size += len(encoded)
		if i > 0 {
			size++
		}
		if size > mobileHistoryBytes {
			out.Requests = out.Requests[:i]
			out.Truncated = true
			break
		}
	}
	if err := ctx.Err(); err != nil {
		return MobileHistory{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.activeLocked(d) {
		return MobileHistory{}, m.inactiveLocked(d)
	}
	return out, nil
}

// A resolution can leave the pending digest unchanged (a second stream has
// already refreshed, or this device sees only requester/history rows). The
// hint contains no request information and is independently scoped again.
func (m *Mobile) historyChanged(ctx context.Context, actor Identity, ids map[string]bool) bool {
	for id := range ids {
		r, w, _ := m.svc.load(id)
		if r == nil {
			continue
		}
		if _, ok := mobileHistoryEvent(r, m.svc.now()); ok && (isSelf(actor, r.Requester) || m.historyApprover(ctx, actor, w)) {
			return true
		}
	}
	return false
}
