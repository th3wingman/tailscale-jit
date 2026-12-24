package jit

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

type MobileList struct {
	Requests            []MobileReview `json:"requests"`
	NotificationsPaused bool           `json:"notifications_paused,omitempty"`
}
type MobileReview struct {
	ID           string `json:"id"`
	Requester    string `json:"requester"`
	OriginDevice string `json:"origin_device"`
	Instance     string `json:"instance"`
	Access       string `json:"access"`
	Duration     string `json:"duration"`
	Reason       string `json:"reason"`
	ExpiresAt    string `json:"expires_at"`
	VotesHave    int    `json:"votes_have"`
	VotesNeed    int    `json:"votes_need"`
	Status       string `json:"status"`
	CanApprove   bool   `json:"can_approve"`
	CanDecline   bool   `json:"can_decline"`
	CanCancel    bool   `json:"can_cancel,omitempty"`
	Version      string `json:"version"`
}

func (v MobileReview) permits(action string) bool {
	switch action {
	case "approve":
		return v.CanApprove
	case "decline":
		return v.CanDecline
	case "cancel":
		return v.CanCancel
	}
	return false
}

type MobileChallenge struct {
	Action  string `json:"action"`
	Nonce   string `json:"nonce"`
	Expires int64  `json:"expires"`
}
type MobileDetail struct {
	Review     string            `json:"review"`
	Challenges []MobileChallenge `json:"challenges"`
}
type MobileResult struct {
	ID       string `json:"id"`
	Status   string `json:"status"`
	Count    int    `json:"count"`
	Required int    `json:"required"`
}
type mobileProof struct {
	MobileChallenge
	Enrollment, ID, Digest string
}
type decisionCheck func(*AccessRequest, *Workflow) error

func (m *Mobile) human(ctx context.Context, actor Identity) error {
	devices, err := m.svc.UserDevices(ctx, actor.Login)
	if err != nil {
		return newErr(503, "identity_unavailable", "cannot verify tailnet membership")
	}
	if len(devices) == 0 {
		return forbidden("tailnet membership required")
	}
	return nil
}

var mobileHidden = notFound("request not found")
var mobileStale = conflict("review expired or changed")

// Snapshot both rows under the store lock. Decision checks instead use the
// exact copies being acted upon under Service.mu, including on the second
// pass after external group operations.
func (m *Mobile) review(ctx context.Context, actor Identity, id string, ownCancel bool) (MobileReview, error) {
	r, w, err := m.svc.load(id)
	if err != nil {
		return MobileReview{}, mobileHidden
	}
	return m.render(ctx, actor, r, w, ownCancel)
}
func (m *Mobile) render(ctx context.Context, actor Identity, r *AccessRequest, w *Workflow, ownCancel bool) (MobileReview, error) {
	s := m.svc
	self := isSelf(actor, r.Requester)
	if r.Status != StatusPending || w.Disabled || w.AutoApprove || browserOnly(actor, w) != nil {
		return MobileReview{}, mobileHidden
	}
	// Cancellation belongs to the requester, not to the approver role.
	canCancel := ownCancel && self
	canReview := (!self || w.AllowSelfApproval) && s.matches(ctx, w.Approvers, actor)
	if (!canReview && !canCancel) || s.stale(ctx, r, w) != "" {
		return MobileReview{}, mobileHidden
	}
	timeout := w.ApprovalTimeout
	if timeout <= 0 {
		timeout = DefaultApprovalTimeout
	}
	expires := r.CreatedAt.Add(time.Duration(timeout))
	duration := min(r.Duration, w.MaxDuration)
	timing := duration.String() + " from approval"
	if duration != r.Duration {
		timing += " (requested " + r.Duration.String() + ")"
	}
	if r.StartAt != nil {
		expires = r.StartAt.Add(time.Duration(duration))
		timing = fmt.Sprintf("%s from %s until %s (requested %s)", duration, r.StartAt.UTC().Format(time.RFC3339Nano), expires.UTC().Format(time.RFC3339Nano), r.Duration)
	}
	if !expires.After(s.now()) {
		return MobileReview{}, mobileHidden
	}
	have, need := s.validVotes(ctx, r, w), max(1, w.ApprovalsRequired)
	voted := slices.ContainsFunc(r.Approvals, func(a Approval) bool { return sameApprover(a, actor) })
	access := []string{fmt.Sprintf("Flow: %q", w.Name), fmt.Sprintf("Target: %q", r.TargetDeviceID)}
	if r.Attribute != "" {
		access = append(access, fmt.Sprintf("Attribute: %q", r.Attribute))
	}
	for _, v := range r.Resources {
		access = append(access, fmt.Sprintf("Resource: %q %q", v.Name, v.Description))
	}
	for _, v := range r.OktaGroups {
		access = append(access, fmt.Sprintf("Okta: %q (%q)", v.Name, v.ID))
	}
	for _, v := range r.GoogleGroups {
		access = append(access, fmt.Sprintf("Google: %q (%q)", v.Name, v.ID))
	}
	// Exclude transient provider intents and Slack delivery receipts, which
	// can change during a grant without changing the reviewed terms.
	snapshot := *r
	snapshot.OktaAdding = nil
	snapshot.GoogleAdding = nil
	snapshot.Slack = nil
	terms, err := json.Marshal([]any{snapshot, w})
	if err != nil {
		return MobileReview{}, err
	}
	return MobileReview{ID: r.ID, Requester: r.Requester.Actor(), OriginDevice: fmt.Sprintf("%q (%q)", r.Requester.DeviceName, r.Requester.DeviceID), Instance: m.instance, Access: strings.Join(access, "\n"), Duration: timing, Reason: r.Reason, ExpiresAt: expires.UTC().Format(time.RFC3339Nano), VotesHave: have, VotesNeed: need, Status: string(r.Status), CanApprove: canReview && (!voted || have >= need), CanDecline: canReview && !self, CanCancel: canCancel, Version: mobileHash(terms)}, nil
}
func (m *Mobile) List(ctx context.Context, d MobileDevice) (MobileList, error) {
	out := MobileList{Requests: []MobileReview{}}
	rec, err := m.record(d)
	if err != nil {
		return out, err
	}
	actor := rec.actor()
	if err := m.human(ctx, actor); err != nil {
		return out, err
	}
	// ScopeApprovals excludes own requests. Recheck every visible candidate
	// for action-specific eligibility, including requester-only withdrawal.
	for _, r := range m.svc.ListRequests(ctx, ListFilter{Viewer: actor, Scope: ScopeAll, Status: StatusPending}) {
		v, err := m.review(ctx, actor, r.ID, d.OwnCancel)
		if err == nil {
			out.Requests = append(out.Requests, v)
		}
	}
	if err := ctx.Err(); err != nil {
		return MobileList{}, err
	}
	enabled, err := m.svc.Store.NotificationsEnabled(MobileNotifications)
	if err != nil {
		return MobileList{}, err
	}
	out.NotificationsPaused = !enabled
	seen := newMobileInbox()
	for _, v := range out.Requests {
		seen.add(v)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.activeLocked(d) {
		return MobileList{}, m.inactiveLocked(d)
	}
	// A read by one connection must not acknowledge a change on every
	// other stream using this enrollment. Once subscribed, only fanout owns
	// the stream snapshot; HTTP reads still return their fresh local view.
	streaming := false
	for _, subscriber := range m.streams {
		if subscriber == d {
			streaming = true
			break
		}
	}
	if _, seeded := m.pending[d]; !streaming || !seeded {
		m.pending[d] = seen
	}
	return out, nil
}
func (m *Mobile) Detail(ctx context.Context, d MobileDevice, id string) (MobileDetail, error) {
	var out MobileDetail
	rec, err := m.record(d)
	if err != nil {
		return out, err
	}
	actor := rec.actor()
	if err := m.human(ctx, actor); err != nil {
		return out, err
	}
	v, err := m.review(ctx, actor, id, d.OwnCancel)
	if err != nil {
		return out, err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return out, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.activeLocked(d) {
		return out, m.inactiveLocked(d)
	}
	now := m.svc.now().Unix()
	maps.DeleteFunc(m.challenges, func(_ string, p mobileProof) bool { return p.Expires <= now })
	count := 0
	for _, p := range m.challenges {
		if p.Enrollment == d.ID {
			count++
		}
	}
	if count >= 128 || len(m.challenges) >= 8192 {
		return out, mobileLimited
	}
	out.Review = mobileEncoding.EncodeToString(b)
	for _, action := range []string{"approve", "decline", "cancel"} {
		if !v.permits(action) {
			continue
		}
		c := MobileChallenge{action, mobileRandom(), min(now+90, d.Expires)}
		m.challenges[c.Nonce] = mobileProof{c, d.ID, id, mobileHash(b)}
		out.Challenges = append(out.Challenges, c)
	}
	return out, nil
}
func (m *Mobile) Decide(ctx context.Context, d MobileDevice, id, action, nonce, signature, note string) (MobileResult, error) {
	var empty MobileResult
	rec, err := m.record(d)
	if err != nil {
		return empty, err
	}
	if action == "cancel" && !d.OwnCancel {
		return empty, mobileHidden
	}
	switch action {
	case "approve", "cancel":
		if note != "" {
			return empty, badRequest("note not accepted")
		}
	case "decline":
		if !mobileField(note) || strings.TrimSpace(note) != note || len(note) > 500 {
			return empty, badRequest("invalid action or note")
		}
	default:
		return empty, badRequest("invalid action or note")
	}
	m.mu.Lock()
	p, ok := m.challenges[nonce]
	m.mu.Unlock()
	if !ok || p.Enrollment != d.ID || p.ID != id || p.Action != action || p.Expires <= m.svc.now().Unix() {
		return empty, mobileStale
	}
	fields := []string{"jit-decision-v1", m.instance, d.ID, id, p.Digest, action, nonce, strconv.FormatInt(p.Expires, 10)}
	if action == "decline" {
		fields = append(fields, note)
	}
	if !mobileVerify(rec.PublicKey, signature, fields...) {
		return empty, forbidden("invalid signature")
	}
	actor := rec.actor()
	consumed := false
	check := func(r *AccessRequest, w *Workflow) error {
		if err := m.human(ctx, actor); err != nil {
			return err
		}
		v, err := m.render(ctx, actor, r, w, d.OwnCancel)
		if err != nil {
			return mobileStale
		}
		b, err := json.Marshal(v)
		if err != nil || mobileHash(b) != p.Digest || !v.permits(action) {
			return mobileStale
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if !m.activeLocked(d) {
			return m.inactiveLocked(d)
		}
		if p.Expires <= m.svc.now().Unix() {
			return mobileStale
		}
		// Only this invocation may reuse its check on the provider return pass.
		if !consumed {
			if m.challenges[nonce] != p {
				return mobileStale
			}
			delete(m.challenges, nonce)
			consumed = true
		}
		return nil
	}
	s := m.svc
	var r *AccessRequest
	if action == "cancel" {
		r, err = s.cancel(ctx, actor, id, "", check)
	} else if action == "decline" {
		r, err = s.decline(ctx, actor, id, note, check)
	} else {
		r, err = s.grantOutsideLock(ctx, id, func(og *groupsDone) (*AccessRequest, bool, error) { return s.approve(ctx, actor, id, "", og, check) })
	}
	if err != nil {
		return empty, err
	}
	s.CountVotes(ctx, r)
	return MobileResult{r.ID, string(r.Status), r.ApprovalsCounted, r.ApprovalsRequired}, nil
}
