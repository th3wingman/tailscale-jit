package slackbot

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/tailscale-jit/jitd/internal/jit"
	"github.com/atoonk/tailscale-jit/jitd/internal/slack"
)

func ptr[T any](v T) *T { return &v }

// A flow with no Slack settings posts to the default channel; one with its
// own channel overrides it; one set to no channel posts nowhere.
func TestDefaultChannelRouting(t *testing.T) {
	for _, tc := range []struct {
		name  string
		slack *jit.WorkflowSlack
		want  string // channel that gets the post, "" for none
	}{
		{"no settings follow the default", nil, "C0DEFAULT1"},
		{"dm-only settings follow the default", &jit.WorkflowSlack{DMApprovers: true}, "C0DEFAULT1"},
		{"own channel overrides", &jit.WorkflowSlack{Channel: "C0SREONCALL"}, "C0SREONCALL"},
		{"no channel opts out", &jit.WorkflowSlack{NoChannel: true}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, tc.slack)
			e.fake.AddChannel("C0DEFAULT1", "jit-requests", false)
			if _, err := e.bot.SetDefaultChannel(context.Background(), leo, "C0DEFAULT1", ""); err != nil {
				t.Fatal(err)
			}
			if got := e.bot.Status().DefaultChannelName; got != "jit-requests" {
				t.Errorf("default channel name = %q, want the name Slack gives", got)
			}
			e.submit(t, maya)
			if tc.want != "" {
				waitFor(t, "the request in "+tc.want, func() bool { return len(e.fake.PostsTo(tc.want)) == 1 })
			} else {
				time.Sleep(150 * time.Millisecond)
				e.bot.reconcile(context.Background())
			}
			for _, ch := range []string{"C0DEFAULT1", "C0SREONCALL"} {
				n, want := len(e.fake.PostsTo(ch)), 0
				if ch == tc.want {
					want = 1
				}
				if n != want {
					t.Errorf("posts to %s = %d, want %d", ch, n, want)
				}
			}
		})
	}
}

// Without a default, a flow with no channel stays quiet, as before.
func TestNoDefaultNoPost(t *testing.T) {
	e := newEnv(t, nil)
	e.submit(t, maya)
	time.Sleep(150 * time.Millisecond)
	e.bot.reconcile(context.Background())
	if n := len(e.fake.Posts); n != 0 {
		t.Errorf("posts = %d, want 0", n)
	}
}

// Setting a default posts the requests already waiting on flows that
// follow it.
func TestSettingDefaultPostsPending(t *testing.T) {
	e := newEnv(t, nil)
	e.fake.AddChannel("C0DEFAULT1", "jit-requests", false)
	e.submit(t, maya)
	if _, err := e.bot.SetDefaultChannel(context.Background(), leo, "C0DEFAULT1", ""); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the waiting request in the default channel", func() bool { return len(e.fake.PostsTo("C0DEFAULT1")) == 1 })
}

func TestSetDefaultChannelChecks(t *testing.T) {
	e := newEnv(t, nil)
	e.fake.AddChannel("G0PRIVATE1", "secret", true)
	e.fake.Channels["G0PRIVATE1"] = slack.Channel{ID: "G0PRIVATE1", Name: "secret", IsPrivate: true} // the bot was removed
	for _, tc := range []struct{ id, want string }{
		{"not-an-id", "invalid Slack channel ID"},
		{"C0MISSING1", "can't use that channel"},
		{"G0PRIVATE1", "/invite"},
	} {
		if _, err := e.bot.SetDefaultChannel(context.Background(), leo, tc.id, ""); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.id, err, tc.want)
		}
	}
	if r, err := e.bot.SetDefaultChannel(context.Background(), leo, "", ""); err != nil || r.DefaultChannel != "" {
		t.Errorf("clearing the default: %+v %v", r, err)
	}
}

func TestSetFlows(t *testing.T) {
	e := newEnv(t, &jit.WorkflowSlack{Channel: "C0SREONCALL", ChannelName: "sre-oncall", DMApprovers: true})
	other, err := e.svc.CreateWorkflow(jit.Workflow{Name: "SSH", Attribute: "ssh", Requesters: []jit.Principal{"autogroup:member"},
		Approvers: []jit.Principal{"group:sre"}, MaxDuration: jit.Duration(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{e.flow.ID, other.ID}
	get := func(id string) *jit.WorkflowSlack {
		w, err := e.svc.GetWorkflow(id)
		if err != nil {
			t.Fatal(err)
		}
		return w.Slack
	}

	// Route both to a channel: an override, DMs untouched.
	if _, err := e.bot.SetFlows(leo, FlowsInput{WorkflowIDs: ids, Route: "channel", Channel: "C0OTHER001", ChannelName: "db"}); err != nil {
		t.Fatal(err)
	}
	if s := get(e.flow.ID); s == nil || s.Channel != "C0OTHER001" || !s.DMApprovers {
		t.Errorf("first flow after route=channel: %+v", s)
	}
	if s := get(other.ID); s == nil || s.Channel != "C0OTHER001" || s.ChannelName != "db" {
		t.Errorf("second flow after route=channel: %+v", s)
	}

	// No channel, then back to the default.
	if _, err := e.bot.SetFlows(leo, FlowsInput{WorkflowIDs: ids, Route: "none"}); err != nil {
		t.Fatal(err)
	}
	if s := get(other.ID); s == nil || s.Channel != "" || !s.NoChannel {
		t.Errorf("after route=none: %+v", s)
	}
	if _, err := e.bot.SetFlows(leo, FlowsInput{WorkflowIDs: ids, Route: "default"}); err != nil {
		t.Fatal(err)
	}
	if s := get(other.ID); s != nil {
		t.Errorf("after route=default the flow keeps Slack settings: %+v", s)
	}
	if s := get(e.flow.ID); s == nil || s.Channel != "" || s.NoChannel || !s.DMApprovers {
		t.Errorf("route=default dropped the DM setting: %+v", s)
	}

	// Toggles alone leave the channel alone.
	if _, err := e.bot.SetFlows(leo, FlowsInput{WorkflowIDs: ids, DMApprovers: ptr(false), BrowserOnly: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	if s := get(e.flow.ID); s == nil || s.DMApprovers || !s.BrowserOnly {
		t.Errorf("after the toggles: %+v", s)
	}
	w, _ := e.svc.GetWorkflow(e.flow.ID)
	if w.UpdatedBy != leo.Actor() || w.Name != e.flow.Name || w.Attribute != e.flow.Attribute {
		t.Errorf("SetFlows changed more than Slack, or did not say who: %+v", w)
	}

	// Refused before anything changes.
	for _, tc := range []struct {
		in   FlowsInput
		want string
	}{
		{FlowsInput{Route: "none"}, "at least one"},
		{FlowsInput{WorkflowIDs: ids}, "nothing to change"},
		{FlowsInput{WorkflowIDs: ids, Route: "channel", Channel: "#general"}, "invalid Slack channel"},
		{FlowsInput{WorkflowIDs: ids, Route: "elsewhere"}, "route is"},
		{FlowsInput{WorkflowIDs: []string{other.ID, "nope"}, Route: "none"}, "not found"},
	} {
		if _, err := e.bot.SetFlows(leo, tc.in); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: err = %v, want %q", tc.in, err, tc.want)
		}
	}
	if s := get(other.ID); s == nil || !s.BrowserOnly || s.NoChannel {
		t.Errorf("a refused change touched a flow: %+v", s)
	}
}

// The admin page shows which flows follow the default and which override it.
func TestCheckShowsRouting(t *testing.T) {
	e := newEnv(t, nil)
	e.fake.AddChannel("C0DEFAULT1", "jit-requests", false)
	if _, err := e.bot.SetDefaultChannel(context.Background(), leo, "C0DEFAULT1", ""); err != nil {
		t.Fatal(err)
	}
	own, err := e.svc.CreateWorkflow(jit.Workflow{Name: "SSH", Attribute: "ssh", Requesters: []jit.Principal{"autogroup:member"},
		Approvers: []jit.Principal{"group:sre"}, MaxDuration: jit.Duration(time.Hour), Slack: &jit.WorkflowSlack{Channel: "C0SREONCALL"}})
	if err != nil {
		t.Fatal(err)
	}
	none, err := e.svc.CreateWorkflow(jit.Workflow{Name: "RDP", Attribute: "rdp", Requesters: []jit.Principal{"autogroup:member"},
		Approvers: []jit.Principal{"group:sre"}, MaxDuration: jit.Duration(time.Hour), Slack: &jit.WorkflowSlack{NoChannel: true}})
	if err != nil {
		t.Fatal(err)
	}
	fcs, err := e.bot.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]FlowCheck{}
	for _, fc := range fcs {
		got[fc.WorkflowID] = fc
	}
	if fc := got[e.flow.ID]; fc.Channel != "C0DEFAULT1" || !fc.Default || fc.ChannelName != "jit-requests" {
		t.Errorf("flow without a channel: %+v", fc)
	}
	if fc := got[own.ID]; fc.Channel != "C0SREONCALL" || fc.Default {
		t.Errorf("flow with its own channel: %+v", fc)
	}
	if fc := got[none.ID]; fc.Channel != "" || !fc.NoChannel {
		t.Errorf("flow with no channel: %+v", fc)
	}
}
