package slackbot

import (
	"context"
	"strings"
	"time"

	"github.com/atoonk/tailscale-jit/jitd/internal/jit"
)

// routingKey is where the default channel is kept in the store's settings.
// It is apart from the connection (settingKey) so it survives a reconnect
// and works when the tokens come from the env file.
const routingKey = "slack_routing"

// Routing is where flows without a channel of their own post.
type Routing struct {
	DefaultChannel     string    `json:"default_channel,omitempty"`
	DefaultChannelName string    `json:"default_channel_name,omitempty"`
	SetBy              string    `json:"set_by,omitempty"`
	SetAt              time.Time `json:"set_at,omitzero"`
}

// Routing returns the saved default channel, if any.
func (b *Bot) Routing() Routing {
	var r Routing
	if _, err := b.Svc.Store.GetSetting(routingKey, &r); err != nil {
		b.log().Warn("slack: reading the default channel", "err", err)
	}
	return r
}

// route is the channel requests through w are posted to, and whether that
// is the default channel: the flow's own channel, else nothing if it opted
// out, else the default.
func (b *Bot) route(w *jit.Workflow) (channel string, viaDefault bool) {
	if w.Slack != nil {
		if w.Slack.Channel != "" {
			return w.Slack.Channel, false
		}
		if w.Slack.NoChannel {
			return "", false
		}
	}
	if d := b.Routing().DefaultChannel; d != "" {
		return d, true
	}
	return "", false
}

// SetDefaultChannel saves the channel flows without their own post to; an
// empty id removes it. When Slack is connected the channel is checked
// first, so a typo or a private channel without the bot is refused here
// rather than failing on the next request.
func (b *Bot) SetDefaultChannel(ctx context.Context, admin jit.Identity, id, name string) (Routing, error) {
	id, name = strings.TrimSpace(id), strings.TrimPrefix(strings.TrimSpace(name), "#")
	r := Routing{SetBy: admin.Actor(), SetAt: b.now().UTC()}
	if id != "" {
		if !jit.ValidSlackChannel(id) {
			return Routing{}, badf("invalid Slack channel ID %q: pick a channel from the list", id)
		}
		if api := b.client(); api != nil {
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			c, err := api.ChannelInfo(cctx, id)
			cancel()
			switch {
			case err != nil:
				return Routing{}, badf("can't use that channel: %s", explainPostError(err))
			case c.IsArchived:
				return Routing{}, badf("#%s is archived", c.Name)
			case c.IsPrivate && !c.IsMember:
				return Routing{}, badf("the bot is not in #%s: /invite @%s first", c.Name, AppName)
			}
			name = c.Name
		}
		r.DefaultChannel, r.DefaultChannelName = id, name
	}
	if err := b.Svc.Store.PutSetting(routingKey, r); err != nil {
		return Routing{}, err
	}
	b.log().Info("slack default channel changed", "channel", r.DefaultChannel, "name", r.DefaultChannelName, "by", r.SetBy)
	// Pending requests on flows that follow the default are posted now
	// rather than at the next reconcile.
	b.init()
	select {
	case b.kick <- struct{}{}:
	default:
	}
	return r, nil
}

// FlowsInput changes the Slack settings of several flows at once. Route is
// "" (leave the channel alone), "default", "none" or "channel" (Channel,
// with ChannelName for display). DMApprovers and BrowserOnly change only
// when set.
type FlowsInput struct {
	WorkflowIDs []string `json:"workflow_ids"`
	Route       string   `json:"route,omitempty"`
	Channel     string   `json:"channel,omitempty"`
	ChannelName string   `json:"channel_name,omitempty"`
	DMApprovers *bool    `json:"dm_approvers,omitempty"`
	BrowserOnly *bool    `json:"browser_only,omitempty"`
}

// MaxFlowsAtOnce caps one SetFlows call.
const MaxFlowsAtOnce = 500

// SetFlows applies in to each flow it names. It checks everything before
// changing anything, then changes the flows one by one; on an error part
// way the flows before it keep their change and the error names the flow.
func (b *Bot) SetFlows(admin jit.Identity, in FlowsInput) ([]*jit.Workflow, error) {
	switch {
	case len(in.WorkflowIDs) == 0:
		return nil, badf("pick at least one approval flow")
	case len(in.WorkflowIDs) > MaxFlowsAtOnce:
		return nil, badf("at most %d approval flows at once", MaxFlowsAtOnce)
	case in.Route == "" && in.DMApprovers == nil && in.BrowserOnly == nil:
		return nil, badf("nothing to change: set route, dm_approvers or browser_only")
	}
	switch in.Route {
	case "", "default", "none":
	case "channel":
		if !jit.ValidSlackChannel(strings.TrimSpace(in.Channel)) {
			return nil, badf("invalid Slack channel ID %q: pick a channel from the list", in.Channel)
		}
	default:
		return nil, badf("route is default, none or channel, not %q", in.Route)
	}
	for _, id := range in.WorkflowIDs {
		if _, err := b.Svc.GetWorkflow(id); err != nil {
			return nil, err
		}
	}
	set := func(s *jit.WorkflowSlack) {
		switch in.Route {
		case "default":
			s.Channel, s.ChannelName, s.NoChannel = "", "", false
		case "none":
			s.Channel, s.ChannelName, s.NoChannel = "", "", true
		case "channel":
			s.Channel, s.ChannelName, s.NoChannel = strings.TrimSpace(in.Channel), in.ChannelName, false
		}
		if in.DMApprovers != nil {
			s.DMApprovers = *in.DMApprovers
		}
		if in.BrowserOnly != nil {
			s.BrowserOnly = *in.BrowserOnly
		}
	}
	out := make([]*jit.Workflow, 0, len(in.WorkflowIDs))
	for _, id := range in.WorkflowIDs {
		w, err := b.Svc.UpdateWorkflowSlack(id, admin.Actor(), set)
		if err != nil {
			return out, err
		}
		out = append(out, w)
	}
	b.init()
	select {
	case b.kick <- struct{}{}:
	default:
	}
	return out, nil
}
