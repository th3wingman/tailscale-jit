package slackbot

import (
	"encoding/json"
	"net/url"
	"slices"
)

// AppName is the Slack app's name, and the bot's.
const AppName = "JIT access"

// Scopes are the bot token scopes the app asks for, each for one thing jitd
// does.
var Scopes = []string{
	"chat:write",        // post and update request messages
	"chat:write.public", // post to public channels without being invited
	"commands",          // /jit
	"im:write",          // direct messages to approvers
	"users:read",        // who clicked a button
	"users:read.email",  // their email, to match them to a Tailscale login
	"channels:read",     // the channel picker on the flow form
	"groups:read",       // private channels the bot was invited to
}

// minimalDropped are the scopes MinimalManifest leaves out: without them the
// bot must be /invited into every channel it posts to, and /jit is gone.
// Approving from a message still works.
var minimalDropped = []string{"chat:write.public", "commands"}

// Manifest is the Slack app manifest: a bot with Socket Mode (Slack never
// calls jitd; jitd connects out), buttons and /jit.
func Manifest() map[string]any {
	return manifest(Scopes, true)
}

// MinimalManifest is Manifest without /jit and without posting to channels
// the bot was not invited to, for workspaces that review every scope.
func MinimalManifest() map[string]any {
	scopes := slices.DeleteFunc(slices.Clone(Scopes), func(s string) bool { return slices.Contains(minimalDropped, s) })
	return manifest(scopes, false)
}

func manifest(scopes []string, slash bool) map[string]any {
	features := map[string]any{
		"bot_user": map[string]any{"display_name": AppName, "always_online": true},
	}
	if slash {
		features["slash_commands"] = []map[string]any{{
			"command": "/jit", "description": "Request access, and see your requests and the ones waiting for you", "usage_hint": "[request | help]", "should_escape": false,
		}}
	}
	return map[string]any{
		"_metadata": map[string]int{"major_version": 2, "minor_version": 1},
		"display_information": map[string]string{
			"name":             AppName,
			"description":      "Approve Tailscale just-in-time access requests from Slack",
			"background_color": "#1f1e1e",
		},
		"features":     features,
		"oauth_config": map[string]any{"scopes": map[string][]string{"bot": scopes}},
		"settings": map[string]any{
			"interactivity":          map[string]bool{"is_enabled": true},
			"org_deploy_enabled":     false,
			"socket_mode_enabled":    true,
			"token_rotation_enabled": false,
		},
	}
}

// ManifestJSON is m indented, to paste into Slack's "Create from a manifest"
// dialog (the same as jitd/slack/*.json).
func ManifestJSON(m map[string]any) string {
	b, _ := json.MarshalIndent(m, "", "  ")
	return string(b) + "\n"
}

// ManifestURL opens Slack's "create an app" page filled in from Manifest.
func ManifestURL() string {
	b, _ := json.Marshal(Manifest())
	return "https://api.slack.com/apps?new_app=1&manifest_json=" + url.QueryEscape(string(b))
}
