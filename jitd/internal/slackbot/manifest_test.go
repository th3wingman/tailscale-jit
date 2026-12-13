package slackbot

import (
	"flag"
	"os"
	"slices"
	"testing"
)

var updateManifests = flag.Bool("update-manifests", false, "rewrite jitd/slack/*.json from the code")

// TestManifestFiles keeps the checked-in manifests (for pasting into Slack by
// hand) the same as the ones jitd serves.
func TestManifestFiles(t *testing.T) {
	for path, m := range map[string]map[string]any{
		"../../slack/manifest.json":         Manifest(),
		"../../slack/manifest-minimal.json": MinimalManifest(),
	} {
		want := ManifestJSON(m)
		if *updateManifests {
			if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("%s is out of date; run: go test ./jitd/internal/slackbot -run TestManifestFiles -update-manifests", path)
		}
	}
}

func TestMinimalManifest(t *testing.T) {
	m := MinimalManifest()
	scopes := m["oauth_config"].(map[string]any)["scopes"].(map[string][]string)["bot"]
	for _, s := range minimalDropped {
		if slices.Contains(scopes, s) {
			t.Errorf("minimal manifest keeps %s", s)
		}
	}
	for _, s := range []string{"chat:write", "users:read", "users:read.email"} {
		if !slices.Contains(scopes, s) {
			t.Errorf("minimal manifest lacks %s, which approving from Slack needs", s)
		}
	}
	if _, ok := m["features"].(map[string]any)["slash_commands"]; ok {
		t.Error("minimal manifest has /jit, but no commands scope")
	}
}
