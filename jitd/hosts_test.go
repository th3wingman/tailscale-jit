package main

import (
	"slices"
	"testing"
)

func TestSplitHosts(t *testing.T) {
	for in, want := range map[string][]string{
		"":                       nil,
		" , ":                    nil,
		"jit.pam-ops":            {"jit.pam-ops"},
		"jit.pam-ops., jit.corp": {"jit.pam-ops", "jit.corp"},
	} {
		if got := splitHosts(in); !slices.Equal(got, want) {
			t.Errorf("splitHosts(%q) = %q, want %q", in, got, want)
		}
	}
}
