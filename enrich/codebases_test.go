// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func yamlMarshal(v any) ([]byte, error) { return yaml.Marshal(v) }

func TestMatchPattern(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		pattern string
		id      string
		match   bool
	}{
		{"golang:*", "golang:.", true},
		{"golang:*", "golang:services/api", true},
		{"golang:*", "npm:dashboard", false},
		{"*:*", "npm:dashboard", true},
		{"*:services/*", "golang:services/api", true},
		{"*:services/*", "golang:services/api/v2", true},
		{"*:services/*", "golang:services", false},
		{"npm:app?", "npm:app1", true},
		{"npm:app?", "npm:app", false},
		{"npm:app?", "npm:app12", false},
		// Everything but the wildcards is literal.
		{"npm:a.b*", "npm:a.b", true},
		{"npm:a.b*", "npm:axb", false},
		{"npm:[ab]*", "npm:a", false},
		{"npm:[ab]*", "npm:[ab]c", true},
		{"npm:a+*", "npm:aa", false},
	} {
		require.Equal(t, tc.match, matchPattern(tc.pattern, tc.id), "%q on %q", tc.pattern, tc.id)
	}
}

func TestCodebasesMatch(t *testing.T) {
	t.Parallel()
	name := func(s string) *Component { return &Component{Summary: &s} }
	codebases := Codebases{
		"*:*":                 name("all"),
		"golang:*":            name("go"),
		"golang:services/*":   name("go services"),
		"*:services/*":        name("services"),
		"golang:services/api": name("api"),
		"npm:dashboard":       name("dashboard"),
		"npm:nothing":         nil,
	}
	summaries := func(id string) []string {
		matched := codebases.Match(id)
		out := make([]string, 0, len(matched))
		for _, c := range matched {
			out = append(out, *c.Summary)
		}
		return out
	}

	// The least specific pattern first, the identifier's own entry last.
	require.Equal(t, []string{"all", "go", "services", "go services", "api"}, summaries("golang:services/api"))
	require.Equal(t, []string{"all", "go", "services", "go services"}, summaries("golang:services/web"))
	require.Equal(t, []string{"all", "go"}, summaries("golang:."))
	require.Equal(t, []string{"all", "dashboard"}, summaries("npm:dashboard"))
	require.Equal(t, []string{"all"}, summaries("npm:nothing"))
	// A pattern is not an identifier: it matches nothing as itself.
	require.Equal(t, []string{"all", "go"}, summaries("golang:*"))

	require.Empty(t, Codebases(nil).Match("npm:dashboard"))
}
