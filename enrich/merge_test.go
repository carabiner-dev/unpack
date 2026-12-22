// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"testing"

	protosbom "github.com/protobom/protobom/pkg/sbom"
	"github.com/stretchr/testify/require"
)

func mustParse(t *testing.T, data string) *Config {
	t.Helper()
	conf, err := Parse([]byte(data))
	require.NoError(t, err)
	return conf
}

const orgConfig = `
document:
  comment: From the organization
  authors: ["Organization: Example"]
component:
  homepage: https://example.com
  supplier: "Organization: Example"
  copyright: Copyright Example
  attribution: [org one, org two]
  references:
    issue-tracker: https://github.com/example/${REPOSITORY}/issues
    security-contact: mailto:security@example.com
    chat: https://chat.example.com
    documentation: [https://docs.example.com/a, https://docs.example.com/b]
codebases:
  "golang:*":
    summary: A Go module
    references:
      documentation: https://pkg.go.dev/${COMPONENT_NAME}
  "npm:dashboard":
    summary: The org's dashboard
`

const repoConfig = `
document:
  comment: From the repository
component:
  homepage: https://repo.example.com
  summary: The repository
  supplier: "Organization: Someone Else"
  attribution: [repo]
  references:
    security-contact: mailto:me@example.org
    chat: null
    documentation: https://repo.example.com/docs
    website: https://repo.example.com
codebases:
  "npm:dashboard":
    homepage: https://dash.example.com
    supplier: "Organization: Someone Else"
  "npm:other":
    summary: Another
`

func TestMerge(t *testing.T) {
	t.Parallel()
	org, repo := mustParse(t, orgConfig), mustParse(t, repoConfig)
	merged, warnings := Merge(org, repo)
	require.Empty(t, warnings)

	// The repository's values replace the organization's, field by field.
	require.Equal(t, "From the repository", *merged.Document.Comment)
	require.Equal(t, []string{"Organization: Example"}, merged.Document.Authors)

	c := merged.Component
	require.Equal(t, "https://repo.example.com", *c.Homepage)
	require.Equal(t, "The repository", *c.Summary)
	require.Equal(t, "Organization: Someone Else", *c.Supplier)
	require.Equal(t, "Copyright Example", *c.Copyright)
	require.Equal(t, []string{"repo"}, c.Attribution)

	// References are replaced by type, all of a type at once, and a type
	// the repository dropped stays dropped.
	require.Equal(t, References{
		protosbom.ExternalReference_ISSUE_TRACKER:    {Entries: []Reference{{URL: "https://github.com/example/${REPOSITORY}/issues"}}},
		protosbom.ExternalReference_SECURITY_CONTACT: {Entries: []Reference{{URL: "mailto:me@example.org"}}},
		protosbom.ExternalReference_CHAT:             {},
		protosbom.ExternalReference_DOCUMENTATION:    {Entries: []Reference{{URL: "https://repo.example.com/docs"}}},
		protosbom.ExternalReference_WEBSITE:          {Entries: []Reference{{URL: "https://repo.example.com"}}},
	}, c.References)

	// Codebases are merged key by key.
	require.Len(t, merged.Codebases, 3)
	require.Equal(t, "A Go module", *merged.Codebases["golang:*"].Summary)
	require.Equal(t, "The org's dashboard", *merged.Codebases["npm:dashboard"].Summary)
	require.Equal(t, "https://dash.example.com", *merged.Codebases["npm:dashboard"].Homepage)
	require.Equal(t, "Another", *merged.Codebases["npm:other"].Summary)

	// Neither configuration was changed.
	require.Equal(t, mustParse(t, orgConfig), org)
	require.Equal(t, mustParse(t, repoConfig), repo)
}

func TestMergeLocked(t *testing.T) {
	t.Parallel()
	org := mustParse(t, orgConfig+`
locked:
  - supplier
  - description
  - attribution
  - references.SECURITY_CONTACT
  - references.website
  - document.comment
`)
	repo := mustParse(t, repoConfig+`
locked: all
`)
	repo.Component.Description = repo.Component.Summary

	merged, warnings := Merge(org, repo)
	require.Equal(t, []string{
		"locked: only an organization's configuration locks fields, ignored",
		"document: comment is locked by the organization's configuration, ignored",
		"component: description is locked by the organization's configuration, ignored",
		"component: supplier is locked by the organization's configuration, ignored",
		"component: attribution is locked by the organization's configuration, ignored",
		"component: references.security-contact is locked by the organization's configuration, ignored",
		"component: references.website is locked by the organization's configuration, ignored",
		`codebase "npm:dashboard": supplier is locked by the organization's configuration, ignored`,
	}, warnings)

	require.Equal(t, "From the organization", *merged.Document.Comment)
	c := merged.Component
	require.Equal(t, "Organization: Example", *c.Supplier)
	require.Equal(t, []string{"org one", "org two"}, c.Attribution)
	// A locked field the organization does not set stays unset.
	require.Nil(t, c.Description)
	require.NotContains(t, c.References, protosbom.ExternalReference_WEBSITE)
	require.Equal(t, "mailto:security@example.com", c.References[protosbom.ExternalReference_SECURITY_CONTACT].Entries[0].URL)
	// What is not locked is still the repository's.
	require.Equal(t, "https://repo.example.com", *c.Homepage)
	require.Equal(t, "https://repo.example.com/docs", c.References[protosbom.ExternalReference_DOCUMENTATION].Entries[0].URL)
	// The lock covers the codebases too.
	require.Nil(t, merged.Codebases["npm:dashboard"].Supplier)
	require.Equal(t, "https://dash.example.com", *merged.Codebases["npm:dashboard"].Homepage)
	require.Equal(t, org.Locked, merged.Locked)
}

func TestMergeLockedAll(t *testing.T) {
	t.Parallel()
	for _, locked := range []string{"locked: all\n", "locked: [references]\n"} {
		org := mustParse(t, orgConfig+locked)
		merged, warnings := Merge(org, mustParse(t, repoConfig))
		require.Equal(t, org.Component.References, merged.Component.References, locked)
		require.NotEmpty(t, warnings)
		if org.Locked.All {
			require.Equal(t, org.Component, merged.Component)
			require.Equal(t, org.Document, merged.Document)
			// The repository's codebases are there, with nothing set.
			require.Equal(t, &Component{}, merged.Codebases["npm:other"])
		}
	}
}

func TestMergeNil(t *testing.T) {
	t.Parallel()
	org, repo := mustParse(t, orgConfig), mustParse(t, repoConfig)

	merged, warnings := Merge(nil, repo)
	require.Empty(t, warnings)
	require.Equal(t, repo, merged)

	merged, warnings = Merge(org, nil)
	require.Empty(t, warnings)
	require.Equal(t, org, merged)

	merged, warnings = Merge(nil, nil)
	require.Empty(t, warnings)
	require.Equal(t, &Config{}, merged)
}

func TestOverlay(t *testing.T) {
	t.Parallel()
	a, b := "a", "b"
	under := &Component{Homepage: &a, Summary: &a, Attribution: []string{"a"}}
	over := &Component{Summary: &b, Attribution: []string{}}

	out := under.Overlay(over)
	require.Equal(t, &Component{Homepage: &a, Summary: &b, Attribution: []string{}}, out)
	require.Equal(t, under, under.Overlay(nil))
	require.Equal(t, over, (*Component)(nil).Overlay(over))
	require.Equal(t, &Component{}, (*Component)(nil).Overlay(nil))
}

func TestParseLocked(t *testing.T) {
	t.Parallel()
	conf := mustParse(t, "locked: all\n")
	require.True(t, conf.Locked.Has("supplier"))
	require.True(t, conf.Locked.HasReference(protosbom.ExternalReference_CHAT))

	conf = mustParse(t, "locked: [supplier, references.Issue_Tracker, supplier]\n")
	require.Equal(t, &Locked{Fields: []string{"supplier", "references.issue-tracker"}}, conf.Locked)
	require.True(t, conf.Locked.HasReference(protosbom.ExternalReference_ISSUE_TRACKER))
	require.False(t, conf.Locked.HasReference(protosbom.ExternalReference_CHAT))
	require.False(t, conf.Locked.Has("homepage"))
	require.False(t, (*Locked)(nil).Has("homepage"))

	// Every field that can be locked parses, and round trips.
	all := "locked:\n"
	for _, field := range LockableFields() {
		all += "  - " + field + "\n"
	}
	conf = mustParse(t, all)
	data, err := yamlMarshal(conf)
	require.NoError(t, err)
	require.Equal(t, conf, mustParse(t, string(data)))
	data, err = yamlMarshal(mustParse(t, "locked: all\n"))
	require.NoError(t, err)
	require.True(t, mustParse(t, string(data)).Locked.All)

	for data, want := range map[string]string{
		"locked: everything\n":         `locked is "all" or a list of fields`,
		"locked: {supplier: true}\n":   `locked is "all" or a list of fields`,
		"locked: [name]\n":             `cannot lock "name": not a field`,
		"locked: [component.homepage]": `cannot lock "component.homepage"`,
		"locked: [references.bugs]\n":  `unknown reference type "bugs"`,
		"locked: [references.vcs]\n":   "cannot be configured",
		"locked: [[supplier]]\n":       "a locked field is a name",
	} {
		_, err := Parse([]byte(data))
		require.ErrorContains(t, err, want, data)
	}
}
