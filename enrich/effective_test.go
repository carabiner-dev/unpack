// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"testing"

	"github.com/stretchr/testify/require"
)

const effectiveOrg = `
document:
  authors: ["Organization: Example Inc"]
  comment: From the organization
component:
  supplier: "Organization: Example Inc"
  copyright: Copyright Example Inc
  homepage: https://example.com
  references:
    security-policy: https://example.com/security
    issue-tracker: https://example.com/issues
    chat: https://chat.example.com
    website: https://example.com
codebases:
  "npm:*":
    summary: An npm package
    comment: From the organization
locked: [supplier, document.authors, references.security-policy, comment]
`

const effectiveRepo = `
document:
  authors: ["Person: Jane"]
  comment: From the repository
component:
  supplier: "Organization: Other"
  homepage: https://widgets.example.com
  summary: Widgets
  references:
    security-policy: https://other.example.com
    issue-tracker: ${REPOSITORY_URL}/issues
    chat: null
    documentation:
      - url: ${REPOSITORY_URL}#readme
        comment: The readme
codebases:
  "npm:*":
    summary: Our npm package
    comment: From the repository
  "golang:.":
    description: The module
`

func TestEffective(t *testing.T) {
	t.Parallel()
	org, repo := mustParse(t, effectiveOrg), mustParse(t, effectiveRepo)
	merged, warnings := Merge(org, repo)
	loaded := &Loaded{Config: merged, RepositoryConfig: repo, OrganizationConfig: org, Warnings: warnings}

	data, err := loaded.Effective()
	require.NoError(t, err)
	require.Equal(t, `document:
  comment: From the repository # repository, replaces the organization's
  authors: # organization, locked
    - 'Organization: Example Inc'
component:
  homepage: https://widgets.example.com # repository, replaces the organization's
  summary: Widgets # repository
  copyright: Copyright Example Inc # organization
  supplier: 'Organization: Example Inc' # organization, locked
  references:
    chat: null # repository, replaces the organization's
    documentation: # repository
      - comment: The readme
        url: ${REPOSITORY_URL}#readme
    issue-tracker: # repository, replaces the organization's
      - url: ${REPOSITORY_URL}/issues
    security-policy: # organization, locked
      - url: https://example.com/security
    website: # organization
      - url: https://example.com
codebases:
  golang:.:
    description: The module # repository
  npm:*:
    summary: Our npm package # repository, replaces the organization's
    comment: From the organization # organization, locked
locked: # organization
  - supplier
  - document.authors
  - references.security-policy
  - comment
`, string(data))

	// What it writes is the configuration, read back.
	back, err := Parse(data)
	require.NoError(t, err)
	require.Equal(t, merged, back)

	// With one configuration alone there are no origins to tell.
	alone, _ := Merge(nil, repo)
	data, err = (&Loaded{Config: alone, RepositoryConfig: repo}).Effective()
	require.NoError(t, err)
	require.NotContains(t, string(data), " # ")
	back, err = Parse(data)
	require.NoError(t, err)
	require.Equal(t, alone, back)

	// With none there is nothing.
	data, err = (&Loaded{}).Effective()
	require.NoError(t, err)
	require.Nil(t, data)
	data, err = (*Loaded)(nil).Effective()
	require.NoError(t, err)
	require.Nil(t, data)
}

// Everything locked is the organization's.
func TestEffectiveLockedAll(t *testing.T) {
	t.Parallel()
	org := mustParse(t, "component:\n  summary: Org\n  references:\n    website: https://example.com\nlocked: all\n")
	repo := mustParse(t, "component:\n  summary: Repo\n  homepage: https://repo.example.com\n")
	merged, _ := Merge(org, repo)
	data, err := (&Loaded{Config: merged, RepositoryConfig: repo, OrganizationConfig: org}).Effective()
	require.NoError(t, err)
	require.Equal(t, `component:
  summary: Org # organization, locked
  references:
    website: # organization, locked
      - url: https://example.com
locked: all # organization
`, string(data))
}
