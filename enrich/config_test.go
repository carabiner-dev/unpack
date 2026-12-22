// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"testing"

	protosbom "github.com/protobom/protobom/pkg/sbom"
	"github.com/stretchr/testify/require"
)

const fullConfig = `
document:
  comment: "Generated for ${OWNER}/${REPOSITORY} at ${COMMIT_SHORT}"
  authors: ["Organization: Example (hello@example.com)"]

component:
  homepage: https://example.com
  download_location: ${REPOSITORY_URL}/releases/tag/${TAG}
  summary: A summary
  description: A description
  comment: A comment
  copyright: "Copyright ${COMMIT_YEAR} Example"
  license_comments: License comments
  source_info: Source info
  attribution: [one, two]
  supplier: "Organization: Example"
  originator: "Person: Jane Doe (jane@example.com)"
  references:
    issue-tracker: ${REPOSITORY_URL}/issues
    SECURITY_POLICY:
      url: ${REPOSITORY_URL}/blob/HEAD/SECURITY.md
      comment: How to report
    documentation:
      - https://docs.example.com/${REPOSITORY}
      - url: https://example.com/guide
        comment: User guide
    chat: null

codebases:
  "npm:./dashboard":
    homepage: https://dash.example.com
    download_location: https://registry.npmjs.org/${COMPONENT_NAME}/-/${COMPONENT_NAME}-${COMPONENT_VERSION}.tgz
  "golang:*":
    references:
      documentation: https://pkg.go.dev/${COMPONENT_NAME}
  "golang:.":
`

func TestParse(t *testing.T) {
	t.Parallel()
	conf, err := Parse([]byte(fullConfig))
	require.NoError(t, err)

	require.Equal(t, "Generated for ${OWNER}/${REPOSITORY} at ${COMMIT_SHORT}", *conf.Document.Comment)
	require.Equal(t, []string{"Organization: Example (hello@example.com)"}, conf.Document.Authors)

	c := conf.Component
	require.Equal(t, "https://example.com", *c.Homepage)
	require.Equal(t, "${REPOSITORY_URL}/releases/tag/${TAG}", *c.DownloadLocation)
	require.Equal(t, "A summary", *c.Summary)
	require.Equal(t, "A description", *c.Description)
	require.Equal(t, "A comment", *c.Comment)
	require.Equal(t, "Copyright ${COMMIT_YEAR} Example", *c.Copyright)
	require.Equal(t, "License comments", *c.LicenseComments)
	require.Equal(t, "Source info", *c.SourceInfo)
	require.Equal(t, []string{"one", "two"}, c.Attribution)
	require.Equal(t, "Organization: Example", *c.Supplier)
	require.Equal(t, "Person: Jane Doe (jane@example.com)", *c.Originator)

	require.Equal(t, References{
		protosbom.ExternalReference_ISSUE_TRACKER: {Entries: []Reference{{URL: "${REPOSITORY_URL}/issues"}}},
		protosbom.ExternalReference_SECURITY_POLICY: {Entries: []Reference{
			{URL: "${REPOSITORY_URL}/blob/HEAD/SECURITY.md", Comment: "How to report"},
		}},
		protosbom.ExternalReference_DOCUMENTATION: {Entries: []Reference{
			{URL: "https://docs.example.com/${REPOSITORY}"},
			{URL: "https://example.com/guide", Comment: "User guide"},
		}},
		// A type set to null is there, with no references.
		protosbom.ExternalReference_CHAT: {},
	}, c.References)

	// Identifiers are kept canonical, patterns as written, and an entry
	// with no values is there.
	require.Len(t, conf.Codebases, 3)
	require.Equal(t, "https://dash.example.com", *conf.Codebases["npm:dashboard"].Homepage)
	require.Len(t, conf.Codebases["golang:*"].References, 1)
	require.Equal(t, &Component{}, conf.Codebases["golang:."])
}

func TestParseEmpty(t *testing.T) {
	t.Parallel()
	for _, data := range []string{"", "\n", "# only a comment\n", "---\n", "{}\n"} {
		conf, err := Parse([]byte(data))
		require.NoError(t, err, "%q", data)
		require.Equal(t, &Config{}, conf, "%q", data)
	}
}

func TestParseErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		data string
		err  string
	}{
		{"unknown top level key", "components: {}\n", "field components not found"},
		{"unknown component field", "component:\n  name: other\n", "field name not found"},
		{"identity is not configurable", "component:\n  purl: pkg:npm/x\n", "field purl not found"},
		{"unknown codebase field", "codebases:\n  \"npm:a\":\n    version: 1\n", "field version not found"},
		{"unknown document field", "document:\n  name: x\n", "field name not found"},
		{"two documents", "component: {}\n---\ncomponent: {}\n", "more than one YAML document"},
		{"invalid yaml", "component: [\n", "parsing enrichment configuration"},

		{"unknown reference type", "component:\n  references:\n    bugs: https://x\n", `unknown reference type "bugs"`},
		{"unknown is no type", "component:\n  references:\n    unknown: https://x\n", `unknown reference type "unknown"`},
		{"vcs is unpack's", "component:\n  references:\n    vcs: https://x\n", "cannot be configured"},
		{"type set twice", "component:\n  references:\n    issue-tracker: https://x\n    ISSUE_TRACKER: https://y\n", "is set twice"},
		{"references not a mapping", "component:\n  references: [https://x]\n", "must be a mapping of types"},
		{"reference without url", "component:\n  references:\n    chat:\n      comment: x\n", "has no url"},
		{"empty url", "component:\n  references:\n    chat: \"\"\n", "has no url"},
		{"unknown reference key", "component:\n  references:\n    chat:\n      url: https://x\n      type: y\n", `unknown key "type"`},
		{"empty list", "component:\n  references:\n    chat: []\n", "the list is empty"},
		{"null in a list", "component:\n  references:\n    chat: [null]\n", "cannot be null"},
		{"list in a list", "component:\n  references:\n    chat: [[https://x]]\n", "a reference is a URL or a mapping"},
		{"url not a string", "component:\n  references:\n    chat:\n      url: [x]\n", `"url" must be a string`},
		{"codebase reference type", "codebases:\n  \"npm:a\":\n    references:\n      bugs: https://x\n", `unknown reference type "bugs"`},

		{"alias to a list in a list", "component:\n  attribution: &l [a]\n  references:\n    chat: [*l]\n", "a reference is a URL or a mapping"},

		{"codebase without a colon", "codebases:\n  dashboard: {}\n", "no colon"},
		{"codebase outside the repository", "codebases:\n  \"npm:../other\": {}\n", `invalid codebase "npm:../other"`},
		{"codebase with an absolute path", "codebases:\n  \"npm:/abs\": {}\n", `invalid codebase "npm:/abs"`},
		{"codebase twice", "codebases:\n  \"npm:a\": {}\n  \"npm:./a\": {}\n", "is configured twice"},
		{"pattern without a colon", "codebases:\n  \"golang*\": {}\n", "no colon"},
		{"pattern without a path", "codebases:\n  \"golang:\": {}\n  \"*:\": {}\n", "needs a language and a path"},
		{"pattern with a backslash", "codebases:\n  'golang:a\\*': {}\n", "backslashes"},

		{"unknown variable", "component:\n  homepage: https://${REPO}\n", `component: unknown variable "REPO"`},
		{"unknown variable in a reference", "component:\n  references:\n    chat: https://${NOPE}\n", `unknown variable "NOPE"`},
		{"unknown variable in a comment of a reference", "component:\n  references:\n    chat:\n      url: https://x\n      comment: ${NOPE}\n", `unknown variable "NOPE"`},
		{"unknown variable in a codebase", "codebases:\n  \"npm:a\":\n    summary: ${NOPE}\n", `codebase "npm:a": unknown variable "NOPE"`},
		{"unknown variable in the document", "document:\n  comment: ${NOPE}\n", `document: unknown variable "NOPE"`},
		{"component variable in the document", "document:\n  comment: ${COMPONENT_NAME}\n", "is of a component and has no value here"},
		{"environment is not read", "component:\n  comment: ${HOME} ${GITHUB_TOKEN}\n", `unknown variable "GITHUB_TOKEN"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(tc.data))
			require.ErrorContains(t, err, tc.err)
		})
	}
}

func TestParseVariables(t *testing.T) {
	t.Parallel()
	// Every variable is known in a component, an escaped reference is no
	// variable, and all unknown ones are reported at once.
	all := ""
	for _, name := range Variables() {
		all += "${" + name + "} "
	}
	_, err := Parse([]byte("component:\n  comment: \"" + all + "$${ANYTHING}\"\n"))
	require.NoError(t, err)

	_, err = Parse([]byte("component:\n  comment: ${ONE}\n  summary: ${TWO}\n"))
	require.ErrorContains(t, err, `"ONE"`)
	require.ErrorContains(t, err, `"TWO"`)
}

func TestReferenceAliases(t *testing.T) {
	t.Parallel()
	conf, err := Parse([]byte(`
component:
  homepage: &home https://example.com
  references:
    website: *home
    documentation:
      - &docs {url: https://docs.example.com, comment: Docs}
    support: *docs
`))
	require.NoError(t, err)
	docs := Reference{URL: "https://docs.example.com", Comment: "Docs"}
	require.Equal(t, References{
		protosbom.ExternalReference_WEBSITE:       {Entries: []Reference{{URL: "https://example.com"}}},
		protosbom.ExternalReference_DOCUMENTATION: {Entries: []Reference{docs}},
		protosbom.ExternalReference_SUPPORT:       {Entries: []Reference{docs}},
	}, conf.Component.References)
}

func TestReferencesRoundTrip(t *testing.T) {
	t.Parallel()
	conf, err := Parse([]byte(fullConfig))
	require.NoError(t, err)
	data, err := yamlMarshal(conf)
	require.NoError(t, err)
	again, err := Parse(data)
	require.NoError(t, err, string(data))
	require.Equal(t, conf, again)
}

func TestReferenceTypeNames(t *testing.T) {
	t.Parallel()
	names := ReferenceTypeNames()
	require.Contains(t, names, "issue-tracker")
	require.Contains(t, names, "security-contact")
	require.NotContains(t, names, "vcs")
	require.NotContains(t, names, "unknown")
	require.IsIncreasing(t, names)
	for _, name := range names {
		refType, err := parseReferenceType(name)
		require.NoError(t, err)
		require.Equal(t, name, ReferenceTypeName(refType))
	}
}
