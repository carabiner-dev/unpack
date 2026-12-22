// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"errors"
	"strings"
	"testing"

	protosbom "github.com/protobom/protobom/pkg/sbom"
	"github.com/stretchr/testify/require"

	api "github.com/carabiner-dev/unpack/api/v1"
)

// testEntity reads "Organization: name" and "Person: name".
func testEntity(raw string) (*protosbom.Person, error) {
	kind, name, found := strings.Cut(raw, ": ")
	if !found {
		return nil, errors.New("not an entity")
	}
	return &protosbom.Person{Name: name, IsOrg: kind == "Organization"}, nil
}

func testTarget() *Target {
	return &Target{
		ParseEntity: testEntity,
		Variables: map[string]string{
			VarHost: "github.com", VarOwner: "example", VarRepository: "widgets",
			VarRepositoryPath: "example/widgets", VarRepositoryURL: "https://github.com/example/widgets",
			VarCommit: "0123456789abcdef0123456789abcdef01234567", VarCommitShort: "0123456",
			VarCommitDate: "2026-12-21", VarCommitYear: "2026", VarVersion: "v1.2.3", VarTag: "v1.2.3",
		},
	}
}

// node makes a component, the top of the codebases given.
func node(id, name string, codebases ...string) *protosbom.Node {
	n := &protosbom.Node{
		Id: id, Name: name, Version: "1.0.0",
		Identifiers: map[int32]string{int32(protosbom.SoftwareIdentifierType_PURL): "pkg:generic/" + name + "@1.0.0"},
	}
	for _, codebase := range codebases {
		api.SetCodebase(n, codebase)
	}
	return n
}

func list(roots []string, nodes ...*protosbom.Node) *protosbom.NodeList {
	return &protosbom.NodeList{Nodes: nodes, RootElements: roots}
}

func refs(n *protosbom.Node) []string {
	out := make([]string, 0, len(n.GetExternalReferences()))
	for _, ref := range n.GetExternalReferences() {
		entry := ReferenceTypeName(ref.GetType()) + " " + ref.GetUrl()
		if ref.GetComment() != "" {
			entry += " (" + ref.GetComment() + ")"
		}
		out = append(out, entry)
	}
	return out
}

const applyConfig = `
component:
  homepage: https://example.com
  download_location: ${REPOSITORY_URL}/releases/tag/${TAG}
  summary: The project
  description: "${OWNER}/${REPOSITORY} at ${COMMIT_SHORT}"
  comment: A comment
  copyright: Copyright ${COMMIT_YEAR} Example
  license_comments: License comments
  source_info: Source info
  attribution: [one, "two ${VERSION}"]
  supplier: "Organization: Example"
  originator: "Person: Jane Doe"
  references:
    issue-tracker: ${REPOSITORY_URL}/issues
    documentation:
      - url: https://docs.example.com/${REPOSITORY}
        comment: Docs of ${COMPONENT_NAME}
codebases:
  "npm:*":
    summary: An npm package
    references:
      documentation: https://www.npmjs.com/package/${COMPONENT_NAME}
  "npm:dashboard":
    homepage: https://dash.example.com
    download_location: https://registry.npmjs.org/${COMPONENT_NAME}/-/${COMPONENT_NAME}-${COMPONENT_VERSION}.tgz
    comment: "${CODEBASE} is ${CODEBASE_LANGUAGE} at ${CODEBASE_PATH}"
    references:
      chat: https://chat.example.com/${CODEBASE_PATH}
  "golang:.":
    summary: The Go module
`

// A unified list: the repository is the root, with the codebase at its
// top blended in, and holds the codebases below.
func TestApplyUnified(t *testing.T) {
	t.Parallel()
	conf := mustParse(t, applyConfig)
	repo := node("repo", "example/widgets", "golang:.")
	repo.UrlHome = "https://github.com/example/widgets"
	repo.ExternalReferences = []*protosbom.ExternalReference{
		{Type: protosbom.ExternalReference_VCS, Url: "git+https://github.com/example/widgets@0123"},
	}
	dashboard := node("dash", "@example/dashboard", "npm:dashboard")
	dashboard.Summary = "From package.json"
	dependency := node("dep", "left-pad")
	nl := list([]string{"repo"}, repo, dashboard, dependency)

	warnings, err := conf.Apply(nl, testTarget())
	require.NoError(t, err)
	require.Empty(t, warnings)

	// The root gets the component's values, and those of its codebase.
	require.Equal(t, "https://example.com", repo.GetUrlHome())
	require.Equal(t, "https://github.com/example/widgets/releases/tag/v1.2.3", repo.GetUrlDownload())
	require.Equal(t, "The Go module", repo.GetSummary())
	require.Equal(t, "example/widgets at 0123456", repo.GetDescription())
	require.Equal(t, "A comment", repo.GetComment())
	require.Equal(t, "Copyright 2026 Example", repo.GetCopyright())
	require.Equal(t, "License comments", repo.GetLicenseComments())
	require.Equal(t, "Source info", repo.GetSourceInfo())
	require.Equal(t, []string{"one", "two v1.2.3"}, repo.GetAttribution())
	require.Len(t, repo.GetSuppliers(), 1)
	require.Equal(t, "Example", repo.GetSuppliers()[0].GetName())
	require.True(t, repo.GetSuppliers()[0].GetIsOrg())
	require.Equal(t, "Jane Doe", repo.GetOriginators()[0].GetName())
	// References are added after the ones the component had.
	require.Equal(t, []string{
		"vcs git+https://github.com/example/widgets@0123",
		"documentation https://docs.example.com/widgets (Docs of example/widgets)",
		"issue-tracker https://github.com/example/widgets/issues",
	}, refs(repo))

	// A codebase the repository contains gets its own values alone: the
	// pattern's, then its entry's, replacing what it had.
	require.Equal(t, "An npm package", dashboard.GetSummary())
	require.Equal(t, "https://dash.example.com", dashboard.GetUrlHome())
	require.Equal(t, "https://registry.npmjs.org/@example/dashboard/-/@example/dashboard-1.0.0.tgz", dashboard.GetUrlDownload())
	require.Equal(t, "npm:dashboard is npm at dashboard", dashboard.GetComment())
	require.Empty(t, dashboard.GetCopyright())
	require.Empty(t, dashboard.GetSuppliers())
	require.Equal(t, []string{
		"chat https://chat.example.com/dashboard",
		"documentation https://www.npmjs.com/package/@example/dashboard",
	}, refs(dashboard))

	// A dependency is not a top level component.
	require.Equal(t, node("dep", "left-pad"), dependency)
}

// A list of one codebase: its root is the root, and gets both.
func TestApplyCodebase(t *testing.T) {
	t.Parallel()
	conf := mustParse(t, applyConfig)
	dashboard := node("dash", "@example/dashboard", "npm:dashboard")
	nl := list([]string{"dash"}, dashboard)

	warnings, err := conf.Apply(nl, testTarget())
	require.NoError(t, err)
	require.Empty(t, warnings)
	require.Equal(t, "https://dash.example.com", dashboard.GetUrlHome())
	require.Equal(t, "An npm package", dashboard.GetSummary())
	require.Equal(t, "Copyright 2026 Example", dashboard.GetCopyright())
	require.Equal(t, "Example", dashboard.GetSuppliers()[0].GetName())
	// The codebase's references of a type replace the component's.
	require.Equal(t, []string{
		"chat https://chat.example.com/dashboard",
		"documentation https://www.npmjs.com/package/@example/dashboard",
		"issue-tracker https://github.com/example/widgets/issues",
	}, refs(dashboard))
}

// The codebases of the list are named from the directory that was read,
// those of the configuration from the root of the repository.
func TestApplyBelowTheRoot(t *testing.T) {
	t.Parallel()
	conf := mustParse(t, "codebases:\n  \"npm:apps/dashboard\":\n    summary: ${CODEBASE}\n  \"npm:dashboard\":\n    summary: wrong\n")
	dashboard := node("dash", "dashboard", "npm:dashboard")
	target := testTarget()
	target.Path = "apps"

	_, err := conf.Apply(list([]string{"dash"}, dashboard), target)
	require.NoError(t, err)
	require.Equal(t, "npm:apps/dashboard", dashboard.GetSummary())

	// A codebase at the directory read is the directory.
	conf = mustParse(t, "codebases:\n  \"golang:services/api\":\n    summary: ${CODEBASE_PATH}\n")
	service := node("api", "api", "golang:.")
	target.Path = "services/api"
	_, err = conf.Apply(list([]string{"api"}, service), target)
	require.NoError(t, err)
	require.Equal(t, "services/api", service.GetSummary())
}

// Of the roots of a workspace, the codebase's own package gets its
// values, or all of them when none is; all get the component's.
func TestApplyWorkspace(t *testing.T) {
	t.Parallel()
	conf := mustParse(t, "component:\n  copyright: Example\ncodebases:\n  \"rust:.\":\n    summary: The workspace\n")
	members := func() (*protosbom.NodeList, []*protosbom.Node) {
		a, b, c := node("a", "a", "rust:."), node("b", "b", "rust:."), node("c", "c", "rust:.")
		return list([]string{"a", "b", "c"}, a, b, c), []*protosbom.Node{a, b, c}
	}

	nl, nodes := members()
	api.MarkCodebaseRoot(nodes[1])
	_, err := conf.Apply(nl, testTarget())
	require.NoError(t, err)
	for i, n := range nodes {
		require.Equal(t, "Example", n.GetCopyright())
		require.Equal(t, i == 1, n.GetSummary() == "The workspace", n.GetName())
	}

	nl, nodes = members()
	_, err = conf.Apply(nl, testTarget())
	require.NoError(t, err)
	for _, n := range nodes {
		require.Equal(t, "The workspace", n.GetSummary())
	}
}

// A repository with several codebases at its top is the top of none in
// particular: it gets the values of each, and no codebase variables.
func TestApplySeveralCodebasesAtTheRoot(t *testing.T) {
	t.Parallel()
	conf := mustParse(t, `
codebases:
  "golang:.":
    summary: Go
    comment: Of ${CODEBASE}
  "npm:.":
    summary: npm
    homepage: https://example.com
`)
	repo := node("repo", "example/widgets", "npm:.", "golang:.")
	warnings, err := conf.Apply(list([]string{"repo"}, repo), testTarget())
	require.NoError(t, err)
	require.Equal(t, "npm", repo.GetSummary())
	require.Equal(t, "https://example.com", repo.GetUrlHome())
	require.Empty(t, repo.GetComment())
	require.Equal(t, []string{`component "example/widgets": comment not set, CODEBASE has no value here`}, warnings)
}

// A value referencing a variable with no value is not written.
func TestApplyEmptyVariables(t *testing.T) {
	t.Parallel()
	conf := mustParse(t, `
component:
  homepage: https://example.com
  download_location: ${REPOSITORY_URL}/releases/tag/${TAG}
  attribution: [kept, "dropped ${TAG}"]
  supplier: "Organization: ${TAG}"
  references:
    release-notes:
      - ${REPOSITORY_URL}/releases/tag/${TAG}
      - ${REPOSITORY_URL}/releases
    documentation:
      url: ${REPOSITORY_URL}/docs
      comment: Of ${TAG}
`)
	target := testTarget()
	target.Variables[VarTag] = ""
	n := node("repo", "widgets")
	n.UrlDownload = "https://generated.example.com"
	n.Suppliers = []*protosbom.Person{{Name: "Generated"}}

	warnings, err := conf.Apply(list([]string{"repo"}, n), target)
	require.NoError(t, err)
	require.Equal(t, "https://example.com", n.GetUrlHome())
	require.Equal(t, "https://generated.example.com", n.GetUrlDownload())
	require.Equal(t, []string{"kept"}, n.GetAttribution())
	require.Equal(t, "Generated", n.GetSuppliers()[0].GetName())
	require.Equal(t, []string{
		"documentation https://github.com/example/widgets/docs",
		"release-notes https://github.com/example/widgets/releases",
	}, refs(n))
	require.Equal(t, []string{
		`component "widgets": download_location not set, TAG has no value here`,
		`component "widgets": attribution not set, TAG has no value here`,
		`component "widgets": supplier not set, TAG has no value here`,
		`component "widgets": references.documentation comment not set, TAG has no value here`,
		`component "widgets": references.release-notes not set, TAG has no value here`,
	}, warnings)

	// With no variables at all, nothing referencing one is written.
	n = node("repo", "widgets")
	warnings, err = mustParse(t, "component:\n  summary: ${OWNER}\n  comment: plain\n").Apply(list([]string{"repo"}, n), nil)
	require.NoError(t, err)
	require.Len(t, warnings, 1)
	require.Empty(t, n.GetSummary())
	require.Equal(t, "plain", n.GetComment())
}

func TestApplyReferences(t *testing.T) {
	t.Parallel()
	conf := mustParse(t, `
component:
  references:
    website: https://example.com
    chat: https://chat.example.com
codebases:
  "npm:.":
    references:
      chat: null
      website: [https://example.com, https://other.example.com]
`)
	n := node("root", "widgets", "npm:.")
	n.ExternalReferences = []*protosbom.ExternalReference{
		{Type: protosbom.ExternalReference_WEBSITE, Url: "https://example.com", Comment: "from package.json"},
		{Type: protosbom.ExternalReference_OTHER, Url: "https://example.com"},
	}
	_, err := conf.Apply(list([]string{"root"}, n), testTarget())
	require.NoError(t, err)
	// One the component has is not added again, a type the codebase drops
	// is not added, and the same place under another type is another.
	require.Equal(t, []string{
		"website https://example.com (from package.json)",
		"other https://example.com",
		"website https://other.example.com",
	}, refs(n))

	// Applying twice adds nothing.
	_, err = conf.Apply(list([]string{"root"}, n), testTarget())
	require.NoError(t, err)
	require.Len(t, n.GetExternalReferences(), 3)
}

func TestApplyErrors(t *testing.T) {
	t.Parallel()
	conf := mustParse(t, "component:\n  supplier: Example\n  originator: \"Person: Jane\"\n")

	// An entity that does not read.
	n := node("root", "widgets")
	_, err := conf.Apply(list([]string{"root"}, n), testTarget())
	require.ErrorContains(t, err, `component "widgets": supplier: not an entity`)

	// Nothing to read entities with.
	_, err = conf.Apply(list([]string{"root"}, node("root", "widgets")), &Target{})
	require.ErrorContains(t, err, "nothing to read an entity with")

	// A variable the configuration could not have parsed with.
	unknown := "${NOPE}"
	_, err = (&Config{Component: &Component{Summary: &unknown}}).Apply(list([]string{"root"}, node("root", "widgets")), testTarget())
	require.ErrorContains(t, err, `no variable substitution defined for "NOPE"`)

	// Nothing to apply, or to apply to.
	warnings, err := (*Config)(nil).Apply(list([]string{"root"}, n), testTarget())
	require.NoError(t, err)
	require.Empty(t, warnings)
	_, err = conf.Apply(nil, testTarget())
	require.NoError(t, err)
	_, err = (&Config{}).Apply(list([]string{"root"}, node("root", "widgets", "npm:.")), testTarget())
	require.NoError(t, err)
}

func TestDocumentValues(t *testing.T) {
	t.Parallel()
	conf := mustParse(t, `
document:
  comment: "Generated for ${OWNER}/${REPOSITORY} at ${COMMIT_SHORT}"
  authors: ["Organization: ${OWNER}", "Person: Release ${TAG}"]
`)
	comment, authors, warnings, err := conf.DocumentValues(testTarget())
	require.NoError(t, err)
	require.Empty(t, warnings)
	require.Equal(t, "Generated for example/widgets at 0123456", comment)
	require.Equal(t, []string{"Organization: example", "Person: Release v1.2.3"}, authors)

	target := testTarget()
	target.Variables[VarTag] = ""
	_, authors, warnings, err = conf.DocumentValues(target)
	require.NoError(t, err)
	require.Equal(t, []string{"Organization: example"}, authors)
	require.Equal(t, []string{"document: authors not set, TAG has no value here"}, warnings)

	comment, authors, warnings, err = (&Config{}).DocumentValues(nil)
	require.NoError(t, err)
	require.Empty(t, comment)
	require.Empty(t, authors)
	require.Empty(t, warnings)
}
