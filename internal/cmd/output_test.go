// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"encoding/json"
	"testing"

	gintoto "github.com/in-toto/attestation/go/v1"
	"github.com/protobom/protobom/pkg/formats"
	"github.com/protobom/protobom/pkg/reader"
	"github.com/protobom/protobom/pkg/sbom"
	"github.com/stretchr/testify/require"

	api "github.com/carabiner-dev/unpack/api/v1"
	"github.com/carabiner-dev/unpack/dependencies"
)

// workspace returns a graph with two roots, as a workspace gives: two
// members, one depending on the other and both on a library.
func workspace(t *testing.T) *sbom.NodeList {
	t.Helper()
	nl := sbom.NewNodeList()
	app := &sbom.Node{Id: "app", Name: "app", Version: "1.0", Type: sbom.Node_PACKAGE}
	core := &sbom.Node{Id: "core", Name: "core", Version: "1.0", Type: sbom.Node_PACKAGE}
	lib := &sbom.Node{Id: "lib", Name: "lib", Version: "2.3", Type: sbom.Node_PACKAGE}
	nl.AddRootNode(app)
	nl.AddRootNode(core)
	require.NoError(t, nl.RelateNodeAtID(core, "app", sbom.Edge_dependsOn))
	require.NoError(t, nl.RelateNodeAtID(lib, "app", sbom.Edge_dependsOn))
	require.NoError(t, nl.RelateNodeAtID(lib, "core", sbom.Edge_dependsOn))
	return nl
}

type cycloneDX struct {
	Metadata struct {
		Component *struct {
			Name string `json:"name"`
		} `json:"component"`
		Lifecycles []struct {
			Phase string `json:"phase"`
		} `json:"lifecycles"`
		Tools json.RawMessage `json:"tools"`
	} `json:"metadata"`
	Components []struct {
		Ref  string `json:"bom-ref"`
		Name string `json:"name"`
	} `json:"components"`
	Dependencies []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	} `json:"dependencies"`
}

// TestMultiRootCycloneDX checks a graph with several roots is written as
// CycloneDX, which has room for one: with no component of its own, and
// the roots at the top of its components.
func TestMultiRootCycloneDX(t *testing.T) {
	t.Parallel()

	for _, format := range []formats.Format{formats.CDX15JSON, formats.CDX16JSON} {
		buf := &bcloser{Buffer: bytes.Buffer{}}
		require.NoError(t, nodeListToSbom(buf, format, workspace(t),
			withContexts([]api.GenerationContext{api.ContextSource})), format)

		doc := &cycloneDX{}
		require.NoError(t, json.Unmarshal(buf.Buffer.Bytes(), doc), format)
		require.Nil(t, doc.Metadata.Component, "the document names no single subject")

		top := make([]string, 0, len(doc.Components))
		for _, component := range doc.Components {
			top = append(top, component.Name)
		}
		require.ElementsMatch(t, []string{"app", "core"}, top, "the roots are the top-level components")

		edges := map[string][]string{}
		for _, dependency := range doc.Dependencies {
			edges[dependency.Ref] = dependency.DependsOn
		}
		require.ElementsMatch(t, []string{"core", "lib"}, edges["app"])
		require.Equal(t, []string{"lib"}, edges["core"])

		// What the document says of itself is still there.
		require.NotEmpty(t, doc.Metadata.Tools)
		require.Len(t, doc.Metadata.Lifecycles, 1)

		// And it reads back as the graph it was.
		read, err := reader.New().ParseStream(bytes.NewReader(buf.Buffer.Bytes()))
		require.NoError(t, err, format)
		require.Len(t, read.GetNodeList().GetRootElements(), 2)
		require.Len(t, read.GetNodeList().GetNodes(), 3)
	}

	// SPDX describes several packages as it always could.
	buf := &bcloser{Buffer: bytes.Buffer{}}
	require.NoError(t, nodeListToSbom(buf, formats.SPDX23JSON, workspace(t)))
	read, err := reader.New().ParseStream(bytes.NewReader(buf.Buffer.Bytes()))
	require.NoError(t, err)
	require.Len(t, read.GetNodeList().GetRootElements(), 2)
}

// TestSingleRootCycloneDX checks a graph with one root is written as
// ever: the root is the document's component.
func TestSingleRootCycloneDX(t *testing.T) {
	t.Parallel()
	nl := sbom.NewNodeList()
	nl.AddRootNode(&sbom.Node{Id: "app", Name: "app", Version: "1.0", Type: sbom.Node_PACKAGE})
	require.NoError(t, nl.RelateNodeAtID(
		&sbom.Node{Id: "lib", Name: "lib", Version: "2.3", Type: sbom.Node_PACKAGE}, "app", sbom.Edge_dependsOn))

	buf := &bcloser{Buffer: bytes.Buffer{}}
	require.NoError(t, nodeListToSbom(buf, formats.CDX15JSON, nl))
	doc := &cycloneDX{}
	require.NoError(t, json.Unmarshal(buf.Buffer.Bytes(), doc))
	require.NotNil(t, doc.Metadata.Component)
	require.Equal(t, "app", doc.Metadata.Component.Name)
	require.Len(t, doc.Components, 1)
	require.Equal(t, "lib", doc.Components[0].Name)
}

// codebaseRoot is the root node of a codebase as a decomposer writes it:
// with no hashes of its own and the commit it was read at on a VCS
// reference.
func codebaseRoot(purl, nodeVersion, commit, codebase string) *sbom.Node {
	n := &sbom.Node{
		Id:          "root-" + codebase + purl,
		Type:        sbom.Node_PACKAGE,
		Version:     nodeVersion,
		Identifiers: map[int32]string{int32(sbom.SoftwareIdentifierType_PURL): purl},
	}
	if commit != "" {
		n.ExternalReferences = []*sbom.ExternalReference{{
			Type:   sbom.ExternalReference_VCS,
			Hashes: map[int32]string{int32(sbom.HashAlgorithm_SHA1): commit},
		}}
	}
	api.SetCodebase(n, codebase)
	return n
}

func TestAttestationSubjects(t *testing.T) {
	t.Parallel()
	const commit = "c12a9a40585525af57fcf4077ac29f41c99ca0c1"
	github := dependencies.Repository{URL: "https://github.com/Example/Widget", Commit: commit, Version: "v1.2.0-3+c12a9a40"}
	other := dependencies.Repository{URL: "https://git.example.com/team/tool", Commit: commit, Version: "v2.0.0"}
	list := func(roots ...*sbom.Node) *sbom.NodeList {
		nl := sbom.NewNodeList()
		for _, root := range roots {
			nl.AddRootNode(root)
		}
		return nl
	}
	goRoot := func() *sbom.Node {
		return codebaseRoot(
			"pkg:golang/github.com/example/widget/verifier@v0.0.0-20261218082232-c12a9a405855",
			"v0.0.0-20261218082232-c12a9a405855", commit, "golang:verifier",
		)
	}

	for _, tc := range []struct {
		name   string
		nl     *sbom.NodeList
		source *attestedSource
		want   []*gintoto.ResourceDescriptor
	}{
		{
			name:   "a codebase in a directory of a repository",
			nl:     list(goRoot()),
			source: &attestedSource{Repository: github},
			want: []*gintoto.ResourceDescriptor{{
				Name:             "pkg:golang/github.com/example/widget/verifier@v0.0.0-20261218082232-c12a9a405855",
				Digest:           map[string]string{"sha1": commit},
				DownloadLocation: "git+https://github.com/Example/Widget@" + commit + "#verifier",
			}},
		},
		{
			name:   "read from a directory of the repository, the codebase at its top",
			nl:     list(codebaseRoot("pkg:npm/widget", "1.4.0", commit, "npm:.")),
			source: &attestedSource{Repository: other, Path: "web"},
			want: []*gintoto.ResourceDescriptor{{
				Name:             "pkg:npm/widget@1.4.0",
				Digest:           map[string]string{"sha1": commit},
				DownloadLocation: "git+https://git.example.com/team/tool@" + commit + "#web",
			}},
		},
		{
			name:   "no version in the graph: the commit stands for it",
			nl:     list(codebaseRoot("pkg:pypi/widget", "", commit, "python:.")),
			source: &attestedSource{Repository: github},
			want: []*gintoto.ResourceDescriptor{{
				Name:             "pkg:pypi/widget@" + commit,
				Digest:           map[string]string{"sha1": commit},
				DownloadLocation: "git+https://github.com/Example/Widget@" + commit,
			}},
		},
		{
			name: "no source: the commit of the codebase is still its digest and version",
			nl:   list(codebaseRoot("pkg:pypi/widget", "", commit, "python:.")),
			want: []*gintoto.ResourceDescriptor{{
				Name:   "pkg:pypi/widget@" + commit,
				Digest: map[string]string{"sha1": commit},
			}},
		},
		{
			name:   "in no repository: named as it is, with no digest",
			nl:     list(codebaseRoot("pkg:pypi/widget", "", "", "python:.")),
			source: nil,
			want:   []*gintoto.ResourceDescriptor{{Name: "pkg:pypi/widget", Digest: map[string]string{}}},
		},
		{
			name: "an artifact keeps its hashes and its download location",
			nl: list(&sbom.Node{
				Id: "artifact", Type: sbom.Node_PACKAGE, Version: "1.0.0", UrlDownload: "https://example.com/widget.tgz",
				Identifiers: map[int32]string{int32(sbom.SoftwareIdentifierType_PURL): "pkg:generic/widget@1.0.0"},
				Hashes:      map[int32]string{int32(sbom.HashAlgorithm_SHA256): "abcd"},
			}),
			source: &attestedSource{Repository: github},
			want: []*gintoto.ResourceDescriptor{{
				Name:             "pkg:generic/widget@1.0.0",
				Digest:           map[string]string{"sha256": "abcd"},
				DownloadLocation: "https://example.com/widget.tgz",
			}},
		},
		{
			name:   "unified, on GitHub: the repository at the commit, whatever the root",
			nl:     list(goRoot()),
			source: &attestedSource{Repository: github, Unified: true},
			want: []*gintoto.ResourceDescriptor{{
				Name:             "pkg:github/example/widget@" + commit,
				Digest:           map[string]string{"sha1": commit},
				DownloadLocation: "git+https://github.com/Example/Widget@" + commit,
			}},
		},
		{
			name:   "unified, elsewhere: generic, at the version",
			nl:     list(goRoot(), codebaseRoot("pkg:npm/widget", "1.4.0", commit, "npm:web")),
			source: &attestedSource{Repository: other, Unified: true},
			want: []*gintoto.ResourceDescriptor{{
				Name:             "pkg:generic/team/tool@v2.0.0",
				Digest:           map[string]string{"sha1": commit},
				DownloadLocation: "git+https://git.example.com/team/tool@" + commit,
			}},
		},
		{
			name:   "unified, in no repository: the roots, as they are",
			nl:     list(codebaseRoot("pkg:pypi/widget", "", "", "python:.")),
			source: &attestedSource{Repository: dependencies.Repository{Name: "widgets"}, Unified: true},
			want:   []*gintoto.ResourceDescriptor{{Name: "pkg:pypi/widget", Digest: map[string]string{}}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := attestationSubjects(tc.nl, tc.source)
			require.Len(t, got, len(tc.want))
			for i, want := range tc.want {
				require.Equal(t, want.GetName(), got[i].GetName())
				require.Equal(t, want.GetDigest(), got[i].GetDigest())
				require.Equal(t, want.GetDownloadLocation(), got[i].GetDownloadLocation())
			}
		})
	}
}

// The subjects are what the statement written carries.
func TestAttestationCarriesTheSubjects(t *testing.T) {
	t.Parallel()
	const commit = "c12a9a40585525af57fcf4077ac29f41c99ca0c1"
	nl := sbom.NewNodeList()
	nl.AddRootNode(codebaseRoot("pkg:golang/example.com/widget@v1.0.0", "v1.0.0", commit, "golang:."))

	out := &bcloser{}
	source := &attestedSource{Repository: dependencies.Repository{URL: "https://github.com/example/widget", Commit: commit}, Unified: true}
	require.NoError(t, nodeListToAttestation(out, formats.SPDX23JSON, nl, source))

	statement := struct {
		Subject []struct {
			Name             string            `json:"name"`
			Digest           map[string]string `json:"digest"`
			DownloadLocation string            `json:"downloadLocation"`
		} `json:"subject"`
	}{}
	require.NoError(t, json.Unmarshal(out.Buffer.Bytes(), &statement))
	require.Len(t, statement.Subject, 1)
	require.Equal(t, "pkg:github/example/widget@"+commit, statement.Subject[0].Name)
	require.Equal(t, map[string]string{"sha1": commit}, statement.Subject[0].Digest)
	require.Equal(t, "git+https://github.com/example/widget@"+commit, statement.Subject[0].DownloadLocation)
}

func TestSetDownloadLocations(t *testing.T) {
	t.Parallel()
	const commit = "0123456789abcdef0123456789abcdef01234567"
	source := &attestedSource{Repository: dependencies.Repository{URL: "https://github.com/example/widgets", Commit: commit}}
	graph := func() (*sbom.NodeList, map[string]*sbom.Node) {
		repo := &sbom.Node{Id: "repo", Name: "example/widgets"}
		api.SetCodebase(repo, "golang:.")
		dash := &sbom.Node{Id: "dash", Name: "dashboard"}
		api.SetCodebase(dash, "npm:apps/dashboard")
		given := &sbom.Node{Id: "given", Name: "given", UrlDownload: "https://example.com/given.tgz"}
		api.SetCodebase(given, "npm:given")
		dep := &sbom.Node{Id: "dep", Name: "left-pad"}
		nodes := map[string]*sbom.Node{"repo": repo, "dash": dash, "given": given, "dep": dep}
		return &sbom.NodeList{Nodes: []*sbom.Node{repo, dash, given, dep}, RootElements: []string{"repo"}}, nodes
	}

	// The root is the repository at the commit, a codebase it contains
	// its directory there, and a dependency is neither.
	nl, nodes := graph()
	setDownloadLocations(nl, source)
	require.Equal(t, "git+https://github.com/example/widgets@"+commit, nodes["repo"].GetUrlDownload())
	require.Equal(t, "git+https://github.com/example/widgets@"+commit+"#apps/dashboard", nodes["dash"].GetUrlDownload())
	require.Equal(t, "https://example.com/given.tgz", nodes["given"].GetUrlDownload())
	require.Empty(t, nodes["dep"].GetUrlDownload())

	// Read from a directory below the top, the codebases are below it.
	nl, nodes = graph()
	below := *source
	below.Path = "services"
	setDownloadLocations(nl, &below)
	require.Equal(t, "git+https://github.com/example/widgets@"+commit+"#services", nodes["repo"].GetUrlDownload())
	require.Equal(t, "git+https://github.com/example/widgets@"+commit+"#services/apps/dashboard", nodes["dash"].GetUrlDownload())

	// A root that is no codebase is still what was read.
	plain := &sbom.Node{Id: "plain"}
	setDownloadLocations(&sbom.NodeList{Nodes: []*sbom.Node{plain}, RootElements: []string{"plain"}}, source)
	require.Equal(t, "git+https://github.com/example/widgets@"+commit, plain.GetUrlDownload())

	// No repository, or one with no origin: nothing to say.
	for _, none := range []*attestedSource{nil, {}, {Repository: dependencies.Repository{Commit: commit}}} {
		nl, nodes = graph()
		setDownloadLocations(nl, none)
		require.Empty(t, nodes["repo"].GetUrlDownload())
	}
	setDownloadLocations(nil, source)
}
