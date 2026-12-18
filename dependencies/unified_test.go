// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package dependencies

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/protobom/protobom/pkg/sbom"
	"github.com/stretchr/testify/require"

	api "github.com/carabiner-dev/unpack/api/v1"
)

const purlType = int32(sbom.SoftwareIdentifierType_PURL)

// codebaseGraph is a codebase with the given roots, each depending on a
// library of its own.
func codebaseGraph(id, codebasePath string, roots ...string) CodebaseExtraction {
	nl := sbom.NewNodeList()
	for _, name := range roots {
		root := &sbom.Node{
			Id: id + "/" + name, Type: sbom.Node_PACKAGE, Name: name, Version: "1.0.0",
			Identifiers:    map[int32]string{purlType: "pkg:generic/" + name + "@1.0.0"},
			Licenses:       []string{"MIT"},
			PrimaryPurpose: []sbom.Purpose{sbom.Purpose_APPLICATION},
			ExternalReferences: []*sbom.ExternalReference{
				{Type: sbom.ExternalReference_VCS, Hashes: map[int32]string{int32(sbom.HashAlgorithm_SHA1): "abc"}},
				{Type: sbom.ExternalReference_WEBSITE, Url: "https://example.com/" + name},
			},
		}
		dep := &sbom.Node{Id: id + "/" + name + "/lib", Type: sbom.Node_PACKAGE, Name: name + "-lib"}
		nl.AddRootNode(root)
		nl.AddNode(dep)
		nl.AddEdge(&sbom.Edge{Type: sbom.Edge_dependsOn, From: root.GetId(), To: []string{dep.GetId()}})
	}
	return CodebaseExtraction{
		Codebase:   CodebaseInfo{ID: id, Path: codebasePath},
		Extraction: api.NewExtraction(nl, api.ContextSource),
	}
}

// targets returns the names of the nodes the root points at with edges
// of a type.
func targets(t *testing.T, nl *sbom.NodeList, from string, edgeType sbom.Edge_Type) []string {
	t.Helper()
	names := []string{}
	for _, e := range nl.GetEdges() {
		if e.GetFrom() != from || e.GetType() != edgeType {
			continue
		}
		for _, to := range e.GetTo() {
			node := nl.GetNodeByID(to)
			require.NotNil(t, node, "edge to a node the graph does not have: %s", to)
			names = append(names, node.GetName())
		}
	}
	slices.Sort(names)
	return names
}

func properties(n *sbom.Node, name string) []string {
	values := []string{}
	for _, p := range n.GetProperties() {
		if p.GetName() == name {
			values = append(values, p.GetData())
		}
	}
	return values
}

var testRepository = Repository{
	URL:    "https://github.com/Acme/Widgets",
	Commit: "0123456789abcdef0123456789abcdef01234567",
}

func TestUnify(t *testing.T) {
	t.Parallel()
	// Given out of order: the result does not depend on it.
	result := Unify(testRepository, []CodebaseExtraction{
		codebaseGraph("npm:frontend", "frontend", "web"),
		codebaseGraph("golang:.", ".", "example.com/widgets"),
		codebaseGraph("rust:crates", "crates", "one", "two"),
	})
	nl := result.NodeList
	require.Equal(t, []api.GenerationContext{api.ContextSource}, result.Contexts)

	// One root: the repository at the commit.
	roots := nl.GetRootNodes()
	require.Len(t, roots, 1)
	root := roots[0]
	require.Equal(t, "Acme/Widgets", root.GetName())
	require.Equal(t, testRepository.Commit, root.GetVersion())
	require.Equal(t, "pkg:github/acme/widgets@"+testRepository.Commit, root.GetIdentifiers()[purlType])
	require.Equal(t, testRepository.Commit, root.GetHashes()[int32(sbom.HashAlgorithm_SHA1)])

	// The codebase at the top is the repository: its root is gone, what
	// hung from it hangs from the repository, and what it said of itself
	// is recorded.
	for _, n := range nl.GetNodes() {
		require.NotEqual(t, "example.com/widgets", n.GetName(), "the root of the top codebase kept its node")
	}
	require.Equal(t, []string{"example.com/widgets-lib"}, targets(t, nl, root.GetId(), sbom.Edge_dependsOn))
	require.Equal(t, []string{"golang:."}, properties(root, PropertyUnifiedCodebase))
	require.Equal(t, []string{"example.com/widgets"}, properties(root, PropertyUnifiedName))
	require.Equal(t, []string{"1.0.0"}, properties(root, PropertyUnifiedVersion))
	require.Equal(t, []string{"pkg:generic/example.com/widgets@1.0.0"}, properties(root, PropertyUnifiedPurl))
	require.Equal(t, []string{"APPLICATION"}, properties(root, PropertyUnifiedPurpose))
	require.Equal(t, []string{"MIT"}, properties(root, PropertyUnifiedLicense))
	// The repository takes the license it did not have.
	require.Equal(t, []string{"MIT"}, root.GetLicenses())

	// Its references: the repository's own, and the codebase's home page.
	// The commit the decomposer recorded with no address is not repeated.
	urls := make([]string, 0, len(root.GetExternalReferences()))
	for _, ref := range root.GetExternalReferences() {
		urls = append(urls, ref.GetUrl())
	}
	require.Equal(t, []string{
		"git+https://github.com/Acme/Widgets@" + testRepository.Commit,
		"https://example.com/example.com/widgets",
	}, urls)

	// The codebases below the top keep their roots, which the repository
	// contains, each naming its codebase. A codebase of several roots
	// keeps them all.
	require.Equal(t, []string{"one", "two", "web"}, targets(t, nl, root.GetId(), sbom.Edge_contains))
	for _, n := range nl.GetNodes() {
		switch n.GetName() {
		case "web":
			require.Equal(t, []string{"npm:frontend"}, properties(n, PropertyUnifiedCodebase))
			require.Equal(t, []string{"web-lib"}, targets(t, nl, n.GetId(), sbom.Edge_dependsOn))
		case "one", "two":
			require.Equal(t, []string{"rust:crates"}, properties(n, PropertyUnifiedCodebase))
		}
	}
	// Everything: the repository, three roots kept, four libraries.
	require.Len(t, nl.GetNodes(), 8)
}

// A workspace at the top: the root marked as the codebase's own package
// is the repository, the members keep their nodes. With none marked,
// every root is kept.
func TestUnifyWorkspaceAtTheTop(t *testing.T) {
	t.Parallel()
	workspace := codebaseGraph("rust:.", ".", "top", "member")
	api.MarkCodebaseRoot(workspace.Extraction.NodeList.GetRootNodes()[0])
	nl := Unify(testRepository, []CodebaseExtraction{workspace}).NodeList
	roots := nl.GetRootNodes()
	require.Len(t, roots, 1)
	root := roots[0]
	require.Equal(t, []string{"member"}, targets(t, nl, root.GetId(), sbom.Edge_contains))
	require.Equal(t, []string{"top-lib"}, targets(t, nl, root.GetId(), sbom.Edge_dependsOn))
	require.Equal(t, []string{"top"}, properties(root, PropertyUnifiedName))
	// The mark told the root from the members and says nothing more.
	require.Empty(t, properties(root, api.PropertyCodebaseRoot))

	// The same workspace in a directory below keeps the marked root too.
	nested := codebaseGraph("rust:tools", "tools", "top", "member")
	api.MarkCodebaseRoot(nested.Extraction.NodeList.GetRootNodes()[0])
	nl = Unify(testRepository, []CodebaseExtraction{nested}).NodeList
	require.Equal(t, []string{"member", "top"}, targets(t, nl, nl.GetRootNodes()[0].GetId(), sbom.Edge_contains))

	// A workspace with no package of its own.
	nl = Unify(testRepository, []CodebaseExtraction{codebaseGraph("rust:.", ".", "one", "two")}).NodeList
	roots = nl.GetRootNodes()
	require.Len(t, roots, 1)
	require.Equal(t, []string{"one", "two"}, targets(t, nl, roots[0].GetId(), sbom.Edge_contains))
	require.Empty(t, properties(roots[0], PropertyUnifiedCodebase))
}

// One codebase alone is unified like any other: the root is the
// repository, which the codebase hangs from when it is in a directory and
// which it is when it is at the top.
func TestUnifyOneCodebase(t *testing.T) {
	t.Parallel()

	below := Unify(testRepository, []CodebaseExtraction{codebaseGraph("golang:backend", "backend", "example.com/widgets")})
	roots := below.NodeList.GetRootNodes()
	require.Len(t, roots, 1)
	require.Equal(t, "Acme/Widgets", roots[0].GetName())
	require.Equal(t, "pkg:github/acme/widgets@"+testRepository.Commit, roots[0].GetIdentifiers()[purlType])
	require.Equal(t, []string{"example.com/widgets"}, targets(t, below.NodeList, roots[0].GetId(), sbom.Edge_contains))
	require.Empty(t, properties(roots[0], PropertyUnifiedCodebase))
	require.Len(t, below.NodeList.GetNodes(), 3)
	require.Equal(t, []api.GenerationContext{api.ContextSource}, below.Contexts)

	top := Unify(testRepository, []CodebaseExtraction{codebaseGraph("golang:.", ".", "example.com/widgets")})
	roots = top.NodeList.GetRootNodes()
	require.Len(t, roots, 1)
	require.Equal(t, "Acme/Widgets", roots[0].GetName())
	require.Equal(t, []string{"example.com/widgets-lib"}, targets(t, top.NodeList, roots[0].GetId(), sbom.Edge_dependsOn))
	require.Equal(t, []string{"golang:."}, properties(roots[0], PropertyUnifiedCodebase))
	require.Equal(t, []string{"example.com/widgets"}, properties(roots[0], PropertyUnifiedName))
	require.Len(t, top.NodeList.GetNodes(), 2)
}

// Two codebases at the top are both the repository.
func TestUnifyTwoCodebasesAtTheTop(t *testing.T) {
	t.Parallel()
	nl := Unify(testRepository, []CodebaseExtraction{
		codebaseGraph("npm:.", ".", "web"),
		codebaseGraph("golang:.", ".", "example.com/widgets"),
	}).NodeList
	root := nl.GetRootNodes()[0]
	require.Equal(t, []string{"example.com/widgets-lib", "web-lib"}, targets(t, nl, root.GetId(), sbom.Edge_dependsOn))
	// In the order of the codebases' ids.
	require.Equal(t, []string{"golang:.", "npm:."}, properties(root, PropertyUnifiedCodebase))
	require.Equal(t, []string{"example.com/widgets", "web"}, properties(root, PropertyUnifiedName))
	require.Len(t, nl.GetNodes(), 3)
}

func TestRepositoryNode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                string
		repository          Repository
		wantName, wantVer   string
		wantPurl, wantVCS   string
		wantHash, wantNoRef bool
	}{
		{
			name:       "a version stands before the commit",
			repository: Repository{URL: "https://gitlab.com/group/sub/project.git", Commit: "abc", Version: "v1.2.0"},
			wantName:   "group/sub/project", wantVer: "v1.2.0",
			wantPurl: "pkg:gitlab/group/sub/project@v1.2.0",
			wantVCS:  "git+https://gitlab.com/group/sub/project.git@abc", wantHash: true,
		},
		{
			name:       "another forge is generic",
			repository: Repository{URL: "https://git.example.com/team/tool", Commit: "abc"},
			wantName:   "team/tool", wantVer: "abc",
			wantPurl: "pkg:generic/team/tool@abc",
			wantVCS:  "git+https://git.example.com/team/tool@abc", wantHash: true,
		},
		{
			name:       "a directory that is no repository",
			repository: Repository{Name: "widgets"},
			wantName:   "widgets", wantPurl: "pkg:generic/widgets", wantNoRef: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			node := repositoryNode(tc.repository)
			require.Equal(t, sbom.Node_PACKAGE, node.GetType())
			require.Equal(t, tc.wantName, node.GetName())
			require.Equal(t, tc.wantVer, node.GetVersion())
			require.Equal(t, tc.wantPurl, node.GetIdentifiers()[purlType])
			require.Equal(t, tc.wantHash, node.GetHashes()[int32(sbom.HashAlgorithm_SHA1)] != "")
			if tc.wantNoRef {
				require.Empty(t, node.GetExternalReferences())
				return
			}
			require.Len(t, node.GetExternalReferences(), 1)
			require.Equal(t, tc.wantVCS, node.GetExternalReferences()[0].GetUrl())
		})
	}
}

// Every root says which codebase it was read from, unified or not, and a
// repository node says it for each codebase that is the repository.
func TestRootsNameTheirCodebase(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, filepath.Join(dir, "composer.lock"), []byte(`{"packages": []}`))
	write(t, filepath.Join(dir, "composer.json"), []byte(`{"name": "example/app"}`))
	write(t, filepath.Join(dir, "tools", "Gemfile.lock"),
		[]byte("GEM\n  remote: https://rubygems.org/\n  specs:\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n"))

	unpacker := NewUnpacker()
	unpacker.Options.ReadGitVersion = false
	unpacker.Options.Networking = api.NetworkDisabled

	// Each codebase on its own.
	extractions, err := unpacker.Extractions(t.Context(), &Codebase{Path: dir})
	require.NoError(t, err)
	require.Len(t, extractions, 2)
	ids := []string{}
	for _, extraction := range extractions {
		for _, root := range extraction.NodeList.GetRootNodes() {
			named := properties(root, api.PropertyCodebase)
			require.Len(t, named, 1, root.GetName())
			ids = append(ids, named...)
		}
	}
	slices.Sort(ids)
	require.Equal(t, []string{"php:.", "ruby:tools"}, ids)

	// Unified: the repository is the codebase at the top, and the one
	// below names itself once.
	unified, err := unpacker.UnifiedExtraction(t.Context(), dir, testRepository)
	require.NoError(t, err)
	roots := unified.NodeList.GetRootNodes()
	require.Len(t, roots, 1)
	require.Equal(t, []string{"php:."}, properties(roots[0], api.PropertyCodebase))
	for _, node := range unified.NodeList.GetNodes() {
		if node.GetId() != roots[0].GetId() && len(properties(node, api.PropertyCodebase)) > 0 {
			require.Equal(t, []string{"ruby:tools"}, properties(node, api.PropertyCodebase))
		}
	}
	require.Len(t, targets(t, unified.NodeList, roots[0].GetId(), sbom.Edge_contains), 1)

	// Unified of the one codebase asked for: the repository, holding it.
	unified, err = unpacker.UnifiedExtraction(t.Context(), dir, testRepository, "ruby:tools")
	require.NoError(t, err)
	roots = unified.NodeList.GetRootNodes()
	require.Len(t, roots, 1)
	require.Equal(t, "Acme/Widgets", roots[0].GetName())
	require.Empty(t, properties(roots[0], api.PropertyCodebase))
	contained := make([]string, 0, 1)
	for _, node := range unified.NodeList.GetNodes() {
		contained = append(contained, properties(node, api.PropertyCodebase)...)
	}
	require.Equal(t, []string{"ruby:tools"}, contained)
	_, err = unpacker.UnifiedExtraction(t.Context(), dir, testRepository, "golang:.")
	require.ErrorIs(t, err, ErrCodebaseNotFound)

	// One codebase alone at the top, unified: it is the repository.
	single := t.TempDir()
	write(t, filepath.Join(single, "composer.lock"), []byte(`{"packages": []}`))
	write(t, filepath.Join(single, "composer.json"), []byte(`{"name": "example/app"}`))
	unified, err = unpacker.UnifiedExtraction(t.Context(), single, testRepository)
	require.NoError(t, err)
	roots = unified.NodeList.GetRootNodes()
	require.Len(t, roots, 1)
	require.Equal(t, "Acme/Widgets", roots[0].GetName())
	require.Equal(t, []string{"example/app"}, properties(roots[0], PropertyUnifiedName))
	require.Equal(t, []string{"php:."}, properties(roots[0], api.PropertyCodebase))
}

func TestSelectCodebases(t *testing.T) {
	t.Parallel()
	found := []CodebaseInfo{{ID: "npm:web"}, {ID: "golang:."}, {ID: "rust:tools"}}

	all, err := SelectCodebases(found, nil)
	require.NoError(t, err)
	require.Equal(t, found, all)

	// In the order found, whatever the order asked in, and in any form
	// an id is written in.
	some, err := SelectCodebases(found, []string{"rust:./tools", "npm:web", "npm:web"})
	require.NoError(t, err)
	require.Equal(t, []CodebaseInfo{{ID: "npm:web"}, {ID: "rust:tools"}}, some)

	_, err = SelectCodebases(found, []string{"npm:web", "ruby:.", "golang:api"})
	require.ErrorIs(t, err, ErrCodebaseNotFound)
	require.ErrorContains(t, err, "golang:api, ruby:.")

	_, err = SelectCodebases(found, []string{"web"})
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrCodebaseNotFound)
}

func TestRepositoryRevision(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                  string
		repository            Repository
		subpath               string
		wantPurl, wantLocator string
	}{
		{
			name:        "on GitHub the commit is the version",
			repository:  Repository{URL: "https://github.com/Org/Repo", Commit: "abc", Version: "v1.2.0"},
			wantPurl:    "pkg:github/org/repo@abc",
			wantLocator: "git+https://github.com/Org/Repo@abc",
		},
		{
			name:        "a forge with no commit known keeps the version",
			repository:  Repository{URL: "https://gitlab.com/group/project", Version: "v1.2.0"},
			wantPurl:    "pkg:gitlab/group/project@v1.2.0",
			wantLocator: "git+https://gitlab.com/group/project",
		},
		{
			name:        "elsewhere the version stands, with a path",
			repository:  Repository{URL: "https://git.example.com/team/tool", Commit: "abc", Version: "v2.0.0"},
			subpath:     "./services/api/",
			wantPurl:    "pkg:generic/team/tool@v2.0.0",
			wantLocator: "git+https://git.example.com/team/tool@abc#services/api",
		},
		{
			name:        "elsewhere, with no version, the commit stands for it",
			repository:  Repository{URL: "https://git.example.com/team/tool", Commit: "abc"},
			subpath:     ".",
			wantPurl:    "pkg:generic/team/tool@abc",
			wantLocator: "git+https://git.example.com/team/tool@abc",
		},
		{
			name:       "a directory that is no repository",
			repository: Repository{Name: "widgets"},
			wantPurl:   "pkg:generic/widgets",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.wantPurl, tc.repository.RevisionPurl())
			require.Equal(t, tc.wantLocator, tc.repository.Locator(tc.subpath))
		})
	}
}

// A unified graph lists the files of the whole repository, once, from the
// repository: those at its top, which belong to no codebase, as much as
// those of a codebase in a directory, each under its path from the top.
// Without the option it lists none.
func TestUnifiedExtractionListsTheRepositoryFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, filepath.Join(dir, "LICENSE"), []byte("license"))
	write(t, filepath.Join(dir, "README.md"), []byte("readme"))
	write(t, filepath.Join(dir, "app", "composer.lock"), []byte(`{"packages": []}`))
	write(t, filepath.Join(dir, "app", "composer.json"), []byte(`{"name": "example/app"}`))
	write(t, filepath.Join(dir, "app", "tools", "Gemfile.lock"),
		[]byte("GEM\n  remote: https://rubygems.org/\n  specs:\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n"))

	files := func(index bool, ids ...string) (names, fromRoot []string) {
		unpacker := NewUnpacker()
		unpacker.Options.ReadGitVersion = false
		unpacker.Options.Networking = api.NetworkDisabled
		unpacker.Options.IndexFiles = index
		unified, err := unpacker.UnifiedExtraction(t.Context(), dir, testRepository, ids...)
		require.NoError(t, err)
		// The option is the caller's: it is as it was.
		require.Equal(t, index, unpacker.Options.IndexFiles)

		roots := unified.NodeList.GetRootNodes()
		require.Len(t, roots, 1)
		names = []string{}
		for _, node := range unified.NodeList.GetNodes() {
			if node.GetType() == sbom.Node_FILE {
				names = append(names, node.GetName())
			}
		}
		slices.Sort(names)
		for _, e := range unified.NodeList.GetEdges() {
			if e.GetFrom() != roots[0].GetId() || e.GetType() != sbom.Edge_contains {
				continue
			}
			for _, to := range e.GetTo() {
				if node := unified.NodeList.GetNodeByID(to); node.GetType() == sbom.Node_FILE {
					fromRoot = append(fromRoot, node.GetName())
				}
			}
		}
		slices.Sort(fromRoot)
		return names, fromRoot
	}

	want := []string{"LICENSE", "README.md", "app/composer.json", "app/composer.lock", "app/tools/Gemfile.lock"}

	// Two codebases, one inside the other: no file is listed twice.
	names, fromRoot := files(true)
	require.Equal(t, want, names)
	require.Equal(t, want, fromRoot)

	// One codebase of the two: still the files of the repository.
	names, fromRoot = files(true, "ruby:app/tools")
	require.Equal(t, want, names)
	require.Equal(t, want, fromRoot)

	names, _ = files(false)
	require.Empty(t, names)
}
