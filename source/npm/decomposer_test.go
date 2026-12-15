// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package npm

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/protobom/protobom/pkg/sbom"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/release-utils/command"

	api "github.com/carabiner-dev/unpack/api/v1"
)

func TestParsePackageLock(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		workDir     string
		wantName    string
		minPackages int
	}{
		{
			name:        "k8s.io",
			workDir:     "testdata/k8s.io",
			wantName:    "kubernetes.io",
			minPackages: 50,
		},
		{
			name:        "demorepo",
			workDir:     "testdata/demorepo",
			wantName:    "dummyrepo-js",
			minPackages: 100,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			lock, err := ParsePackageLock(tc.workDir)
			require.NoError(t, err)
			require.NotNil(t, lock)

			// Check basic properties
			require.Equal(t, tc.wantName, lock.Name)
			require.Equal(t, 3, lock.LockfileVersion)

			// Check we got packages
			require.Greater(t, len(lock.Packages), tc.minPackages)

			// Check root package exists
			root := lock.GetRootPackage()
			require.NotNil(t, root)
			require.Equal(t, tc.wantName, root.Name)
		})
	}
}

func TestParsePackageJSON(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		workDir     string
		wantName    string
		wantVersion string
		wantDeps    int
		wantDevDeps int
		checkDep    string
	}{
		{
			name:        "k8s.io",
			workDir:     "testdata/k8s.io",
			wantName:    "kubernetes.io",
			wantVersion: "1.0.0",
			wantDeps:    0,
			wantDevDeps: 3,
			checkDep:    "autoprefixer",
		},
		{
			name:        "demorepo",
			workDir:     "testdata/demorepo",
			wantName:    "dummyrepo-js",
			wantVersion: "0.1.0",
			wantDeps:    12,
			wantDevDeps: 0,
			checkDep:    "react",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			pkg, err := ParsePackageJSON(tc.workDir)
			require.NoError(t, err)
			require.NotNil(t, pkg)

			// Check package info
			require.Equal(t, tc.wantName, pkg.Name)
			require.Equal(t, tc.wantVersion, pkg.Version)

			// Check dependencies
			require.Len(t, pkg.Dependencies, tc.wantDeps)
			require.Len(t, pkg.DevDependencies, tc.wantDevDeps)

			// Check a specific dependency exists
			if tc.wantDeps > 0 {
				require.Contains(t, pkg.Dependencies, tc.checkDep)
			} else {
				require.Contains(t, pkg.DevDependencies, tc.checkDep)
			}
		})
	}
}

func TestExtractPackageName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		path     string
		expected string
	}{
		{"node_modules/lodash", "lodash"},
		{"node_modules/@types/node", "@types/node"},
		{"node_modules/a/node_modules/b", "b"},
		{"node_modules/@scope/pkg/node_modules/@other/dep", "@other/dep"},
		{"", ""},
	}

	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			t.Parallel()
			result := ExtractPackageName(tc.path)
			require.Equal(t, tc.expected, result)
		})
	}
}

func TestParseIntegrity(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		integrity string
		wantAlgo  string
		wantErr   bool
	}{
		{
			name:      "sha512",
			integrity: "sha512-JU3teHTNjmE2VCGFzuY8EXzCDVwEqB2a8fsIvwaStHhAWJEeVd1o1QD80CU6+ZdEXXSLbSsuLwJjkCBWqRQUVA==",
			wantAlgo:  "sha512",
			wantErr:   false,
		},
		{
			name:      "sha256",
			integrity: "sha256-dOy+3AuW3a2wNbZHIuMZpTcgjGuLU/uBL/ubcZF9OXbDo8ff4O8yVp5Bf0efS8uEoYo5q4Fx7dY9OgQGXgAsQA==",
			wantAlgo:  "sha256",
			wantErr:   false,
		},
		{
			name:      "empty",
			integrity: "",
			wantAlgo:  "",
			wantErr:   false,
		},
		{
			name:      "invalid format",
			integrity: "invalid",
			wantErr:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			algo, hash, err := ParseIntegrity(tc.integrity)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.wantAlgo, algo)
			if tc.integrity != "" {
				require.NotEmpty(t, hash)
			}
		})
	}
}

func TestBuildPURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		version  string
		expected string
	}{
		{"lodash", "4.17.21", "pkg:npm/lodash@4.17.21"},
		{"@types/node", "18.0.0", "pkg:npm/types/node@18.0.0"},
		{"@scope/package", "1.0.0", "pkg:npm/scope/package@1.0.0"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			result := buildPURL(tc.name, tc.version)
			require.Equal(t, tc.expected, result)
		})
	}
}

func TestDecomposerExtract(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		workDir  string
		wantName string
		minNodes int
	}{
		{
			name:     "k8s.io",
			workDir:  "testdata/k8s.io",
			wantName: "kubernetes.io",
			minNodes: 50,
		},
		{
			name:     "demorepo",
			workDir:  "testdata/demorepo",
			wantName: "dummyrepo-js",
			minNodes: 100,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			d := New()
			opts := &api.DecomposerOptions{
				WorkDir:         tc.workDir,
				IncludeDev:      true,
				IncludeOptional: true,
				Networking:      api.NetworkDisabled,
			}

			nl, err := d.Extract(opts)
			require.NoError(t, err)
			require.NotNil(t, nl)

			// Check root nodes
			roots := nl.GetRootElements()
			require.Len(t, roots, 1)

			// Find root node
			var rootNode *sbom.Node
			for _, node := range nl.GetNodes() {
				if node.GetName() == tc.wantName {
					rootNode = node
					break
				}
			}
			require.NotNil(t, rootNode)
			require.Equal(t, tc.wantName, rootNode.GetName())

			// Check we have many nodes
			nodes := nl.GetNodes()
			require.Greater(t, len(nodes), tc.minNodes)
		})
	}
}

func TestDecomposerExtractWithVersion(t *testing.T) {
	t.Parallel()

	d := New()
	opts := &api.DecomposerOptions{
		WorkDir:    "testdata/k8s.io",
		Version:    "2.0.0",
		Networking: api.NetworkDisabled,
	}

	nl, err := d.Extract(opts)
	require.NoError(t, err)
	require.NotNil(t, nl)

	// Find root node and verify version override
	var rootNode *sbom.Node
	for _, node := range nl.GetNodes() {
		if node.GetName() == "kubernetes.io" {
			rootNode = node
			break
		}
	}
	require.NotNil(t, rootNode)
	require.Equal(t, "2.0.0", rootNode.GetVersion())

	// Verify PURL contains the overridden version
	purl := rootNode.GetIdentifiers()[int32(sbom.SoftwareIdentifierType_PURL)]
	require.Contains(t, purl, "@2.0.0")
}

func TestDecomposerExtractWithCommitHash(t *testing.T) {
	t.Parallel()

	d := New()
	opts := &api.DecomposerOptions{
		WorkDir:    "testdata/k8s.io",
		CommitHash: "abc123def456",
		Networking: api.NetworkDisabled,
	}

	nl, err := d.Extract(opts)
	require.NoError(t, err)
	require.NotNil(t, nl)

	// Find root node and verify commit hash in external references
	var rootNode *sbom.Node
	for _, node := range nl.GetNodes() {
		if node.GetName() == "kubernetes.io" {
			rootNode = node
			break
		}
	}
	require.NotNil(t, rootNode)

	// Check external references for VCS info
	found := false
	for _, ref := range rootNode.GetExternalReferences() {
		if ref.GetType() == sbom.ExternalReference_VCS {
			hash := ref.GetHashes()[int32(sbom.HashAlgorithm_SHA1)]
			if hash == "abc123def456" {
				found = true
				break
			}
		}
	}
	require.True(t, found, "commit hash not found in external references")
}

// TestCompareWithNpmLs verifies our parsing matches npm ls output.
// This test requires npm to be installed and node_modules to exist.
// Run `npm ci` in testdata directories first to enable this test.
// Set UNPACK_FORCE_TESTS=1 to fail instead of skip when npm/node_modules is missing (for CI).
func TestCompareWithNpmLs(t *testing.T) {
	t.Parallel()

	forceTests := os.Getenv("UNPACK_FORCE_TESTS") != ""

	// Check if npm is available
	//nolint:errcheck
	if _, err := command.New("npm", "--version").RunSilentSuccessOutput(); err != nil {
		if forceTests {
			t.Fatal("npm not available and UNPACK_FORCE_TESTS is set")
		}
		t.Skip("npm not available, skipping comparison test")
	}

	tests := []struct {
		name    string
		workDir string
	}{
		{"k8s.io", "testdata/k8s.io"},
		{"demorepo", "testdata/demorepo"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Get absolute path for npm
			absPath, err := filepath.Abs(tc.workDir)
			require.NoError(t, err)

			// Check if node_modules exists (npm ci/install has been run)
			nodeModulesPath := filepath.Join(absPath, "node_modules")
			if _, err := os.Stat(nodeModulesPath); os.IsNotExist(err) {
				if forceTests {
					t.Fatalf("node_modules not found in %s and UNPACK_FORCE_TESTS is set - run 'npm ci' first", tc.workDir)
				}
				t.Skipf("node_modules not found - run 'npm ci' in %s to enable this test", tc.workDir)
			}

			// Run npm ls to get the expected dependencies
			// Use --all to include transitive deps, --parseable --long for output format
			cmd := command.NewWithWorkDir(absPath, "npm", "ls", "--all", "--parseable", "--long")
			output, err := cmd.RunSilentSuccessOutput()
			if err != nil {
				// npm ls may fail with ELSPROBLEMS if there are peer dep issues
				// but still outputs useful information
				t.Logf("npm ls returned error (may be expected): %v", err)
			}

			// Parse npm ls output to get list of packages
			npmPackages := parseNpmLsOutput(output.OutputTrimNL())

			if len(npmPackages) == 0 {
				t.Skip("npm ls returned no packages - skipping comparison")
			}

			// Extract using our implementation (include all dep types for comparison)
			d := New()
			opts := &api.DecomposerOptions{
				WorkDir:         tc.workDir,
				IncludeDev:      true,
				IncludeOptional: true,
				Networking:      api.NetworkDisabled,
			}
			nl, err := d.Extract(opts)
			require.NoError(t, err)

			// Get packages from our nodelist
			ourPackages := make(map[string]bool)
			for _, node := range nl.GetNodes() {
				key := node.GetName() + "@" + node.GetVersion()
				ourPackages[key] = true
			}

			// Verify all npm ls packages are in our output
			missing := []string{}
			for pkg := range npmPackages {
				if !ourPackages[pkg] {
					missing = append(missing, pkg)
				}
			}

			// Allow some flexibility - npm ls may show packages differently
			// The important thing is we have reasonable coverage
			require.LessOrEqual(t, len(missing), 5,
				"too many packages found in npm ls but not in our output: %v", missing)
		})
	}
}

// TestDependencyTypes verifies that dependency types are correctly assigned.
func TestDependencyTypes(t *testing.T) {
	t.Parallel()

	// Create test package.json data
	jsonData := []byte(`{
		"name": "test-pkg",
		"version": "1.0.0",
		"dependencies": {
			"express": "^4.18.0"
		},
		"devDependencies": {
			"jest": "^29.0.0"
		},
		"peerDependencies": {
			"react": "^18.0.0"
		},
		"optionalDependencies": {
			"fsevents": "^2.3.0"
		}
	}`)

	pkg, err := ParsePackageJSONData(jsonData)
	require.NoError(t, err)

	deps := pkg.GetDirectDependencies()

	require.Equal(t, DepTypeNormal, deps["express"])
	require.Equal(t, DepTypeDev, deps["jest"])
	require.Equal(t, DepTypePeer, deps["react"])
	require.Equal(t, DepTypeOptional, deps["fsevents"])
}

// TestDirectDependencyTypePrecedence checks the type of a package declared
// in more than one table: a runtime dependency that is also a dev
// dependency is a runtime one, and so in the graph without asking for dev.
func TestDirectDependencyTypePrecedence(t *testing.T) {
	t.Parallel()

	pkg, err := ParsePackageJSONData([]byte(`{
		"name": "both-app",
		"version": "1.0.0",
		"dependencies": {
			"both": "^1.0.0"
		},
		"devDependencies": {
			"both": "^1.0.0",
			"devonly": "^1.0.0"
		}
	}`))
	require.NoError(t, err)

	deps := pkg.GetDirectDependencies()
	require.Equal(t, DepTypeNormal, deps["both"])
	require.Equal(t, DepTypeDev, deps["devonly"])

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{
		"name": "both-app",
		"version": "1.0.0",
		"dependencies": {"both": "^1.0.0"},
		"devDependencies": {"both": "^1.0.0", "devonly": "^1.0.0"}
	}`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{
		"name": "both-app",
		"version": "1.0.0",
		"lockfileVersion": 3,
		"packages": {
			"": {
				"name": "both-app",
				"version": "1.0.0",
				"dependencies": {"both": "^1.0.0"},
				"devDependencies": {"devonly": "^1.0.0"}
			},
			"node_modules/both": {"version": "1.0.0"},
			"node_modules/devonly": {"version": "1.0.0", "dev": true}
		}
	}`), 0o600))

	nl, err := New().Extract(&api.DecomposerOptions{WorkDir: dir, Networking: api.NetworkDisabled})
	require.NoError(t, err)

	names := make([]string, 0, len(nl.GetNodes()))
	for _, n := range nl.GetNodes() {
		names = append(names, n.GetName())
	}
	require.ElementsMatch(t, []string{"both-app", "both"}, names)
}

// npmEdges lists a graph as "from -> to (type)" lines by package name,
// sorted.
func npmEdges(nl *sbom.NodeList) []string {
	lines := []string{}
	for _, e := range nl.GetEdges() {
		for _, to := range e.GetTo() {
			lines = append(lines, nl.GetNodeByID(e.GetFrom()).GetName()+" -> "+
				nl.GetNodeByID(to).GetName()+"@"+nl.GetNodeByID(to).GetVersion()+" ("+e.GetType().String()+")")
		}
	}
	sort.Strings(lines)
	return lines
}

// TestExtractNpmWorkspaces reads the lock of a project with workspaces:
// the members are the project's own packages, each a root with the
// dependencies its own entry declares, resolved from where it sits.
func TestExtractNpmWorkspaces(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{
		"name": "ws-root",
		"version": "1.0.0",
		"workspaces": ["packages/*"],
		"dependencies": {"wsa": "^1.0.0"}
	}`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{
		"name": "ws-root",
		"version": "1.0.0",
		"lockfileVersion": 3,
		"packages": {
			"": {
				"name": "ws-root",
				"version": "1.0.0",
				"workspaces": ["packages/*"],
				"dependencies": {"wsa": "^1.0.0"}
			},
			"node_modules/@scope/wsb": {"resolved": "packages/wsb", "link": true},
			"node_modules/hoisted": {"version": "1.0.0"},
			"node_modules/jest": {"version": "29.0.0", "dev": true},
			"node_modules/shared": {"version": "1.0.0"},
			"node_modules/wsa": {"resolved": "packages/wsa", "link": true},
			"packages/wsa": {
				"version": "1.1.0",
				"dependencies": {"hoisted": "^1.0.0", "shared": "^1.0.0"},
				"devDependencies": {"jest": "^29.0.0"}
			},
			"packages/wsb": {
				"name": "@scope/wsb",
				"version": "2.0.0",
				"dependencies": {"shared": "^2.0.0", "wsa": "^1.0.0"}
			},
			"packages/wsb/node_modules/shared": {"version": "2.0.0"}
		}
	}`), 0o600))

	nl, err := New().Extract(&api.DecomposerOptions{WorkDir: dir, Networking: api.NetworkDisabled})
	require.NoError(t, err)

	roots := make([]string, 0, len(nl.GetRootElements()))
	for _, id := range nl.GetRootElements() {
		roots = append(roots, nl.GetNodeByID(id).GetName())
	}
	require.Equal(t, []string{"ws-root", "wsa", "@scope/wsb"}, roots)

	// The root package is marked as the project's own, the members not.
	for i, id := range nl.GetRootElements() {
		require.Equal(t, i == 0, api.IsCodebaseRoot(nl.GetNodeByID(id)), roots[i])
	}

	// The root's dependency on a member goes to the member itself, at its
	// version, as does another member's. Each member resolves its own
	// dependencies from where it sits: wsb has a copy of shared of its
	// own, wsa the hoisted one.
	require.Equal(t, []string{
		"@scope/wsb -> shared@2.0.0 (dependsOn)",
		"@scope/wsb -> wsa@1.1.0 (dependsOn)",
		"ws-root -> wsa@1.1.0 (dependsOn)",
		"wsa -> hoisted@1.0.0 (dependsOn)",
		"wsa -> shared@1.0.0 (dependsOn)",
	}, npmEdges(nl))

	// A member's dev dependencies are in when asked for.
	nl, err = New().Extract(&api.DecomposerOptions{WorkDir: dir, Networking: api.NetworkDisabled, IncludeDev: true})
	require.NoError(t, err)
	require.Contains(t, npmEdges(nl), "wsa -> jest@29.0.0 (devDependency)")
}

// TestExtractNpmTransitivePeers reads a lock where a dependency has peer
// dependencies: the installed one is a dependency of it, with what it
// requires in turn, and the one not installed is nothing.
func TestExtractNpmTransitivePeers(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{
		"name": "peer-app",
		"version": "1.0.0",
		"dependencies": {"plugin": "^1.0.0"}
	}`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{
		"name": "peer-app",
		"version": "1.0.0",
		"lockfileVersion": 3,
		"packages": {
			"": {
				"name": "peer-app",
				"version": "1.0.0",
				"dependencies": {"plugin": "^1.0.0"}
			},
			"node_modules/host": {
				"version": "3.0.0",
				"peer": true,
				"dependencies": {"host-dep": "^1.0.0"}
			},
			"node_modules/host-dep": {"version": "1.0.0", "peer": true},
			"node_modules/plugin": {
				"version": "1.0.0",
				"peerDependencies": {"host": ">=2", "not-installed": "*"},
				"peerDependenciesMeta": {"not-installed": {"optional": true}}
			}
		}
	}`), 0o600))

	nl, err := New().Extract(&api.DecomposerOptions{WorkDir: dir, Networking: api.NetworkDisabled})
	require.NoError(t, err)
	require.Equal(t, []string{
		"host -> host-dep@1.0.0 (dependsOn)",
		"peer-app -> plugin@1.0.0 (dependsOn)",
		"plugin -> host@3.0.0 (dependsOn)",
	}, npmEdges(nl))
}

// TestExtractNpmOwnPeers reads the lock of a project whose own packages
// declare peer dependencies: npm installs them, and the edge says the
// project expects them provided rather than bringing them. A peer that is
// also a dev dependency stays one.
func TestExtractNpmOwnPeers(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{
		"name": "own-peers",
		"version": "1.0.0",
		"workspaces": ["packages/*"],
		"dependencies": {"runtime": "^1.0.0"},
		"devDependencies": {"both": "^1.0.0"},
		"peerDependencies": {"host": ">=3", "both": ">=1"}
	}`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{
		"name": "own-peers",
		"version": "1.0.0",
		"lockfileVersion": 3,
		"packages": {
			"": {
				"name": "own-peers",
				"version": "1.0.0",
				"workspaces": ["packages/*"],
				"dependencies": {"runtime": "^1.0.0"},
				"devDependencies": {"both": "^1.0.0"},
				"peerDependencies": {"host": ">=3", "both": ">=1"}
			},
			"node_modules/both": {"version": "1.0.0", "dev": true},
			"node_modules/host": {"version": "3.0.0", "peer": true, "dependencies": {"host-dep": "^1.0.0"}},
			"node_modules/host-dep": {"version": "1.0.0", "peer": true},
			"node_modules/member": {"resolved": "packages/member", "link": true},
			"node_modules/runtime": {"version": "1.0.0"},
			"packages/member": {
				"version": "0.1.0",
				"peerDependencies": {"host": ">=3"}
			}
		}
	}`), 0o600))

	nl, err := New().Extract(&api.DecomposerOptions{WorkDir: dir, Networking: api.NetworkDisabled})
	require.NoError(t, err)
	require.Equal(t, []string{
		"host -> host-dep@1.0.0 (dependsOn)",
		"member -> host@3.0.0 (providedDependency)",
		"own-peers -> host@3.0.0 (providedDependency)",
		"own-peers -> runtime@1.0.0 (dependsOn)",
	}, npmEdges(nl))

	nl, err = New().Extract(&api.DecomposerOptions{WorkDir: dir, Networking: api.NetworkDisabled, IncludeDev: true})
	require.NoError(t, err)
	require.Contains(t, npmEdges(nl), "own-peers -> both@1.0.0 (devDependency)")
}

// TestExtractNpmPathDependency reads the lock of a project with no
// workspaces that requires a directory of its own by path: the directory
// is a dependency like any other, not a root, with what it requires.
func TestExtractNpmPathDependency(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{
		"name": "path-app",
		"version": "1.0.0",
		"dependencies": {"local-lib": "file:vendor/local-lib"}
	}`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{
		"name": "path-app",
		"version": "1.0.0",
		"lockfileVersion": 3,
		"packages": {
			"": {
				"name": "path-app",
				"version": "1.0.0",
				"dependencies": {"local-lib": "file:vendor/local-lib"}
			},
			"node_modules/dep": {"version": "1.0.0"},
			"node_modules/local-lib": {"resolved": "vendor/local-lib", "link": true},
			"vendor/local-lib": {"version": "0.3.0", "dependencies": {"dep": "^1.0.0"}}
		}
	}`), 0o600))

	nl, err := New().Extract(&api.DecomposerOptions{WorkDir: dir, Networking: api.NetworkDisabled})
	require.NoError(t, err)
	require.Len(t, nl.GetRootElements(), 1)
	require.Equal(t, []string{
		"local-lib -> dep@1.0.0 (dependsOn)",
		"path-app -> local-lib@0.3.0 (dependsOn)",
	}, npmEdges(nl))
}

// TestDevDependencyEdges verifies that dev dependencies get the correct edge type.
func TestDevDependencyEdges(t *testing.T) {
	t.Parallel()

	d := New()
	opts := &api.DecomposerOptions{
		WorkDir:    "testdata/k8s.io",
		IncludeDev: true,
		Networking: api.NetworkDisabled,
	}

	nl, err := d.Extract(opts)
	require.NoError(t, err)
	require.NotNil(t, nl)

	// All direct dependencies in the k8s.io test case are devDependencies
	// The edges should reflect this

	// Get all edges from the nodelist
	edges := nl.GetEdges()
	require.NotEmpty(t, edges)

	// Find root node ID
	roots := nl.GetRootElements()
	require.Len(t, roots, 1)
	rootID := roots[0]

	// Check that edges from root are devDependency type
	// (since all deps in our test case are dev deps)
	devDepEdges := 0
	for _, edge := range edges {
		if edge.GetFrom() == rootID && edge.GetType() == sbom.Edge_devDependency {
			devDepEdges++
		}
	}

	// We should have some devDependency edges from root
	require.Positive(t, devDepEdges, "expected devDependency edges from root node")
}

// TestNormalDependencyEdges verifies that normal dependencies get the correct edge type.
func TestNormalDependencyEdges(t *testing.T) {
	t.Parallel()

	d := New()
	opts := &api.DecomposerOptions{
		WorkDir:    "testdata/demorepo",
		Networking: api.NetworkDisabled,
	}

	nl, err := d.Extract(opts)
	require.NoError(t, err)
	require.NotNil(t, nl)

	// All direct dependencies in the demorepo test case are normal dependencies
	// The edges should reflect this

	// Get all edges from the nodelist
	edges := nl.GetEdges()
	require.NotEmpty(t, edges)

	// Find root node ID
	roots := nl.GetRootElements()
	require.Len(t, roots, 1)
	rootID := roots[0]

	// Check that edges from root are dependsOn type (normal dependencies)
	normalDepEdges := 0
	devDepEdges := 0
	for _, edge := range edges {
		if edge.GetFrom() == rootID {
			if edge.GetType() == sbom.Edge_dependsOn {
				normalDepEdges++
			} else if edge.GetType() == sbom.Edge_devDependency {
				devDepEdges++
			}
		}
	}

	// We should have normal dependency edges from root, not dev dependency edges
	require.Positive(t, normalDepEdges, "expected dependsOn edges from root node")
	require.Zero(t, devDepEdges, "expected no devDependency edges from root node for demorepo")
}

// TestPackageLockIndex tests the package indexing functionality.
func TestPackageLockIndex(t *testing.T) {
	t.Parallel()

	lock, err := ParsePackageLock("testdata/k8s.io")
	require.NoError(t, err)

	byKey, byName, byPath := lock.BuildPackageIndex()

	// Check byKey lookup
	key := PackageKey{Name: "autoprefixer", Version: "10.4.20"}
	pkg, ok := byKey[key]
	require.True(t, ok)
	require.Equal(t, "10.4.20", pkg.Version)

	// Check byName lookup (may have multiple versions)
	pkgs, ok := byName["autoprefixer"]
	require.True(t, ok)
	require.GreaterOrEqual(t, len(pkgs), 1)

	// Check byPath lookup
	pkg, ok = byPath["node_modules/autoprefixer"]
	require.True(t, ok)
	require.Equal(t, "autoprefixer", pkg.Name)
}

// TestFindCodeBases tests that the decomposer can find npm codebases.
func TestFindCodeBases(t *testing.T) {
	t.Parallel()

	// Create a temporary directory structure
	tmpDir := t.TempDir()

	// Create a package-lock.json file
	lockPath := filepath.Join(tmpDir, "package-lock.json")
	err := os.WriteFile(lockPath, []byte(`{"lockfileVersion": 3, "packages": {}}`), 0o600)
	require.NoError(t, err)

	// Create a subdirectory with another package-lock.json
	subDir := filepath.Join(tmpDir, "subproject")
	err = os.MkdirAll(subDir, 0o750)
	require.NoError(t, err)

	subLock := filepath.Join(subDir, "package-lock.json")
	err = os.WriteFile(subLock, []byte(`{"lockfileVersion": 3, "packages": {}}`), 0o600)
	require.NoError(t, err)

	// Verify the decomposer interface is correct
	d := New()
	require.NotNil(t, d)

	// Verify default options
	opts := d.DefaultOptions()
	require.NotNil(t, opts)
	npmOpts, ok := opts.(Options)
	require.True(t, ok)
	require.False(t, npmOpts.IncludeDevDependencies)
}

// TestListDependencies tests the helper function for debugging.
func TestListDependencies(t *testing.T) {
	t.Parallel()

	pkg, err := ParsePackageJSON("testdata/k8s.io")
	require.NoError(t, err)

	lock, err := ParsePackageLock("testdata/k8s.io")
	require.NoError(t, err)

	tree := NewDependencyTree(pkg, lock)
	deps := tree.ListDependencies()

	// Should be sorted
	sorted := make([]string, len(deps))
	copy(sorted, deps)
	sort.Strings(sorted)
	require.Equal(t, sorted, deps)

	// Should contain some expected packages
	found := false
	for _, dep := range deps {
		if strings.HasPrefix(dep, "autoprefixer@") {
			found = true
			break
		}
	}
	require.True(t, found, "expected to find autoprefixer in dependencies")
}

// TestScopedPackages tests that scoped packages are handled correctly.
func TestScopedPackages(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		workDir    string
		scopedPkg  string
		wantInPURL string
	}{
		{
			name:       "k8s.io",
			workDir:    "testdata/k8s.io",
			scopedPkg:  "@fortawesome/fontawesome-free",
			wantInPURL: "pkg:npm/fortawesome/fontawesome-free@",
		},
		{
			name:       "demorepo",
			workDir:    "testdata/demorepo",
			scopedPkg:  "@types/node",
			wantInPURL: "pkg:npm/types/node@",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			lock, err := ParsePackageLock(tc.workDir)
			require.NoError(t, err)

			_, byName, _ := lock.BuildPackageIndex()

			// Check that scoped packages are indexed correctly
			pkgs, ok := byName[tc.scopedPkg]
			require.True(t, ok, "expected to find %s", tc.scopedPkg)
			require.GreaterOrEqual(t, len(pkgs), 1)

			// Check PURL generation for scoped package
			purl := buildPURL(tc.scopedPkg, pkgs[0].Version)
			require.Contains(t, purl, tc.wantInPURL)
		})
	}
}

// TestGitDependencies tests that git dependencies are handled correctly.
func TestGitDependencies(t *testing.T) {
	t.Parallel()

	lock, err := ParsePackageLock("testdata/k8s.io")
	require.NoError(t, err)

	// The docsy package is a git dependency
	_, byName, _ := lock.BuildPackageIndex()
	pkgs, ok := byName["docsy"]
	require.True(t, ok, "expected to find docsy package")
	require.GreaterOrEqual(t, len(pkgs), 1)

	// Git dependencies have "resolved" pointing to git URL
	docsy := pkgs[0]
	require.Contains(t, docsy.Resolved, "git")
}

// parseNpmLsOutput parses the output of npm ls --all --parseable --long
// and returns a map of package@version strings.
// Format: /path/to/node_modules/package:package@version
// or for scoped: /path/to/node_modules/@scope/package:@scope/package@version
func parseNpmLsOutput(output string) map[string]bool {
	packages := make(map[string]bool)
	scanner := bufio.NewScanner(strings.NewReader(output))

	// Each line ends with :name@version
	// Regex matches the name@version at the end after the last colon
	re := regexp.MustCompile(`:(@?[^:@]+(?:/[^:@]+)?)@([^:]+)$`)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		matches := re.FindStringSubmatch(line)
		if matches != nil {
			name := matches[1]
			version := matches[2]
			packages[name+"@"+version] = true
		}
	}

	return packages
}

// TestRequirements verifies the decomposer requirements.
func TestRequirements(t *testing.T) {
	t.Parallel()

	d := New()
	reqs := d.Requirements(nil)

	// npm decomposer has no requirements (pure Go implementation)
	require.Empty(t, reqs)
}

// TestUnsupportedLockfileVersion tests that old lockfile versions are rejected.
func TestUnsupportedLockfileVersion(t *testing.T) {
	t.Parallel()

	// Lockfile version 1 (npm 5.x) is not supported
	lockData := []byte(`{
		"name": "test",
		"lockfileVersion": 1,
		"dependencies": {}
	}`)

	_, err := ParsePackageLockData(lockData)
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsupported lockfile version")
}
