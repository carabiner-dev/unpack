// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package artifact

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // SPDX 2 requires SHA-1 of every file
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/protobom/protobom/pkg/sbom"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	api "github.com/carabiner-dev/unpack/api/v1"
	"github.com/carabiner-dev/unpack/artifact/gobinary"
	"github.com/carabiner-dev/unpack/artifact/internal/exetest"
	"github.com/carabiner-dev/unpack/artifact/rustbinary"
	"github.com/carabiner-dev/unpack/internal/testbin"
)

// fakeDecomposer claims files whose contents start with its magic and
// renders each as one package node named after the rest of the content.
type fakeDecomposer struct {
	name     string
	magic    string
	subjects []string
	failOn   string // path whose extraction fails
	rejects  string // path Matches accepts but ExtractArtifact disowns

	// carried keeps, by path, what the context carried under contextKey
	// when the path was extracted.
	carried sync.Map
}

type contextKey struct{}

var (
	_ Decomposer          = (*fakeDecomposer)(nil)
	_ api.SubjectDefaults = (*fakeDecomposer)(nil)
)

func (f *fakeDecomposer) Name() string                                          { return f.name }
func (f *fakeDecomposer) DefaultSubjects() []string                             { return f.subjects }
func (f *fakeDecomposer) DefaultOptions() any                                   { return nil }
func (f *fakeDecomposer) Requirements(*api.DecomposerOptions) []api.Requirement { return nil }
func (f *fakeDecomposer) Extract(*api.DecomposerOptions) (*sbom.NodeList, error) {
	return nil, errors.New("not used")
}

func (f *fakeDecomposer) Matches(_ fs.FileInfo, header []byte) bool {
	return bytes.HasPrefix(header, []byte(f.magic))
}

func (f *fakeDecomposer) ExtractArtifact(ra io.ReaderAt, path string, opts *api.DecomposerOptions) (*sbom.NodeList, error) {
	return f.ExtractArtifactWithContext(context.Background(), ra, path, opts)
}

func (f *fakeDecomposer) ExtractArtifactWithContext(
	ctx context.Context, ra io.ReaderAt, path string, _ *api.DecomposerOptions,
) (*sbom.NodeList, error) {
	f.carried.Store(path, ctx.Value(contextKey{}))
	if path == f.failOn {
		return nil, errors.New("boom")
	}
	if path == f.rejects {
		return nil, nil
	}
	data, err := io.ReadAll(io.NewSectionReader(ra, 0, 1<<20))
	if err != nil {
		return nil, err
	}
	nl := sbom.NewNodeList()
	nl.AddRootNode(&sbom.Node{
		Id:   uuid.NewString(),
		Type: sbom.Node_PACKAGE,
		Name: string(bytes.TrimPrefix(data, []byte(f.magic))),
	})
	return nl, nil
}

// plainDecomposer satisfies api.Decomposer only.
type plainDecomposer struct{}

func (plainDecomposer) DefaultOptions() any                                   { return nil }
func (plainDecomposer) Requirements(*api.DecomposerOptions) []api.Requirement { return nil }
func (plainDecomposer) Extract(*api.DecomposerOptions) (*sbom.NodeList, error) {
	return nil, nil
}

// noReaderAtFS hides io.ReaderAt from the files it opens, to exercise the
// in-memory fallback.
type noReaderAtFS struct{ fs.FS }

type sequentialFile struct{ fs.File }

func (n noReaderAtFS) Open(name string) (fs.File, error) {
	f, err := n.FS.Open(name)
	if err != nil {
		return nil, err
	}
	return sequentialFile{f}, nil
}

func (n noReaderAtFS) ReadDir(name string) ([]fs.DirEntry, error) {
	return fs.ReadDir(n.FS, name)
}

func testFS() fstest.MapFS {
	return fstest.MapFS{
		"bin/tool":      {Data: []byte("GOBIN example.com/tool"), Mode: 0o755},
		"bin/other":     {Data: []byte("ELF something else"), Mode: 0o755},
		"lib/plugin.so": {Data: []byte("GOBIN example.com/plugin"), Mode: 0o644},
		"etc/config":    {Data: []byte("key=value")},
		"empty":         {Data: []byte{}},
		"link":          {Data: []byte("bin/tool"), Mode: fs.ModeSymlink},
	}
}

// emptyUnpacker returns an unpacker with the default options and none of the
// built-in decomposers, so tests control exactly what runs.
func emptyUnpacker() *Unpacker {
	return &Unpacker{Options: DefaultOptions, decomposers: map[string]Decomposer{}}
}

func newTestUnpacker(decomposers ...Decomposer) *Unpacker {
	u := emptyUnpacker()
	for _, d := range decomposers {
		u.RegisterDecomposer(d)
	}
	return u
}

func sha256Hex(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

// TestExtractHashes checks the hashes an artifact's file node carries: the
// default set, the set the options name, and the refusal of an algorithm a
// node cannot record.
func TestExtractHashes(t *testing.T) {
	t.Parallel()
	data := []byte("GOBIN example.com/tool")
	sum1 := sha1.Sum(data) //nolint:gosec // SPDX 2 requires SHA-1 of every file
	sum256 := sha256.Sum256(data)
	sum512 := sha512.Sum512(data)
	want := map[sbom.HashAlgorithm]string{
		sbom.HashAlgorithm_SHA1:   hex.EncodeToString(sum1[:]),
		sbom.HashAlgorithm_SHA256: hex.EncodeToString(sum256[:]),
		sbom.HashAlgorithm_SHA512: hex.EncodeToString(sum512[:]),
	}

	for _, tc := range []struct {
		name       string
		algorithms []intoto.HashAlgorithm
		expect     []sbom.HashAlgorithm
		mustErr    bool
	}{
		{
			name:       "defaults",
			algorithms: DefaultOptions.Algorithms,
			expect:     []sbom.HashAlgorithm{sbom.HashAlgorithm_SHA1, sbom.HashAlgorithm_SHA256, sbom.HashAlgorithm_SHA512},
		},
		{
			name:   "empty-means-defaults",
			expect: []sbom.HashAlgorithm{sbom.HashAlgorithm_SHA1, sbom.HashAlgorithm_SHA256, sbom.HashAlgorithm_SHA512},
		},
		{
			name:       "without-sha1",
			algorithms: []intoto.HashAlgorithm{intoto.AlgorithmSHA256, intoto.AlgorithmSHA512},
			expect:     []sbom.HashAlgorithm{sbom.HashAlgorithm_SHA256, sbom.HashAlgorithm_SHA512},
		},
		{
			name:       "unsupported",
			algorithms: []intoto.HashAlgorithm{intoto.AlgorithmSHA256, intoto.AlgorithmGitBlob},
			mustErr:    true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			u := newTestUnpacker(&fakeDecomposer{name: "fake", magic: "GOBIN "})
			u.Options.Algorithms = tc.algorithms

			lists, err := u.Extract(t.Context(), &Filesystem{FS: testFS(), Only: []string{"bin/tool"}})
			if tc.mustErr {
				require.Error(t, err)
				require.Empty(t, lists)
				return
			}
			require.NoError(t, err)
			require.Len(t, lists, 1)

			hashes := lists[0].GetNodeByID(lists[0].GetRootElements()[0]).GetHashes()
			require.Len(t, hashes, len(tc.expect))
			for _, algo := range tc.expect {
				assert.Equal(t, want[algo], hashes[int32(algo)], algo.String())
			}
		})
	}
}

func TestExtractFilesystem(t *testing.T) {
	t.Parallel()
	u := newTestUnpacker(&fakeDecomposer{name: "fake", magic: "GOBIN "})

	lists, err := u.Extract(t.Context(), &Filesystem{FS: testFS()})
	require.NoError(t, err)
	require.Len(t, lists, 2, "two files carry the magic")

	// Results come in path order.
	first := lists[0].GetNodeByID(lists[0].GetRootElements()[0])
	require.NotNil(t, first)
	assert.Equal(t, "bin/tool", first.GetName())
	assert.Equal(t, "bin/tool", first.GetFileName())
	assert.Equal(t, sbom.Node_FILE, first.GetType())
	assert.Equal(t, sha256Hex("GOBIN example.com/tool"), first.GetHashes()[int32(sbom.HashAlgorithm_SHA256)])

	second := lists[1].GetNodeByID(lists[1].GetRootElements()[0])
	require.NotNil(t, second)
	assert.Equal(t, "lib/plugin.so", second.GetName())

	// The decomposer's graph hangs off the file node as generatedFrom.
	edges := lists[0].GetEdges()
	require.Len(t, edges, 1)
	assert.Equal(t, first.GetId(), edges[0].GetFrom())
	assert.Equal(t, sbom.Edge_generatedFrom, edges[0].GetType())
	require.Len(t, edges[0].GetTo(), 1)
	pkg := lists[0].GetNodeByID(edges[0].GetTo()[0])
	require.NotNil(t, pkg)
	assert.Equal(t, "example.com/tool", pkg.GetName())
	assert.Equal(t, sbom.Node_PACKAGE, pkg.GetType())
}

// The context an extraction is called with reaches the decomposers that
// take one.
func TestExtractPassesContext(t *testing.T) {
	t.Parallel()
	fake := &fakeDecomposer{name: "fake", magic: "GOBIN "}
	u := newTestUnpacker(fake)

	ctx := context.WithValue(t.Context(), contextKey{}, "carried")
	_, err := u.Extract(ctx, &Filesystem{FS: testFS()})
	require.NoError(t, err)

	carried, ok := fake.carried.Load("bin/tool")
	require.True(t, ok)
	require.Equal(t, "carried", carried)
}

func TestExtractRestrictedPaths(t *testing.T) {
	t.Parallel()
	u := newTestUnpacker(&fakeDecomposer{name: "fake", magic: "GOBIN "})

	lists, err := u.Extract(t.Context(), &Filesystem{FS: testFS(), Only: []string{"lib/plugin.so", "etc/config"}})
	require.NoError(t, err)
	require.Len(t, lists, 1)
	root := lists[0].GetNodeByID(lists[0].GetRootElements()[0])
	assert.Equal(t, "lib/plugin.so", root.GetName())
}

func TestExtractFileSubject(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "tool")
	require.NoError(t, os.WriteFile(path, []byte("GOBIN example.com/ondisk"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "sibling"), []byte("GOBIN example.com/sibling"), 0o600))

	u := newTestUnpacker(&fakeDecomposer{name: "fake", magic: "GOBIN "})
	lists, err := u.Extract(t.Context(), &File{Path: path})
	require.NoError(t, err)
	require.Len(t, lists, 1, "only the named file is probed, not its siblings")
	root := lists[0].GetNodeByID(lists[0].GetRootElements()[0])
	assert.Equal(t, "tool", root.GetName())
	assert.Equal(t, sha256Hex("GOBIN example.com/ondisk"), root.GetHashes()[int32(sbom.HashAlgorithm_SHA256)])
}

func TestExtractReaderAtFallback(t *testing.T) {
	t.Parallel()
	u := newTestUnpacker(&fakeDecomposer{name: "fake", magic: "GOBIN "})

	lists, err := u.Extract(t.Context(), &Filesystem{FS: noReaderAtFS{testFS()}})
	require.NoError(t, err)
	require.Len(t, lists, 2)
	root := lists[0].GetNodeByID(lists[0].GetRootElements()[0])
	// The whole file, header included, is what gets hashed and decomposed.
	assert.Equal(t, sha256Hex("GOBIN example.com/tool"), root.GetHashes()[int32(sbom.HashAlgorithm_SHA256)])
	pkg := lists[0].GetNodeByID(lists[0].GetEdges()[0].GetTo()[0])
	assert.Equal(t, "example.com/tool", pkg.GetName())
}

func TestExtractErrorsAreJoined(t *testing.T) {
	t.Parallel()
	u := newTestUnpacker(&fakeDecomposer{name: "fake", magic: "GOBIN ", failOn: "bin/tool"})

	lists, err := u.Extract(t.Context(), &Filesystem{FS: testFS()})
	require.Error(t, err)
	require.ErrorContains(t, err, `decomposer "fake" on "bin/tool"`)
	require.Len(t, lists, 1, "the other artifact is still returned")
	root := lists[0].GetNodeByID(lists[0].GetRootElements()[0])
	assert.Equal(t, "lib/plugin.so", root.GetName())
}

func TestExtractDisownedFile(t *testing.T) {
	t.Parallel()
	u := newTestUnpacker(&fakeDecomposer{name: "fake", magic: "GOBIN ", rejects: "bin/tool"})

	lists, err := u.Extract(t.Context(), &Filesystem{FS: testFS()})
	require.NoError(t, err)
	require.Len(t, lists, 1)
}

func TestExtractSwitches(t *testing.T) {
	t.Parallel()

	t.Run("master switch off", func(t *testing.T) {
		t.Parallel()
		u := newTestUnpacker(&fakeDecomposer{name: "fake", magic: "GOBIN "})
		u.Options.Enabled = false
		u.Options.Decomposers = map[string]bool{"fake": true}
		lists, err := u.Extract(t.Context(), &Filesystem{FS: testFS()})
		require.NoError(t, err)
		assert.Empty(t, lists)
	})

	t.Run("decomposer off", func(t *testing.T) {
		t.Parallel()
		u := newTestUnpacker(
			&fakeDecomposer{name: "fake", magic: "GOBIN "},
			&fakeDecomposer{name: "elf", magic: "ELF "},
		)
		u.Options.Decomposers = map[string]bool{"fake": false}
		lists, err := u.Extract(t.Context(), &Filesystem{FS: testFS()})
		require.NoError(t, err)
		require.Len(t, lists, 1)
		root := lists[0].GetNodeByID(lists[0].GetRootElements()[0])
		assert.Equal(t, "bin/other", root.GetName())
	})

	t.Run("no decomposers", func(t *testing.T) {
		t.Parallel()
		u := emptyUnpacker()
		lists, err := u.Extract(t.Context(), &Filesystem{FS: testFS()})
		require.NoError(t, err)
		assert.Empty(t, lists)
	})
}

func TestSkip(t *testing.T) {
	t.Parallel()
	fsys := fstest.MapFS{
		"app/tool":            {Data: []byte("GOBIN example.com/app")},
		"app/vendor/helper":   {Data: []byte("GOBIN example.com/helper")},
		"opt/svc/bin/svc":     {Data: []byte("GOBIN example.com/svc")},
		"usr/bin/systool":     {Data: []byte("GOBIN example.com/systool")},
		"usr/lib/x/plugin":    {Data: []byte("GOBIN example.com/plugin")},
		"usr/local/bin/local": {Data: []byte("GOBIN example.com/local")},
		"bin/sh":              {Data: []byte("GOBIN example.com/sh")},
		"lib.so":              {Data: []byte("GOBIN example.com/lib.so")},
	}
	fake := &fakeDecomposer{name: "fake", magic: "GOBIN "}

	found := func(t *testing.T, opts Options, subject api.DecomposableSubject) []string {
		t.Helper()
		u := newTestUnpacker(fake)
		u.Options = opts
		u.Options.Enabled = true
		lists, err := u.Extract(t.Context(), subject)
		require.NoError(t, err)
		names := make([]string, 0, len(lists))
		for _, nl := range lists {
			names = append(names, nl.GetNodeByID(nl.GetRootElements()[0]).GetName())
		}
		return names
	}
	all := &Filesystem{FS: fsys}

	t.Run("nothing skipped", func(t *testing.T) {
		t.Parallel()
		assert.Len(t, found(t, Options{}, all), 8)
	})

	t.Run("anchored directories prune", func(t *testing.T) {
		t.Parallel()
		got := found(t, Options{Skip: []string{"/usr/bin/", "/usr/lib/", "/bin/"}}, all)
		assert.ElementsMatch(t, []string{"app/tool", "app/vendor/helper", "opt/svc/bin/svc", "usr/local/bin/local", "lib.so"}, got)
	})

	t.Run("unanchored directory matches at any depth", func(t *testing.T) {
		t.Parallel()
		got := found(t, Options{Skip: []string{"bin/"}}, all)
		assert.ElementsMatch(t, []string{"app/tool", "app/vendor/helper", "usr/lib/x/plugin", "lib.so"}, got)
	})

	t.Run("file globs and negation", func(t *testing.T) {
		t.Parallel()
		// As in git, a negation cannot re-include what a pruned parent
		// hides, so the exclusion targets the siblings, not the parent.
		got := found(t, Options{Skip: []string{"*.so", "/usr/*", "!/usr/local"}}, all)
		assert.ElementsMatch(t, []string{"app/tool", "app/vendor/helper", "opt/svc/bin/svc", "usr/local/bin/local", "bin/sh"}, got)
	})

	t.Run("blank patterns are ignored", func(t *testing.T) {
		t.Parallel()
		assert.Len(t, found(t, Options{Skip: []string{"", "  "}}, all), 8)
	})

	t.Run("system defaults", func(t *testing.T) {
		t.Parallel()
		got := found(t, Options{Skip: DefaultSystemSkips}, all)
		assert.ElementsMatch(t, []string{"app/tool", "app/vendor/helper", "opt/svc/bin/svc", "usr/local/bin/local", "lib.so"}, got)
	})

	t.Run("system defaults keep where applications are put", func(t *testing.T) {
		t.Parallel()
		paths := []string{
			"usr/src/app/server", "usr/share/product/bin/run", "usr/libexec/plugins/plugin",
			"var/task/handler", "var/lib/product/tool",
		}
		apps := fstest.MapFS{
			"usr/sbin/daemon": {Data: []byte("GOBIN example.com/daemon")},
			"etc/tool":        {Data: []byte("GOBIN example.com/etc")},
		}
		for _, p := range paths {
			apps[p] = &fstest.MapFile{Data: []byte("GOBIN example.com/app")}
		}
		got := found(t, Options{Skip: DefaultSystemSkips}, &Filesystem{FS: apps})
		assert.ElementsMatch(t, paths, got)
	})

	t.Run("system defaults on a windows image", func(t *testing.T) {
		t.Parallel()
		paths := []string{"Files/pause.exe", "Files/Program Files/app/app.exe", "Files/app/tool.exe"}
		windows := fstest.MapFS{
			"Files/Windows/System32/cmd.exe":           {Data: []byte("GOBIN example.com/cmd")},
			"Files/Windows/SysWOW64/cmd.exe":           {Data: []byte("GOBIN example.com/cmd")},
			"UtilityVM/Files/Windows/System32/cmd.exe": {Data: []byte("GOBIN example.com/cmd")},
			"UtilityVM/Files/EFI/boot.efi":             {Data: []byte("GOBIN example.com/efi")},
		}
		for _, p := range paths {
			windows[p] = &fstest.MapFile{Data: []byte("GOBIN example.com/app")}
		}
		got := found(t, Options{Skip: DefaultSystemSkips}, &Filesystem{FS: windows})
		assert.ElementsMatch(t, paths, got)
	})

	t.Run("explicit paths are probed regardless", func(t *testing.T) {
		t.Parallel()
		got := found(t, Options{Skip: []string{"/usr/"}}, &Filesystem{FS: fsys, Only: []string{"usr/bin/systool"}})
		assert.Equal(t, []string{"usr/bin/systool"}, got)
	})
}

func TestDefaultsFor(t *testing.T) {
	t.Parallel()
	u := newTestUnpacker(
		&fakeDecomposer{name: "images-only", subjects: []string{"image", "system"}},
		&fakeDecomposer{name: "nowhere", subjects: nil},
	)
	// A decomposer without the trait runs everywhere.
	u.decomposers["untraited"] = &untraited{}

	opts := u.DefaultsFor("image")
	assert.True(t, opts.Enabled)
	assert.Equal(t, map[string]bool{"images-only": true, "nowhere": false, "untraited": true}, opts.Decomposers)

	opts = u.DefaultsFor("codebase")
	assert.Equal(t, map[string]bool{"images-only": false, "nowhere": false, "untraited": true}, opts.Decomposers)

	// Whole-system parents get the system skip list, a copy of it; the
	// rest skip nothing.
	assert.Equal(t, DefaultSystemSkips, u.DefaultsFor("image").Skip)
	assert.Equal(t, DefaultSystemSkips, u.DefaultsFor("system").Skip)
	assert.Nil(t, u.DefaultsFor("codebase").Skip)
	assert.Nil(t, u.DefaultsFor("").Skip)
	skips := u.DefaultsFor("image").Skip
	skips[0] = "changed"
	assert.NotEqual(t, "changed", DefaultSystemSkips[0])

	// DefaultsFor does not touch the unpacker's own options.
	assert.Nil(t, u.Options.Decomposers)
}

// untraited is an artifact decomposer with no SubjectDefaults.
type untraited struct{ plainDecomposer }

func (*untraited) Name() string                     { return "untraited" }
func (*untraited) Matches(fs.FileInfo, []byte) bool { return false }
func (*untraited) ExtractArtifact(io.ReaderAt, string, *api.DecomposerOptions) (*sbom.NodeList, error) {
	return nil, nil
}

func TestNewUnpacker(t *testing.T) {
	t.Parallel()
	u := NewUnpacker()
	assert.Equal(t, DefaultOptions, u.Options)

	// The built-in decomposers are registered under their names.
	for _, name := range []string{gobinary.Name, rustbinary.Name} {
		require.Contains(t, u.decomposers, name)
		assert.Equal(t, name, u.decomposers[name].Name())

		// And their defaults are read by DefaultsFor.
		assert.True(t, u.DefaultsFor("image").Decomposers[name])
		assert.False(t, u.DefaultsFor("codebase").Decomposers[name])
	}
}

// TestExtractGoBinary runs the default unpacker end to end on a real Go
// executable built for the purpose.
func TestExtractGoBinary(t *testing.T) {
	t.Parallel()
	exe, _ := testbin.Build(t)

	u := NewUnpacker()
	u.Options.Networking = api.NetworkDisabled
	lists, err := u.Extract(t.Context(), &File{Path: exe})
	require.NoError(t, err)
	require.Len(t, lists, 1)

	nl := lists[0]
	roots := nl.GetRootElements()
	require.Len(t, roots, 1)
	file := nl.GetNodeByID(roots[0])
	assert.Equal(t, sbom.Node_FILE, file.GetType())
	assert.Equal(t, filepath.Base(exe), file.GetName())
	assert.Len(t, file.GetHashes()[int32(sbom.HashAlgorithm_SHA256)], 64)

	// The file was generated from the unpack module, which depends on the
	// module linked into the fixture.
	var pkgs []string
	for _, e := range nl.GetEdges() {
		if e.GetFrom() == file.GetId() {
			assert.Equal(t, sbom.Edge_generatedFrom, e.GetType())
			pkgs = append(pkgs, e.GetTo()...)
		}
	}
	require.Len(t, pkgs, 1)
	pkg := nl.GetNodeByID(pkgs[0])
	assert.Equal(t, "github.com/carabiner-dev/unpack", pkg.GetName())
	assert.NotEmpty(t, nodesWithPurlPrefix(nl, "pkg:golang/github.com/google/uuid@"))
}

// nodesWithPurlPrefix returns the nodes whose purl starts with prefix.
func nodesWithPurlPrefix(nl *sbom.NodeList, prefix string) []*sbom.Node {
	var nodes []*sbom.Node
	for _, n := range nl.GetNodes() {
		if strings.HasPrefix(n.GetIdentifiers()[int32(sbom.SoftwareIdentifierType_PURL)], prefix) {
			nodes = append(nodes, n)
		}
	}
	return nodes
}

func TestRegisterDecomposer(t *testing.T) {
	t.Parallel()
	u := emptyUnpacker()

	// Non-artifact decomposers are ignored.
	u.RegisterDecomposer(plainDecomposer{})
	assert.Empty(t, u.decomposers)

	d := &fakeDecomposer{name: "fake"}
	u.RegisterDecomposer(d)
	assert.Len(t, u.decomposers, 1)
	assert.Same(t, d, u.decomposers["fake"])

	// Re-registering the same name replaces.
	d2 := &fakeDecomposer{name: "fake", magic: "X"}
	u.RegisterDecomposer(d2)
	assert.Len(t, u.decomposers, 1)
	assert.Same(t, d2, u.decomposers["fake"])

	u.UnregisterDecomposer(plainDecomposer{})
	assert.Len(t, u.decomposers, 1)
	u.UnregisterDecomposer(d)
	assert.Empty(t, u.decomposers)
}

func TestExtractRejectsBadSubjects(t *testing.T) {
	t.Parallel()
	u := newTestUnpacker(&fakeDecomposer{name: "fake", magic: "GOBIN "})

	_, err := u.Extract(t.Context(), nil)
	require.Error(t, err)

	_, err = u.Extract(t.Context(), otherSubject{})
	require.ErrorContains(t, err, `subject of type "other"`)

	_, err = u.Extract(t.Context(), &Filesystem{})
	require.ErrorContains(t, err, "no fs.FS")

	_, err = u.Extract(t.Context(), &File{})
	require.ErrorContains(t, err, "no path")
}

type otherSubject struct{}

func (otherSubject) DecomposableType() string { return "other" }

func TestExtractCanceledContext(t *testing.T) {
	t.Parallel()
	u := newTestUnpacker(&fakeDecomposer{name: "fake", magic: "GOBIN "})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := u.Extract(ctx, &Filesystem{FS: testFS()})
	require.ErrorIs(t, err, context.Canceled)
}

func TestRegistry(t *testing.T) {
	t.Parallel()
	u, err := api.UnpackerFor(&Filesystem{FS: testFS()})
	require.NoError(t, err)
	assert.IsType(t, &Unpacker{}, u)
}

// TestExtractionsGoBinary checks an artifact comes back with the context
// of the decomposer that claimed it.
func TestExtractionsGoBinary(t *testing.T) {
	t.Parallel()
	exe, _ := testbin.Build(t)

	u := NewUnpacker()
	u.Options.Networking = api.NetworkDisabled
	extractions, err := u.Extractions(t.Context(), &File{Path: exe})
	require.NoError(t, err)
	require.Len(t, extractions, 1)
	require.Equal(t, []api.GenerationContext{api.ContextAnalyzed}, extractions[0].Contexts)
	require.Len(t, extractions[0].NodeList.GetRootElements(), 1)
}

// TestExtractSkipFiles checks that the scan leaves out the files named in
// SkipFiles, and still probes one named explicitly.
func TestExtractSkipFiles(t *testing.T) {
	t.Parallel()
	u := newTestUnpacker(&fakeDecomposer{name: "fake", magic: "GOBIN "})
	u.Options.SkipFiles = map[string]struct{}{"bin/tool": {}}

	lists, err := u.Extract(t.Context(), &Filesystem{FS: testFS()})
	require.NoError(t, err)
	require.Len(t, lists, 1)
	assert.Equal(t, "lib/plugin.so", lists[0].GetNodeByID(lists[0].GetRootElements()[0]).GetName())

	lists, err = u.Extract(t.Context(), &Filesystem{FS: testFS(), Only: []string{"bin/tool"}})
	require.NoError(t, err)
	require.Len(t, lists, 1)
	assert.Equal(t, "bin/tool", lists[0].GetNodeByID(lists[0].GetRootElements()[0]).GetName())
}

// TestExtractUnclaimed checks that an executable no decomposer claims is
// recorded as its file node alone, only when the options ask for it, and
// that anything else unclaimed is still left out.
func TestExtractUnclaimed(t *testing.T) {
	t.Parallel()
	elf := string(exetest.ELF(".text", []byte("a program nothing reads")))
	// The same file as a shared library: byte 16 is the ELF type.
	lib := []byte(elf)
	lib[16] = 3 // ET_DYN, with no interpreter
	fsys := fstest.MapFS{
		"bin/tool":      {Data: []byte("GOBIN example.com/tool")},
		"bin/native":    {Data: []byte(elf)},
		"bin/script":    {Data: []byte("#!/bin/sh\n")},
		"lib/native.so": {Data: lib},
		"lib/broken":    {Data: []byte("\x7fELF not really")},
		"etc/config":    {Data: []byte("key=value")},
	}

	u := newTestUnpacker(&fakeDecomposer{name: "fake", magic: "GOBIN "})
	lists, err := u.Extract(t.Context(), &Filesystem{FS: fsys})
	require.NoError(t, err)
	require.Len(t, lists, 1, "unclaimed executables are not recorded by default")

	u.Options.RecordUnclaimed = true
	extractions, err := u.Extractions(t.Context(), &Filesystem{FS: fsys})
	require.NoError(t, err)
	require.Len(t, extractions, 2)

	native := extractions[0].NodeList
	require.Len(t, native.GetNodes(), 1)
	assert.Empty(t, native.GetEdges())
	file := native.GetNodeByID(native.GetRootElements()[0])
	assert.Equal(t, "bin/native", file.GetName())
	assert.Equal(t, sbom.Node_FILE, file.GetType())
	assert.Equal(t, sha256Hex(elf), file.GetHashes()[int32(sbom.HashAlgorithm_SHA256)])
	assert.Equal(t, []api.GenerationContext{api.ContextAnalyzed}, extractions[0].Contexts)

	claimed := extractions[1].NodeList
	assert.Equal(t, "bin/tool", claimed.GetNodeByID(claimed.GetRootElements()[0]).GetName())
	assert.NotEmpty(t, claimed.GetEdges())

	// With no decomposer running at all the executable is still recorded,
	// unless the unpacker is switched off.
	bare := emptyUnpacker()
	bare.Options.RecordUnclaimed = true
	lists, err = bare.Extract(t.Context(), &Filesystem{FS: fsys})
	require.NoError(t, err)
	require.Len(t, lists, 1)
	bare.Options.Enabled = false
	lists, err = bare.Extract(t.Context(), &Filesystem{FS: fsys})
	require.NoError(t, err)
	assert.Empty(t, lists)

	// It is on under the parents that are whole systems.
	assert.True(t, u.DefaultsFor("image").RecordUnclaimed)
	assert.True(t, u.DefaultsFor("system").RecordUnclaimed)
	assert.False(t, u.DefaultsFor("release").RecordUnclaimed)
}
