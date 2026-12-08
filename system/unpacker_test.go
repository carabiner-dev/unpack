// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package system

import (
	"context"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/protobom/protobom/pkg/sbom"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	api "github.com/carabiner-dev/unpack/api/v1"
)

// TestUnpackerExtractLocalSystem runs the SystemPackages unpacker against a
// LocalSystem subject rooted at the RPM fixture. It exercises the full chain:
// subject routing, FileSystem(), decomposer dispatch, and NodeList shape.
func TestUnpackerExtractLocalSystem(t *testing.T) {
	t.Parallel()
	u := NewUnpacker()
	subject := &LocalSystem{Root: "rpm/testdata/rhel8-libuuid"}

	nodelists, err := u.Extract(context.Background(), subject)
	require.NoError(t, err)
	require.Len(t, nodelists, 1, "expected exactly one NodeList (from rpm)")

	nodes := nodelists[0].GetNodes()
	require.Len(t, nodes, 1)
	assert.Equal(t, "libuuid", nodes[0].GetName())
	assert.Equal(t,
		"pkg:rpm/rhel/libuuid@2.32.1-42.el8_8?arch=x86_64&distro=rhel-8.8&upstream=util-linux-2.32.1-42.el8_8.src.rpm",
		nodes[0].GetIdentifiers()[int32(sbom.SoftwareIdentifierType_PURL)],
	)
}

// TestUnpackerExtractLocalSystemIncludeFiles flips the IncludeFiles option
// on the unpacker and verifies that file nodes flow all the way through to
// the NodeList — exercising the full Options → DecomposerOptions plumbing.
func TestUnpackerExtractLocalSystemIncludeFiles(t *testing.T) {
	t.Parallel()
	u := NewUnpacker()
	u.Options.IncludeFiles = true
	subject := &LocalSystem{Root: "rpm/testdata/rhel8-libuuid"}

	nodelists, err := u.Extract(context.Background(), subject)
	require.NoError(t, err)
	require.Len(t, nodelists, 1)

	// 1 package + 5 files in the libuuid fixture (directories are not
	// part of the file list).
	assert.Len(t, nodelists[0].GetNodes(), 6)
}

// TestUnpackerExtractEmptySystem confirms that a system with no recognized
// package databases produces no NodeLists (rather than an error or a NodeList
// with zero nodes).
func TestUnpackerExtractEmptySystem(t *testing.T) {
	t.Parallel()
	u := NewUnpacker()
	subject := &LocalSystem{Root: t.TempDir()}

	nodelists, err := u.Extract(context.Background(), subject)
	require.NoError(t, err)
	assert.Empty(t, nodelists)
}

// TestUnpackerRejectsNonSystemSubject covers the routing guard: passing
// something that isn't a System (or nil) is a programmer error.
func TestUnpackerRejectsNonSystemSubject(t *testing.T) {
	t.Parallel()
	u := NewUnpacker()

	_, err := u.Extract(context.Background(), nil)
	require.Error(t, err)

	_, err = u.Extract(context.Background(), bogusSubject{})
	require.Error(t, err)
}

type bogusSubject struct{}

func (bogusSubject) DecomposableType() string { return "bogus" }

// Sanity check: the bogusSubject still satisfies the api.DecomposableSubject
// interface so that the test compiles.
var _ api.DecomposableSubject = bogusSubject{}

// TestUnpackerExtractions checks the packages of a system come back with
// the context their decomposer reads in: something already put together,
// taken apart.
func TestUnpackerExtractions(t *testing.T) {
	t.Parallel()
	u := NewUnpacker()
	subject := &LocalSystem{Root: "rpm/testdata/rhel8-libuuid"}

	extractions, err := u.Extractions(context.Background(), subject)
	require.NoError(t, err)
	require.Len(t, extractions, 1)
	require.Equal(t, []api.GenerationContext{api.ContextAnalyzed}, extractions[0].Contexts)
	require.Len(t, extractions[0].NodeList.GetNodes(), 1)
}

// TestUnpackerOwnedFiles checks that the unpacker gathers the files the
// package managers own, sorted, and that an unmanaged system owns none.
func TestUnpackerOwnedFiles(t *testing.T) {
	t.Parallel()
	u := NewUnpacker()

	paths, err := u.OwnedFiles(t.Context(), &LocalSystem{Root: "rpm/testdata/rhel8-libuuid"})
	require.NoError(t, err)
	require.Len(t, paths, 5)
	assert.IsIncreasing(t, paths)
	assert.Contains(t, paths, "/usr/lib64/libuuid.so.1.3.0")

	none, err := u.OwnedFiles(t.Context(), &LocalSystem{Root: t.TempDir()})
	require.NoError(t, err)
	assert.Empty(t, none)

	_, err = u.OwnedFiles(t.Context(), nil)
	require.Error(t, err)
}

// TestUnpackerFileOwnership checks that the unpacker tells the files of
// the distribution's package manager from those of a language's.
func TestUnpackerFileOwnership(t *testing.T) {
	t.Parallel()
	u := NewUnpacker()

	distro, err := u.FileOwnership(t.Context(), &LocalSystem{Root: "rpm/testdata/rhel8-libuuid"})
	require.NoError(t, err)
	assert.Len(t, distro.Files, 5)
	assert.True(t, distro.Distribution)

	language, err := u.FileOwnership(t.Context(), &LocalSystem{Root: "../source/python/testdata/sitepackages"})
	require.NoError(t, err)
	assert.NotEmpty(t, language.Files)
	assert.False(t, language.Distribution, "pip does not install the distribution")

	none, err := u.FileOwnership(t.Context(), &LocalSystem{Root: t.TempDir()})
	require.NoError(t, err)
	assert.Empty(t, none.Files)
	assert.False(t, none.Distribution)

	// A database that lacks the file list of one of its packages does not
	// know the distribution's files, though it names some.
	partial, err := u.FileOwnership(t.Context(), &Filesystem{FS: fstest.MapFS{
		"var/lib/dpkg/status.d/tool": &fstest.MapFile{
			Data: []byte("Package: tool\nVersion: 1.0\nArchitecture: all\n"),
		},
		"var/lib/dpkg/status.d/tool.md5sums": &fstest.MapFile{
			Data: []byte("bbc8c6a09a87423a4a4cb43c1c9a9d49  usr/bin/tool\n"),
		},
		"var/lib/dpkg/status.d/coreutils": &fstest.MapFile{
			Data: []byte("Package: coreutils\nVersion: 9.1\nArchitecture: amd64\n"),
		},
	}})
	require.NoError(t, err)
	assert.Equal(t, []string{"/usr/bin/tool"}, partial.Files)
	assert.False(t, partial.Distribution)
}

// openCounter is a filesystem that counts how many times each path is
// opened.
type openCounter struct {
	fs.FS
	opens map[string]int
}

func (c *openCounter) Open(name string) (fs.File, error) {
	c.opens[name]++
	return c.FS.Open(name)
}

// TestUnpackerExtractionsWithOwnership checks that asking for the packages
// and the files they own together returns what the two separate calls do,
// from one read of a database that is costly to open.
func TestUnpackerExtractionsWithOwnership(t *testing.T) {
	t.Parallel()
	const root = "rpm/testdata/rhel8-libuuid"
	u := NewUnpacker()

	counted := &openCounter{FS: os.DirFS(root), opens: map[string]int{}}
	extractions, ownership, err := u.ExtractionsWithOwnership(t.Context(), &Filesystem{FS: counted})
	require.NoError(t, err)

	// The rpm database is the one file under var/lib/rpm the decomposer
	// stages; it was opened once.
	var dbOpens int
	for name, n := range counted.opens {
		if strings.HasPrefix(name, "var/lib/rpm/") || strings.HasPrefix(name, "usr/lib/sysimage/rpm/") {
			if _, err := fs.Stat(counted.FS, name); err == nil {
				dbOpens += n
			}
		}
	}
	assert.Equal(t, 1, dbOpens, "one read serves the packages and their files")

	separate, err := u.Extractions(t.Context(), &LocalSystem{Root: root})
	require.NoError(t, err)
	require.Len(t, extractions, len(separate))
	assert.Len(t, extractions[0].NodeList.GetNodes(), len(separate[0].NodeList.GetNodes()))

	want, err := u.FileOwnership(t.Context(), &LocalSystem{Root: root})
	require.NoError(t, err)
	assert.Equal(t, want, ownership)
	assert.True(t, ownership.Distribution)

	// Asked for one of the two, the other is not returned.
	pkgs, none, err := u.read(&LocalSystem{Root: root}, true, false)
	require.NoError(t, err)
	assert.Len(t, pkgs, 1)
	assert.Nil(t, none)
}
