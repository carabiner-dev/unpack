// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package python

import (
	"os"
	"testing"
	"testing/fstest"

	"github.com/protobom/protobom/pkg/sbom"
	"github.com/stretchr/testify/require"

	api "github.com/carabiner-dev/unpack/api/v1"
)

// The fixture is the source package's real installed environment; this
// package only has to find it on a filesystem and hand it over.
const fixture = "../../source/python/testdata/sitepackages"

func TestExtractFromFS(t *testing.T) {
	t.Parallel()

	nl, err := New().ExtractFromFS(os.DirFS(fixture), &api.DecomposerOptions{})
	require.NoError(t, err)
	require.NotNil(t, nl)
	require.Len(t, nl.GetNodes(), 7)
	require.NotEmpty(t, nl.GetRootElements())
	require.NotEmpty(t, nl.GetEdges())
}

// TestExtractFromFSNoPython pins the contract shared with the other system
// decomposers: a filesystem with no Python on it reads as (nil, nil), so
// its absence never breaks an image scan.
func TestExtractFromFSNoPython(t *testing.T) {
	t.Parallel()

	nl, err := New().ExtractFromFS(os.DirFS(t.TempDir()), &api.DecomposerOptions{})
	require.NoError(t, err)
	require.Nil(t, nl)
}

func TestExtract(t *testing.T) {
	t.Parallel()

	nl, err := New().Extract(&api.DecomposerOptions{WorkDir: fixture})
	require.NoError(t, err)
	require.Len(t, nl.GetNodes(), 7)

	_, err = New().Extract(&api.DecomposerOptions{})
	require.Error(t, err)
}

func TestExtractFromFSIncludeFiles(t *testing.T) {
	t.Parallel()

	nl, err := New().ExtractFromFS(os.DirFS(fixture), &api.DecomposerOptions{IncludeFiles: true})
	require.NoError(t, err)
	files := 0
	for _, n := range nl.GetNodes() {
		if n.GetType() == sbom.Node_FILE {
			files++
		}
	}
	require.NotZero(t, files)
}

// TestOwnedFiles checks the files the installed distributions own: RECORD
// paths resolved from site-packages, the ones that climb out of it
// included.
func TestOwnedFiles(t *testing.T) {
	t.Parallel()

	paths, err := New().OwnedFiles(os.DirFS(fixture), nil)
	require.NoError(t, err)
	require.Contains(t, paths, "/lib/python3.12/site-packages/PySocks-1.7.1.dist-info/METADATA")

	paths, err = New().OwnedFiles(fstest.MapFS{
		"usr/local/lib/python3.12/site-packages/tool-1.0.dist-info/METADATA": &fstest.MapFile{
			Data: []byte("Metadata-Version: 2.1\nName: tool\nVersion: 1.0\n"),
		},
		"usr/local/lib/python3.12/site-packages/tool-1.0.dist-info/RECORD": &fstest.MapFile{
			Data: []byte("../../../bin/tool,sha256=abc,10\ntool/__init__.py,sha256=def,0\n"),
		},
	}, nil)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{
		"/usr/local/bin/tool",
		"/usr/local/lib/python3.12/site-packages/tool/__init__.py",
	}, paths)

	none, err := New().OwnedFiles(fstest.MapFS{}, nil)
	require.NoError(t, err)
	require.Empty(t, none)
}
