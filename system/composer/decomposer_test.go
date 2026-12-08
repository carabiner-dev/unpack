// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package composer

import (
	"os"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	api "github.com/carabiner-dev/unpack/api/v1"
)

// The fixtures are the source package's; this package only finds them on a
// filesystem and hands them over.
const fixture = "../../source/composer/testdata/installed"

func TestExtractFromFS(t *testing.T) {
	t.Parallel()

	nl, err := New().ExtractFromFS(os.DirFS(fixture), &api.DecomposerOptions{})
	require.NoError(t, err)
	require.NotNil(t, nl)
	require.NotEmpty(t, nl.GetNodes())
	require.Len(t, nl.GetRootElements(), 2)
}

// TestExtractFromFSNoComposer pins the contract shared with the other
// system decomposers: a filesystem with no Composer on it reads as
// (nil, nil), so its absence never breaks an image scan.
func TestExtractFromFSNoComposer(t *testing.T) {
	t.Parallel()

	nl, err := New().ExtractFromFS(os.DirFS(t.TempDir()), &api.DecomposerOptions{})
	require.NoError(t, err)
	require.Nil(t, nl)
}

func TestExtract(t *testing.T) {
	t.Parallel()

	nl, err := New().Extract(&api.DecomposerOptions{WorkDir: fixture})
	require.NoError(t, err)
	require.NotEmpty(t, nl.GetNodes())

	_, err = New().Extract(&api.DecomposerOptions{})
	require.Error(t, err)
}

// TestOwnedFiles checks the files the installed packages own: what is in
// the directory installed.json names for each, or, as Composer 1 wrote
// the file, in the package's name under the vendor directory.
func TestOwnedFiles(t *testing.T) {
	t.Parallel()

	paths, err := New().OwnedFiles(fstest.MapFS{
		"app/vendor/composer/installed.json": &fstest.MapFile{Data: []byte(`{"packages": [
			{"name": "acme/tool", "version": "1.0.0", "install-path": "../acme/tool"},
			{"name": "acme/meta", "version": "1.0.0", "install-path": null}
		]}`)},
		"app/vendor/composer/autoload_real.php": &fstest.MapFile{Data: []byte("<?php")},
		"app/vendor/acme/tool/bin/tool":         &fstest.MapFile{Data: []byte("bin")},
		"app/vendor/acme/tool/src/Tool.php":     &fstest.MapFile{Data: []byte("<?php")},
		"app/src/App.php":                       &fstest.MapFile{Data: []byte("<?php")},

		"old/vendor/composer/installed.json": &fstest.MapFile{Data: []byte(`[
			{"name": "acme/legacy", "version": "0.9.0"}
		]`)},
		"old/vendor/acme/legacy/Legacy.php": &fstest.MapFile{Data: []byte("<?php")},
	}, nil)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{
		"/app/vendor/acme/tool/bin/tool",
		"/app/vendor/acme/tool/src/Tool.php",
		"/old/vendor/acme/legacy/Legacy.php",
	}, paths, "the application's own files and Composer's bookkeeping are no package's")

	none, err := New().OwnedFiles(fstest.MapFS{}, nil)
	require.NoError(t, err)
	require.Empty(t, none)
}
