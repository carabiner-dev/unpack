// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

const testFileContents = "component:\n  homepage: https://example.com\n"

func TestGitHubReadFile(t *testing.T) {
	t.Parallel()
	const (
		atTag     = "repos/carabiner-dev/demo/contents/.unpack.yaml?ref=v1.0.0"
		atDefault = "repos/carabiner-dev/demo/contents/.unpack.yaml"
		nested    = "repos/carabiner-dev/demo/contents/conf%20dir/unpack.yaml?ref=release%2F1.0"
		submodule = "repos/carabiner-dev/demo/contents/docs"
		big       = "repos/carabiner-dev/demo/contents/big.bin"
		directory = "repos/carabiner-dev/demo/contents/dir"
		missing   = "repos/carabiner-dev/demo/contents/nope.yaml"
		broken    = "repos/carabiner-dev/demo/contents/broken.yaml"
	)
	caller := &ghRouteCaller{
		fixtures: map[string]string{
			atTag: "file-unpack.json", atDefault: "file-unpack.json", nested: "file-unpack.json",
			submodule: "file-submodule.json", big: "file-big.json", directory: "file-directory.json",
		},
		notFound: map[string]bool{missing: true},
		failures: map[string]error{broken: errors.New("kaboom")},
	}
	backend := &GitHubBackend{caller: caller}
	ref := ghTestRef("ignored")

	// At a revision, and at the default branch without one.
	data, err := backend.ReadFile(t.Context(), ref, "v1.0.0", ".unpack.yaml")
	require.NoError(t, err)
	require.Equal(t, testFileContents, string(data))
	data, err = backend.ReadFile(t.Context(), ref, "", "/.unpack.yaml")
	require.NoError(t, err)
	require.Equal(t, testFileContents, string(data))

	// The path and the revision are escaped.
	_, err = backend.ReadFile(t.Context(), ref, "release/1.0", "conf dir/unpack.yaml")
	require.NoError(t, err)
	require.Equal(t, []string{atTag, atDefault, nested}, caller.calls)

	// A file that is not there.
	_, err = backend.ReadFile(t.Context(), ref, "", "nope.yaml")
	require.ErrorIs(t, err, ErrFileNotFound)

	// What is not a file, is too large or does not come.
	_, err = backend.ReadFile(t.Context(), ref, "", "docs")
	require.ErrorContains(t, err, "not a file but a submodule")
	_, err = backend.ReadFile(t.Context(), ref, "", "big.bin")
	require.ErrorIs(t, err, ErrFileTooLarge)
	_, err = backend.ReadFile(t.Context(), ref, "", "dir")
	require.ErrorContains(t, err, "decoding github API response")
	_, err = backend.ReadFile(t.Context(), ref, "", "broken.yaml")
	require.ErrorContains(t, err, "kaboom")
	require.NotErrorIs(t, err, ErrFileNotFound)
}

func TestGitLabReadFile(t *testing.T) {
	t.Parallel()
	const (
		file    = "projects/carabiner-dev%2Fdemo/repository/files/conf%2Funpack.yaml"
		missing = "projects/carabiner-dev%2Fdemo/repository/files/nope.yaml"
		denied  = "projects/carabiner-dev%2Fdemo/repository/files/denied.yaml"
		broken  = "projects/carabiner-dev%2Fdemo/repository/files/broken.yaml"
	)
	tripper := &glRouteTripper{
		host:     "gitlab.com",
		fixtures: map[string]string{file: "file-unpack.json", broken: "file-broken.json"},
		statuses: map[string]int{missing: http.StatusNotFound, denied: http.StatusForbidden},
	}
	backend := &GitLabBackend{transport: tripper}
	ref := glTestRef("ignored")

	data, err := backend.ReadFile(t.Context(), ref, "v1.0.0", "conf/unpack.yaml")
	require.NoError(t, err)
	require.Equal(t, testFileContents, string(data))

	// With no revision, the head of the default branch.
	_, err = backend.ReadFile(t.Context(), ref, "", "/conf/unpack.yaml")
	require.NoError(t, err)
	require.Equal(t, []string{file + "?ref=v1.0.0", file + "?ref=HEAD"}, tripper.paths())

	_, err = backend.ReadFile(t.Context(), ref, "", "nope.yaml")
	require.ErrorIs(t, err, ErrFileNotFound)

	// Any other answer is an error of its own.
	_, err = backend.ReadFile(t.Context(), ref, "", "denied.yaml")
	require.ErrorContains(t, err, "403")
	require.NotErrorIs(t, err, ErrFileNotFound)
	_, err = backend.ReadFile(t.Context(), ref, "", "broken.yaml")
	require.ErrorContains(t, err, "decoding the file contents")
}

// releasesOnly is a backend that reads no files.
type releasesOnly struct{}

func (releasesOnly) FetchReleaseMetadata(context.Context, *Reference) (*Metadata, error) {
	return &Metadata{}, nil
}

func (releasesOnly) FetchArtifactData(context.Context, *Reference, *Metadata) ([]*Artifact, error) {
	return nil, nil
}

func TestDecomposerReadFile(t *testing.T) {
	t.Parallel()
	d := NewDecomposer()
	d.RegisterBackend(ForgeGitHub, &GitHubBackend{caller: &ghRouteCaller{
		fixtures: map[string]string{"repos/carabiner-dev/demo/contents/.unpack.yaml": "file-unpack.json"},
	}})
	d.RegisterBackend("other", releasesOnly{})

	data, err := d.ReadFile(t.Context(), ghTestRef(""), "", ".unpack.yaml")
	require.NoError(t, err)
	require.Equal(t, testFileContents, string(data))

	_, err = d.ReadFile(t.Context(), nil, "", ".unpack.yaml")
	require.Error(t, err)
	_, err = d.ReadFile(t.Context(), ghTestRef(""), "", "/")
	require.ErrorContains(t, err, "no path")
	_, err = d.ReadFile(t.Context(), &Reference{Forge: "nope"}, "", "a")
	require.ErrorContains(t, err, "no backend registered")
	_, err = d.ReadFile(t.Context(), &Reference{Forge: "other"}, "", "a")
	require.ErrorContains(t, err, "does not read files")
}
