// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package dependencies

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/protobom/protobom/pkg/sbom"
	"github.com/stretchr/testify/require"

	api "github.com/carabiner-dev/unpack/api/v1"
	"github.com/carabiner-dev/unpack/source/composer"
)

// A codebase is detected even when the file that marks it is gitignored.
// Composer libraries routinely ignore composer.lock; the project is still
// a PHP codebase. .gitignore only governs cataloging files into the SBOM.
func TestScanPathsFindsGitignoredLockfile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for name, content := range map[string]string{
		"composer.json": `{"name": "acme/lib"}`,
		"composer.lock": `{"packages": []}`,
		".gitignore":    "/vendor/\ncomposer.lock\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
	}
	// A directory git would skip but that holds no codebase marker either
	// way; it must not break the walk.
	require.NoError(t, os.MkdirAll(filepath.Join(dir, ".git", "objects"), 0o750))

	opts := DefaultOptions
	impl := &defaultImplementation{}
	indices, err := impl.IndexPaths(context.Background(), &opts, Sources{Paths: []string{dir}})
	require.NoError(t, err)

	php := composer.New()
	found, err := impl.ScanPaths(context.Background(), &opts, map[string]api.Decomposer{"php": php}, indices)
	require.NoError(t, err)
	require.Equal(t, []string{dir}, found[php])
}

// Install trees are skipped without any pattern from the caller: vendored
// Composer packages ship their own composer.lock.
func TestScanPathsSkipsInstallTrees(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	sub := filepath.Join(dir, "vendor", "acme", "dep")
	require.NoError(t, os.MkdirAll(sub, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(sub, "composer.lock"), []byte(`{"packages": []}`), 0o600))

	opts := DefaultOptions
	impl := &defaultImplementation{}
	indices, err := impl.IndexPaths(context.Background(), &opts, Sources{Paths: []string{dir}})
	require.NoError(t, err)

	php := composer.New()
	found, err := impl.ScanPaths(context.Background(), &opts, map[string]api.Decomposer{"php": php}, indices)
	require.NoError(t, err)
	require.Empty(t, found[php])
}

// Caller-supplied ignore patterns still apply to detection.
func TestScanPathsHonorsIgnorePatterns(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	sub := filepath.Join(dir, "third_party", "acme", "dep")
	require.NoError(t, os.MkdirAll(sub, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(sub, "composer.lock"), []byte(`{"packages": []}`), 0o600))

	opts := DefaultOptions
	opts.IgnorePatterns = []string{"third_party/"}
	impl := &defaultImplementation{}
	indices, err := impl.IndexPaths(context.Background(), &opts, Sources{Paths: []string{dir}})
	require.NoError(t, err)

	php := composer.New()
	found, err := impl.ScanPaths(context.Background(), &opts, map[string]api.Decomposer{"php": php}, indices)
	require.NoError(t, err)
	require.Empty(t, found[php])
}

// TestExtractionsCarryTheDecomposersContext checks a codebase comes back
// with the context its decomposer reads in, and that the plain methods
// return the same node lists as before.
func TestExtractionsCarryTheDecomposersContext(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for name, content := range map[string]string{
		"composer.json": `{"name": "acme/app"}`,
		"composer.lock": `{"packages": []}`,
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
	}

	unpacker := NewUnpacker()
	unpacker.Options.Networking = api.NetworkDisabled
	unpacker.Options.ReadGitVersion = false

	extractions, err := unpacker.Extractions(context.Background(), &Codebase{Path: dir})
	require.NoError(t, err)
	require.Len(t, extractions, 1)
	require.Equal(t, []api.GenerationContext{api.ContextSource}, extractions[0].Contexts)

	lists, err := unpacker.Extract(context.Background(), &Codebase{Path: dir})
	require.NoError(t, err)
	require.Len(t, lists, 1)
	require.Len(t, lists[0].GetNodes(), len(extractions[0].NodeList.GetNodes()))

	one, err := unpacker.CodebaseExtraction(context.Background(), dir)
	require.NoError(t, err)
	require.NotNil(t, one)
	require.Equal(t, []api.GenerationContext{api.ContextSource}, one.Contexts)

	// A directory holding no codebase is no extraction, and no error.
	none, err := unpacker.CodebaseExtraction(context.Background(), t.TempDir())
	require.NoError(t, err)
	require.Nil(t, none)
	nl, err := unpacker.ExtractCodebaseWithContext(context.Background(), t.TempDir())
	require.NoError(t, err)
	require.Nil(t, nl)
}

type contextKey struct{}

// contextRecorder is a decomposer that keeps what the context it is run
// with carries.
type contextRecorder struct{ carried any }

func (c *contextRecorder) Extract(opts *api.DecomposerOptions) (*sbom.NodeList, error) {
	return c.ExtractWithContext(context.Background(), opts)
}

func (c *contextRecorder) ExtractWithContext(ctx context.Context, _ *api.DecomposerOptions) (*sbom.NodeList, error) {
	c.carried = ctx.Value(contextKey{})
	nl := sbom.NewNodeList()
	nl.AddRootNode(&sbom.Node{Id: "root", Name: "root"})
	return nl, nil
}
func (c *contextRecorder) Requirements(*api.DecomposerOptions) []api.Requirement { return nil }
func (c *contextRecorder) DefaultOptions() any                                   { return nil }

// The context an extraction is called with reaches the decomposers that
// take one.
func TestExtractCodeBasesPassesContext(t *testing.T) {
	t.Parallel()
	recorder := &contextRecorder{}
	opts := DefaultOptions
	opts.ReadGitVersion = false

	ctx := context.WithValue(t.Context(), contextKey{}, "carried")
	impl := &defaultImplementation{}
	_, err := impl.ExtractCodeBases(ctx, &opts, map[api.Decomposer][]string{recorder: {t.TempDir()}})
	require.NoError(t, err)
	require.Equal(t, "carried", recorder.carried)
}

// optionsRecorder is a decomposer that keeps the options it is run with.
type optionsRecorder struct{ got *api.DecomposerOptions }

func (o *optionsRecorder) Extract(opts *api.DecomposerOptions) (*sbom.NodeList, error) {
	o.got = opts
	nl := sbom.NewNodeList()
	nl.AddRootNode(&sbom.Node{Id: "root", Name: "root"})
	return nl, nil
}
func (o *optionsRecorder) Requirements(*api.DecomposerOptions) []api.Requirement { return nil }
func (o *optionsRecorder) DefaultOptions() any                                   { return nil }

// A codebase is at the commit of the repository it is in, also when it is
// in a directory of the repository and not at its top: the decomposer of
// one in a subdirectory gets the commit, its time and the version the
// tags give it, as the one at the top does. A directory in no repository
// has none of them.
func TestExtractCodeBasesReadsTheRepositoryAbove(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	sub := filepath.Join(dir, "services", "api")
	require.NoError(t, os.MkdirAll(sub, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(sub, "manifest"), []byte("x"), 0o600))

	repo, err := gogit.PlainInit(dir, false)
	require.NoError(t, err)
	tree, err := repo.Worktree()
	require.NoError(t, err)
	_, err = tree.Add("services/api/manifest")
	require.NoError(t, err)
	when := time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC)
	author := &object.Signature{Name: "Test", Email: "test@example.com", When: when}
	commit, err := tree.Commit("first", &gogit.CommitOptions{Author: author, Committer: author})
	require.NoError(t, err)
	_, err = repo.CreateTag("v1.2.3", commit, nil)
	require.NoError(t, err)

	extract := func(path string, read bool) *api.DecomposerOptions {
		recorder := &optionsRecorder{}
		opts := DefaultOptions
		opts.ReadGitVersion = read
		opts.ReadLicenseFile = false
		impl := &defaultImplementation{}
		_, err := impl.ExtractCodeBases(t.Context(), &opts, map[api.Decomposer][]string{recorder: {path}})
		require.NoError(t, err)
		return recorder.got
	}

	for _, path := range []string{dir, sub} {
		got := extract(path, true)
		require.Equal(t, commit.String(), got.CommitHash, path)
		require.Equal(t, "v1.2.3", got.Version, path)
		require.True(t, when.Equal(got.CommitTime), path)
		require.Equal(t, []string{"v1.2.3"}, got.Tags, path)
		require.Equal(t, path, got.WorkDir)
	}

	// Not asked to read it
	require.Empty(t, extract(sub, false).CommitHash)

	// In no repository
	got := extract(t.TempDir(), true)
	require.Empty(t, got.CommitHash)
	require.Empty(t, got.Version)
	require.True(t, got.CommitTime.IsZero())
}

// The path of a codebase from the directory read is written with forward
// slashes on every system: a codebase more than one directory down has
// the same id on Windows as anywhere else.
func TestRelativePathUsesForwardSlashes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	impl := &defaultImplementation{}

	got, err := impl.RelativePath(dir, filepath.Join(dir, "services", "api"))
	require.NoError(t, err)
	require.Equal(t, "services/api", got)

	got, err = impl.RelativePath(dir, dir)
	require.NoError(t, err)
	require.Equal(t, ".", got)

	// And so the codebase can be listed and named
	write(t, filepath.Join(dir, "services", "api", "composer.lock"), []byte(`{"packages": []}`))
	write(t, filepath.Join(dir, "services", "api", "composer.json"), []byte(`{"name": "example/api"}`))
	unpacker := NewUnpacker()
	unpacker.Options.ReadGitVersion = false
	codebases, err := unpacker.ListCodebases(t.Context(), dir)
	require.NoError(t, err)
	require.Len(t, codebases, 1)
	require.Equal(t, "php:services/api", codebases[0].ID)
	require.Equal(t, "services/api", codebases[0].Path)
}
