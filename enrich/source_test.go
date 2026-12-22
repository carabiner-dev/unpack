// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport"
	"github.com/stretchr/testify/require"
)

const sampleConfig = "component:\n  homepage: https://example.com\n"

func TestReadFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "unpack.yaml")
	require.NoError(t, os.WriteFile(path, []byte(sampleConfig), 0o600))

	data, err := Read(t.Context(), path)
	require.NoError(t, err)
	require.Equal(t, sampleConfig, string(data))

	_, err = Read(t.Context(), filepath.Join(dir, "nope.yaml"))
	require.ErrorIs(t, err, ErrNotFound)

	_, err = Read(t.Context(), dir)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrNotFound)

	big := filepath.Join(dir, "big.yaml")
	require.NoError(t, os.WriteFile(big, []byte(strings.Repeat("#", maxConfigSize+1)), 0o600))
	_, err = Read(t.Context(), big)
	require.ErrorIs(t, err, ErrTooLarge)

	_, err = Read(t.Context(), "")
	require.Error(t, err)
}

func TestReadURL(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/unpack.yaml":
			fmt.Fprint(w, sampleConfig) //nolint:errcheck // test server
		case "/big.yaml":
			fmt.Fprint(w, strings.Repeat("#", maxConfigSize+1)) //nolint:errcheck // test server
		case "/broken.yaml":
			http.Error(w, "boom", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	data, err := Read(t.Context(), srv.URL+"/unpack.yaml")
	require.NoError(t, err)
	require.Equal(t, sampleConfig, string(data))

	_, err = Read(t.Context(), srv.URL+"/nope.yaml")
	require.ErrorIs(t, err, ErrNotFound)

	_, err = Read(t.Context(), srv.URL+"/broken.yaml")
	require.ErrorContains(t, err, "500")
	require.NotErrorIs(t, err, ErrNotFound)

	_, err = Read(t.Context(), srv.URL+"/big.yaml")
	require.ErrorIs(t, err, ErrTooLarge)
}

// gitRepository makes a repository holding the files in a temporary
// directory, returning the locator prefix of its files.
func gitRepository(t *testing.T, files map[string]string) string {
	t.Helper()
	// A file locator names a path as a URL, and the path of a Windows
	// drive ("C:/...") does not read as one: the clone finds no repository.
	if runtime.GOOS == "windows" {
		t.Skip("local repositories are not read through file locators on Windows")
	}
	dir := t.TempDir()
	repo, err := git.PlainInit(dir, false)
	require.NoError(t, err)
	tree, err := repo.Worktree()
	require.NoError(t, err)
	for name, content := range files {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		_, err = tree.Add(name)
		require.NoError(t, err)
	}
	_, err = tree.Commit("config", &git.CommitOptions{
		Author: &object.Signature{Name: "Test", Email: "test@example.com", When: time.Now()},
	})
	require.NoError(t, err)
	return fileLocatorPrefix + filepath.ToSlash(dir)
}

func TestReadLocator(t *testing.T) {
	t.Parallel()
	repo := gitRepository(t, map[string]string{
		"unpack.yaml":     sampleConfig,
		"conf/other.yaml": "component:\n  summary: other\n",
		"big.yaml":        strings.Repeat("#", maxConfigSize+1),
	})

	data, err := Read(t.Context(), repo+"#unpack.yaml")
	require.NoError(t, err)
	require.Equal(t, sampleConfig, string(data))

	data, err = Read(t.Context(), repo+"#conf/other.yaml")
	require.NoError(t, err)
	require.Contains(t, string(data), "other")

	_, err = Read(t.Context(), repo+"#nope.yaml")
	require.ErrorIs(t, err, ErrNotFound)

	_, err = Read(t.Context(), repo+"#big.yaml")
	require.ErrorIs(t, err, ErrTooLarge)

	// No path in the repository, and no repository.
	_, err = Read(t.Context(), repo)
	require.Error(t, err)
	_, err = Read(t.Context(), fileLocatorPrefix+filepath.ToSlash(t.TempDir())+"#unpack.yaml")
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrNotFound)
}

func TestIsRemote(t *testing.T) {
	t.Parallel()
	for location, remote := range map[string]bool{
		"https://example.com/unpack.yaml":          true,
		"http://example.com/unpack.yaml":           true,
		"git+https://github.com/o/r#unpack.yaml":   true,
		"git+ssh://git@github.com/o/r#unpack.yaml": true,
		"git+file:///tmp/repo#unpack.yaml":         false,
		"/etc/unpack.yaml":                         false,
		"unpack.yaml":                              false,
		"o/r":                                      false,
		"https:/not-a-url":                         false,
	} {
		require.Equal(t, remote, isRemote(location), location)
	}
}

func TestOrganizationLocation(t *testing.T) {
	t.Parallel()
	require.Equal(t, "git+https://github.com/carabiner-dev/.github#unpack.yaml", OrganizationLocation("github.com", "carabiner-dev"))
	// Under nested groups the organization is the outermost.
	require.Equal(t, "git+https://gitlab.com/group/.github#unpack.yaml", OrganizationLocation("gitlab.com", "group/sub/team"))
	require.Empty(t, OrganizationLocation("", "carabiner-dev"))
	require.Empty(t, OrganizationLocation("github.com", ""))
}

// fakeReader answers the reads of a load from a table, recording them.
type fakeReader struct {
	data  map[string]string
	errs  map[string]error
	asked []string
}

func (f *fakeReader) read(_ context.Context, location string) ([]byte, error) {
	f.asked = append(f.asked, location)
	if err, ok := f.errs[location]; ok {
		return nil, err
	}
	if data, ok := f.data[location]; ok {
		return []byte(data), nil
	}
	return nil, fmt.Errorf("%w: %s", ErrNotFound, location)
}

const (
	orgLocation = "git+https://github.com/example/.github#unpack.yaml"
	orgSample   = "component:\n  supplier: \"Organization: Example\"\n  homepage: https://example.com\nlocked: [supplier]\n"
	repoSample  = "component:\n  homepage: https://repo.example.com\n  supplier: \"Organization: Other\"\n"
)

// repoLocation is where the configuration of the repository at /repo is
// looked for, spelled the way the system spells paths.
var repoLocation = filepath.Join("/repo", RepositoryFile)

func TestLoad(t *testing.T) {
	t.Parallel()
	errNetwork := errors.New("connection refused")
	for _, tc := range []struct {
		name     string
		opts     LoadOptions
		reader   fakeReader
		asked    []string
		repo     string
		org      string
		homepage string
		supplier string
		warnings []string
		err      string
	}{
		{
			name:   "both by default",
			opts:   LoadOptions{Dir: "/repo", Host: "github.com", Owner: "example"},
			reader: fakeReader{data: map[string]string{repoLocation: repoSample, orgLocation: orgSample}},
			asked:  []string{repoLocation, orgLocation},
			repo:   repoLocation, org: orgLocation,
			homepage: "https://repo.example.com", supplier: "Organization: Example",
			warnings: []string{"component: supplier is locked by the organization's configuration, ignored"},
		},
		{
			name:   "neither is there",
			opts:   LoadOptions{Dir: "/repo", Host: "github.com", Owner: "example"},
			asked:  []string{repoLocation, orgLocation},
			reader: fakeReader{},
		},
		{
			name:   "only the repository's",
			opts:   LoadOptions{Dir: "/repo", Host: "github.com", Owner: "example"},
			reader: fakeReader{data: map[string]string{repoLocation: repoSample}},
			asked:  []string{repoLocation, orgLocation},
			repo:   repoLocation, homepage: "https://repo.example.com", supplier: "Organization: Other",
		},
		{
			name:   "only the organization's",
			opts:   LoadOptions{Dir: "/repo", Host: "github.com", Owner: "example"},
			reader: fakeReader{data: map[string]string{orgLocation: orgSample}},
			asked:  []string{repoLocation, orgLocation},
			org:    orgLocation, homepage: "https://example.com", supplier: "Organization: Example",
		},
		{
			name:   "no organization asked for",
			opts:   LoadOptions{Dir: "/repo", Host: "github.com", Owner: "example", NoOrg: true},
			reader: fakeReader{data: map[string]string{repoLocation: repoSample, orgLocation: orgSample}},
			asked:  []string{repoLocation},
			repo:   repoLocation, homepage: "https://repo.example.com", supplier: "Organization: Other",
		},
		{
			name:   "no repository and no remote",
			opts:   LoadOptions{},
			reader: fakeReader{},
		},
		{
			name:   "the organization has no repository, or a private one",
			opts:   LoadOptions{Dir: "/repo", Host: "github.com", Owner: "example"},
			reader: fakeReader{errs: map[string]error{orgLocation: fmt.Errorf("cloning: %w", transport.ErrAuthenticationRequired)}},
			asked:  []string{repoLocation, orgLocation},
			warnings: []string{
				"no organization enrichment configuration: github.com/example has no .github repository, or it cannot be read without credentials",
			},
		},
		{
			name:   "the organization's cannot be fetched",
			opts:   LoadOptions{Dir: "/repo", Host: "github.com", Owner: "example"},
			reader: fakeReader{errs: map[string]error{orgLocation: errNetwork}},
			err:    "the organization's enrichment configuration: connection refused",
		},
		{
			name:   "offline, the organization's is not looked for",
			opts:   LoadOptions{Dir: "/repo", Host: "github.com", Owner: "example", Offline: true},
			reader: fakeReader{data: map[string]string{repoLocation: repoSample, orgLocation: orgSample}},
			asked:  []string{repoLocation},
			repo:   repoLocation, homepage: "https://repo.example.com", supplier: "Organization: Other",
			warnings: []string{"the organization's enrichment configuration was not looked for: networking is disabled"},
		},
		{
			name:   "offline, a remote one was given",
			opts:   LoadOptions{Dir: "/repo", OrgConfig: "https://example.com/unpack.yaml", Offline: true},
			reader: fakeReader{data: map[string]string{repoLocation: repoSample}},
			err:    "needs the network, which is disabled",
		},
		{
			name:   "offline, a remote repository configuration was given",
			opts:   LoadOptions{Config: "git+https://github.com/o/r#unpack.yaml", Offline: true},
			reader: fakeReader{},
			err:    "needs the network, which is disabled",
		},
		{
			name:   "offline, local ones given",
			opts:   LoadOptions{Config: "/elsewhere/repo.yaml", OrgConfig: "git+file:///org#unpack.yaml", Offline: true},
			reader: fakeReader{data: map[string]string{"/elsewhere/repo.yaml": repoSample, "git+file:///org#unpack.yaml": orgSample}},
			asked:  []string{"/elsewhere/repo.yaml", "git+file:///org#unpack.yaml"},
			repo:   "/elsewhere/repo.yaml", org: "git+file:///org#unpack.yaml",
			homepage: "https://repo.example.com", supplier: "Organization: Example",
			warnings: []string{"component: supplier is locked by the organization's configuration, ignored"},
		},
		{
			name:   "a given repository configuration replaces the file",
			opts:   LoadOptions{Dir: "/repo", Config: "/elsewhere/repo.yaml", NoOrg: true},
			reader: fakeReader{data: map[string]string{repoLocation: orgSample, "/elsewhere/repo.yaml": repoSample}},
			asked:  []string{"/elsewhere/repo.yaml"},
			repo:   "/elsewhere/repo.yaml", homepage: "https://repo.example.com", supplier: "Organization: Other",
		},
		{
			name:   "a given repository configuration has to be there",
			opts:   LoadOptions{Dir: "/repo", Config: "/elsewhere/repo.yaml"},
			reader: fakeReader{data: map[string]string{repoLocation: repoSample}},
			err:    "enrichment configuration not found: /elsewhere/repo.yaml",
		},
		{
			name:   "a given organization configuration has to be there",
			opts:   LoadOptions{Dir: "/repo", OrgConfig: "/elsewhere/org.yaml", Host: "github.com", Owner: "example"},
			reader: fakeReader{data: map[string]string{repoLocation: repoSample, orgLocation: orgSample}},
			err:    "the organization's enrichment configuration: enrichment configuration not found: /elsewhere/org.yaml",
		},
		{
			name:   "a given organization repository that cannot be read",
			opts:   LoadOptions{OrgConfig: orgLocation},
			reader: fakeReader{errs: map[string]error{orgLocation: transport.ErrAuthenticationRequired}},
			err:    "authentication required",
		},
		{
			name:   "the repository's does not parse",
			opts:   LoadOptions{Dir: "/repo"},
			reader: fakeReader{data: map[string]string{repoLocation: "component:\n  name: x\n"}},
			err:    repoLocation + ": parsing enrichment configuration",
		},
		{
			name:   "the organization's does not parse",
			opts:   LoadOptions{Host: "github.com", Owner: "example"},
			reader: fakeReader{data: map[string]string{orgLocation: "locked: [nope]\n"}},
			err:    "the organization's enrichment configuration " + orgLocation,
		},
		{
			name:   "the repository's cannot be read",
			opts:   LoadOptions{Dir: "/repo"},
			reader: fakeReader{errs: map[string]error{repoLocation: errors.New("permission denied")}},
			err:    "permission denied",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := tc.opts
			opts.Dir = filepath.FromSlash(opts.Dir)
			opts.read = tc.reader.read
			loaded, err := Load(t.Context(), &opts)
			if tc.err != "" {
				require.ErrorContains(t, err, tc.err)
				return
			}
			require.NoError(t, err)
			if tc.asked != nil {
				require.Equal(t, tc.asked, tc.reader.asked)
			}
			require.Equal(t, tc.repo, loaded.Repository)
			require.Equal(t, tc.org, loaded.Organization)
			require.Equal(t, tc.warnings, loaded.Warnings)
			if tc.homepage == "" {
				require.Nil(t, loaded.Config)
				return
			}
			require.Equal(t, tc.homepage, *loaded.Config.Component.Homepage)
			require.Equal(t, tc.supplier, *loaded.Config.Component.Supplier)
		})
	}
}

// A load reads real locations: the file at the root of the repository and
// the organization's in a repository of its own.
func TestLoadFromDisk(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, RepositoryFile), []byte(repoSample), 0o600))
	org := gitRepository(t, map[string]string{OrganizationFile: orgSample}) + "#" + OrganizationFile

	loaded, err := Load(t.Context(), &LoadOptions{Dir: dir, OrgConfig: org, Offline: true})
	require.NoError(t, err)
	require.Equal(t, filepath.Join(dir, RepositoryFile), loaded.Repository)
	require.Equal(t, org, loaded.Organization)
	require.Equal(t, "https://repo.example.com", *loaded.Config.Component.Homepage)
	require.Equal(t, "Organization: Example", *loaded.Config.Component.Supplier)
	require.Len(t, loaded.Warnings, 1)

	// With no file in the repository there is no configuration.
	loaded, err = Load(t.Context(), &LoadOptions{Dir: t.TempDir()})
	require.NoError(t, err)
	require.Nil(t, loaded.Config)
}
