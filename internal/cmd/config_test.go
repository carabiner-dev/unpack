// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/carabiner-dev/unpack/enrich"
)

func TestWriteConfigScaffold(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// The file of a repository, and of an organization.
	repo := filepath.Join(dir, enrich.RepositoryFile)
	require.NoError(t, writeConfigScaffold(&configInitOptions{Output: repo}, nil))
	data, err := os.ReadFile(repo)
	require.NoError(t, err)
	require.Equal(t, enrich.Scaffold(false), data)

	org := filepath.Join(dir, enrich.OrganizationFile)
	require.NoError(t, writeConfigScaffold(&configInitOptions{Output: org, Organization: true}, nil))
	data, err = os.ReadFile(org)
	require.NoError(t, err)
	require.Equal(t, enrich.Scaffold(true), data)

	// What is written is read back as a configuration.
	_, err = enrich.Read(t.Context(), repo)
	require.NoError(t, err)
	_, err = enrich.Parse(data)
	require.NoError(t, err)

	// A file that is there is left alone, unless told otherwise.
	require.NoError(t, os.WriteFile(repo, []byte("component:\n  summary: Mine\n"), 0o600))
	err = writeConfigScaffold(&configInitOptions{Output: repo}, nil)
	require.ErrorContains(t, err, "already exists")
	data, err = os.ReadFile(repo)
	require.NoError(t, err)
	require.Equal(t, "component:\n  summary: Mine\n", string(data))

	require.NoError(t, writeConfigScaffold(&configInitOptions{Output: repo, Force: true}, nil))
	data, err = os.ReadFile(repo)
	require.NoError(t, err)
	require.Equal(t, enrich.Scaffold(false), data)

	// To the standard output, nothing is written on disk.
	var out bytes.Buffer
	require.NoError(t, writeConfigScaffold(&configInitOptions{Output: stdoutPath, Organization: true}, &out))
	require.Equal(t, enrich.Scaffold(true), out.Bytes())

	// A directory that is not there.
	err = writeConfigScaffold(&configInitOptions{Output: filepath.Join(dir, "nope", "x.yaml")}, nil)
	require.ErrorContains(t, err, "writing the configuration")
}

func TestConfigInitPath(t *testing.T) {
	t.Parallel()
	require.Equal(t, enrich.RepositoryFile, (&configInitOptions{}).path())
	require.Equal(t, enrich.OrganizationFile, (&configInitOptions{Organization: true}).path())
	require.Equal(t, "other.yaml", (&configInitOptions{Organization: true, Output: "other.yaml"}).path())
}

func TestConfigCommand(t *testing.T) {
	t.Parallel()
	root := &cobra.Command{Use: "unpack"}
	addConfig(root)
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetArgs([]string{"config", "init", "--org", "-o", "-"})
	require.NoError(t, root.Execute())
	require.Equal(t, enrich.Scaffold(true), out.Bytes())

	root.SetArgs([]string{"config", "init", "extra"})
	require.Error(t, root.Execute())
}

func TestWriteConfigView(t *testing.T) {
	t.Parallel()
	dir := enrichedRepository(t)
	org := filepath.Join(t.TempDir(), "org.yaml")
	require.NoError(t, os.WriteFile(org, []byte(organizationEnrichment), 0o600))

	view := func(opts *enrichOptions, path string) string {
		t.Helper()
		opts.quiet = true
		require.NoError(t, opts.LoadEnrichment(t.Context(), path, "", true))
		var out bytes.Buffer
		require.NoError(t, writeConfigView(&out, opts))
		return out.String()
	}

	// Both configurations: where they are, what the repository lost to a
	// lock, the variables and the origin of each value.
	text := view(&enrichOptions{OrgConfigPath: org}, filepath.Join(dir, "apps"))
	require.Contains(t, text, "#   organization: "+org+"\n")
	require.Contains(t, text, "#   repository:   "+filepath.Join(dir, enrich.RepositoryFile)+"\n")
	require.Contains(t, text, "#   - component: supplier is locked by the organization's configuration, ignored\n")
	require.Contains(t, text, "#   OWNER            example\n")
	require.Contains(t, text, "#   TAG              v1.2.3\n")
	require.NotContains(t, text, "COMPONENT_NAME ")
	require.Contains(t, text, "  supplier: 'Organization: Example Inc (security@example.com)' # organization, locked\n")
	require.Contains(t, text, "  homepage: https://example.com # repository\n")
	// Variables are shown as they are written.
	require.Contains(t, text, "  download_location: ${REPOSITORY_URL}/releases/tag/${TAG} # repository\n")

	// It is a configuration: the effective one.
	conf, err := enrich.Parse([]byte(text))
	require.NoError(t, err)
	require.Equal(t, "Organization: Example Inc (security@example.com)", *conf.Component.Supplier)
	require.Equal(t, "https://example.com", *conf.Component.Homepage)
	require.NotNil(t, conf.Locked)
	for _, line := range strings.Split(text, "\n") {
		require.Equal(t, strings.TrimRight(line, " "), line)
	}

	// One alone: no origins to tell.
	text = view(&enrichOptions{NoOrgConfig: true}, dir)
	require.Contains(t, text, "#   organization: not read: --no-org-config\n")
	require.Contains(t, text, "# Only one configuration was read")
	require.NotContains(t, text, " # repository")
	_, err = enrich.Parse([]byte(text))
	require.NoError(t, err)

	// Offline, the organization's is not looked for, which is noted.
	text = view(&enrichOptions{}, dir)
	require.Contains(t, text, "#   organization: none\n")
	require.Contains(t, text, "networking is disabled")

	// None read, and none there.
	text = view(&enrichOptions{NoConfig: true}, dir)
	require.Contains(t, text, "# No configuration is read: --no-config\n")
	require.Contains(t, text, "# There is no configuration")
	require.NotContains(t, text, "Variables")
	text = view(&enrichOptions{NoOrgConfig: true}, t.TempDir())
	require.Contains(t, text, "#   repository:   none\n")
	require.Contains(t, text, "# There is no configuration")
	conf, err = enrich.Parse([]byte(text))
	require.NoError(t, err)
	require.Nil(t, conf.Component)

	// An untagged commit says its tag is empty.
	untagged := &enrichOptions{NoOrgConfig: true, quiet: true}
	require.NoError(t, untagged.LoadEnrichment(t.Context(), dir, "", true))
	untagged.target.Variables[enrich.VarTag] = ""
	var out bytes.Buffer
	require.NoError(t, writeConfigView(&out, untagged))
	require.Contains(t, out.String(), "#   TAG              (empty: values using it are not written)\n")
}

func TestConfigViewCommand(t *testing.T) {
	t.Parallel()
	dir := enrichedRepository(t)
	root := &cobra.Command{Use: "unpack"}
	addConfig(root)
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetArgs([]string{"config", "view", "--no-org-config", dir})
	require.NoError(t, root.Execute())
	require.Contains(t, out.String(), "# Enrichment configuration in effect\n")
	require.Contains(t, out.String(), "\ncomponent:\n  homepage: https://example.com\n")

	for _, args := range [][]string{
		{"config", "view", "--no-config", "--config", "x.yaml", dir},
		{"config", "view", "--networking", "nope", dir},
		{"config", "view", dir, "extra"},
		{"config", "view", "--no-org-config", "--config", filepath.Join(dir, "nope.yaml"), dir},
	} {
		root := &cobra.Command{Use: "unpack"}
		addConfig(root)
		root.SetOut(&bytes.Buffer{})
		root.SetErr(&bytes.Buffer{})
		root.SetArgs(args)
		require.Error(t, root.Execute(), args)
	}
}
