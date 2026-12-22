// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"os"
	"path/filepath"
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
