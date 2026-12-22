// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/spf13/cobra"

	"github.com/carabiner-dev/unpack/enrich"
)

// stdoutPath is the output path that stands for the standard output.
const stdoutPath = "-"

func addConfig(parent *cobra.Command) {
	configCmd := &cobra.Command{
		Short: "work with the enrichment configuration",
		Long: fmt.Sprintf(`%s config: enrichment configuration tools

The enrichment configuration is the file where a repository, and the
organization it lives under, say what unpack is to write on their SBOMs that
no manifest holds: where to report an issue, the security policy, who
supplies the software.

`, appname),
		Use:               "config",
		SilenceUsage:      false,
		PersistentPreRunE: initLogging,
	}
	addConfigInit(configCmd)
	parent.AddCommand(configCmd)
}

// configInitOptions are the options of the config init subcommand.
type configInitOptions struct {
	// Organization writes the file of an organization, not of a repository.
	Organization bool

	// Output is where the file is written, in place of its name in the
	// current directory. "-" is the standard output.
	Output string

	// Force overwrites a file that is there.
	Force bool
}

// path returns where the file is written.
func (o *configInitOptions) path() string {
	switch {
	case o.Output != "":
		return o.Output
	case o.Organization:
		return enrich.OrganizationFile
	default:
		return enrich.RepositoryFile
	}
}

func addConfigInit(parent *cobra.Command) {
	opts := &configInitOptions{}

	initCmd := &cobra.Command{
		Short: "write an enrichment configuration to start from",
		Long: fmt.Sprintf(`%[1]s config init: write an enrichment configuration to start from

Writes in the current directory a configuration file with every field there
is, each with an example value and a comment saying what it is for, and all
of it commented out: the file configures nothing until you uncomment the
settings you want.

By default it writes %[2]s, the file of a repository, which goes at the
top of the repository. With --org it writes %[3]s, the file of an
organization, which goes at the top of the organization's %[4]s
repository and also has the locks. A file that is already there is left
alone unless --force is given.

Examples:

    %[1]s config init
    %[1]s config init --org
    %[1]s config init -o -

`, appname, enrich.RepositoryFile, enrich.OrganizationFile, enrich.OrganizationRepository),
		Use:               "init [flags]",
		SilenceUsage:      false,
		PersistentPreRunE: initLogging,
		Args:              cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return writeConfigScaffold(opts, cmd.OutOrStdout())
		},
	}

	initCmd.Flags().BoolVar(
		&opts.Organization, "org", false,
		"write the configuration of an organization ("+enrich.OrganizationFile+"), which has the locks",
	)
	initCmd.Flags().StringVarP(
		&opts.Output, "output", "o", "",
		"file to write, in place of "+enrich.RepositoryFile+" or "+enrich.OrganizationFile+" in the current directory ("+stdoutPath+" for the standard output)",
	)
	initCmd.Flags().BoolVar(
		&opts.Force, "force", false, "overwrite the file if it exists",
	)
	parent.AddCommand(initCmd)
}

// writeConfigScaffold writes the configuration to start from where the
// options say, and never over a file that is there unless told to.
func writeConfigScaffold(opts *configInitOptions, stdout io.Writer) error {
	data := enrich.Scaffold(opts.Organization)
	path := opts.path()
	if path == stdoutPath {
		_, err := stdout.Write(data)
		return err
	}

	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if opts.Force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o644) //nolint:gosec // a configuration file meant to be committed and read
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s already exists: not overwritten without --force", path)
		}
		return fmt.Errorf("writing the configuration: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close() //nolint:errcheck,gosec // the write already failed
		return fmt.Errorf("writing the configuration: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("writing the configuration: %w", err)
	}
	cliLog().Infof("wrote %s: every setting is commented out, uncomment the ones you want", path)
	return nil
}
