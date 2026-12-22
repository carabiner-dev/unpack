// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"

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
	addConfigView(configCmd)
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

// configViewOptions are the options of the config view subcommand.
type configViewOptions struct {
	enrichOptions

	// Path is the directory whose configuration is shown.
	Path string

	// Networking is the network access level: disabled keeps the
	// organization's configuration from being fetched.
	Networking string
}

func addConfigView(parent *cobra.Command) {
	opts := &configViewOptions{}
	opts.quiet = true

	viewCmd := &cobra.Command{
		Short: "show the enrichment configuration in effect for a repository",
		Long: fmt.Sprintf(`%[1]s config view: show the enrichment configuration in effect

Reads the enrichment configuration the way %[1]s extract does, the file of
the repository the path is in and the one of the organization it lives
under, and prints what comes of the two: where each was read from, the
values of the variables of the repository, and the effective configuration,
the repository's merged over its organization's.

When both were read, each value says where it came from: the organization,
the repository, the repository in place of what the organization set, or
the organization with the field locked. What the repository set and lost to
a lock is listed in the notes.

Variables are shown as they are written (${NAME}): what they are replaced
with depends on the component each value is written on.

The output is itself a configuration. The flags are those of %[1]s extract.

Examples:

    %[1]s config view
    %[1]s config view path/to/repository
    %[1]s config view --org-config ../.github/%[2]s

`, appname, enrich.OrganizationFile),
		Use:               "view [flags] [path]",
		SilenceUsage:      false,
		PersistentPreRunE: initLogging,
		Args:              cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.Path = "."
			if len(args) > 0 {
				opts.Path = args[0]
			}
			if err := errors.Join(opts.Validate(), validateNetworking(opts.Networking)); err != nil {
				return err
			}
			if err := opts.LoadEnrichment(cmd.Context(), opts.Path, "", opts.Networking == networkDisabled); err != nil {
				return err
			}
			return writeConfigView(cmd.OutOrStdout(), &opts.enrichOptions)
		},
	}

	opts.AddFlags(viewCmd)
	viewCmd.PersistentFlags().StringVar(
		&opts.Networking, "networking", networkEssential,
		"network access level: essential (default), full, or disabled, which does not fetch the organization's configuration",
	)
	parent.AddCommand(viewCmd)
}

// writeConfigView prints the configuration a load came to: how it was put
// together, as comments, and the effective configuration, as YAML. The
// whole is a configuration that reads back as the effective one.
func writeConfigView(w io.Writer, eo *enrichOptions) error {
	var out strings.Builder
	line := func(format string, args ...any) {
		out.WriteString(strings.TrimRight("# "+fmt.Sprintf(format, args...), " ") + "\n")
	}
	found := func(location string) string {
		if location == "" {
			return "none"
		}
		return location
	}

	line("Enrichment configuration in effect")
	line("")
	switch {
	case eo.NoConfig:
		line("No configuration is read: --%s", flagNoConfig)
	case eo.result == nil:
		line("No configuration was read.")
	default:
		organization := found(eo.result.Organization)
		if eo.NoOrgConfig {
			organization = "not read: --" + flagNoOrgConfig
		}
		line("Read from:")
		line("  organization: %s", organization)
		line("  repository:   %s", found(eo.result.Repository))
		if len(eo.result.Warnings) > 0 {
			line("")
			line("Notes:")
			for _, warning := range eo.result.Warnings {
				line("  - %s", warning)
			}
		}
	}

	if eo.target != nil && len(eo.target.Variables) > 0 {
		line("")
		line("Variables of the repository (those of a component depend on the")
		line("component a value is written on):")
		for _, name := range enrich.Variables() {
			value := eo.target.Variables[name]
			switch {
			case !isRepositoryVariable(name):
				continue
			case value == "":
				line("  %-16s (empty: values using it are not written)", name)
			default:
				line("  %-16s %s", name, value)
			}
		}
	}

	var effective []byte
	if eo.result != nil {
		var err error
		if effective, err = eo.result.Effective(); err != nil {
			return err
		}
	}
	line("")
	switch {
	case effective == nil:
		line("There is no configuration: nothing is written on the SBOMs.")
	case eo.result.RepositoryConfig != nil && eo.result.OrganizationConfig != nil:
		line("The repository's configuration merged over the organization's. Each")
		line("value says where it came from.")
	default:
		line("Only one configuration was read: all of it comes from there.")
	}
	if effective != nil {
		out.WriteString("\n")
		out.Write(effective)
	}
	_, err := io.WriteString(w, out.String())
	return err
}

// isRepositoryVariable says if a variable is one of the repository and
// its revision, and not of a component.
func isRepositoryVariable(name string) bool {
	return slices.Contains(repositoryVariableNames, name)
}

// repositoryVariableNames are the variables of the repository and its
// revision, which a load reads once, in the order they are shown.
var repositoryVariableNames = []string{
	enrich.VarHost, enrich.VarOwner, enrich.VarRepository, enrich.VarRepositoryPath, enrich.VarRepositoryURL,
	enrich.VarCommit, enrich.VarCommitShort, enrich.VarCommitDate, enrich.VarCommitYear,
	enrich.VarVersion, enrich.VarTag,
}
