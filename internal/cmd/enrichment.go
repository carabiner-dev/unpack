// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/carabiner-dev/command"
	protosbom "github.com/protobom/protobom/pkg/sbom"
	"github.com/spf13/cobra"

	api "github.com/carabiner-dev/unpack/api/v1"
	"github.com/carabiner-dev/unpack/enrich"
	"github.com/carabiner-dev/unpack/internal/git"
	"github.com/carabiner-dev/unpack/release"
)

// enrichOptions is the options set of the enrichment configuration: the
// values a repository, and the organization it lives under, want written on
// the SBOMs generated for it (the enrich package). The configurations are
// read by default, from the file at the root of the repository and from the
// organization's repository; the flags turn that off or say where else to
// read them from.
type enrichOptions struct {
	config *command.OptionsSetConfig

	// NoConfig reads no configuration at all, NoOrgConfig none of the
	// organization.
	NoConfig    bool
	NoOrgConfig bool

	// ConfigPath and OrgConfigPath are where to read the repository's
	// configuration and the organization's from, in place of where they
	// are by default: a file, a URL or a VCS locator.
	ConfigPath    string
	OrgConfigPath string

	// givenOnly is set by the commands whose input is no repository (an
	// image, an artifact, an SBOM): nothing says where its configuration
	// would be, so none is looked for and only one that is given is read.
	givenOnly bool

	// quiet keeps the load from logging what it read and what it warns
	// of, for a command that shows it itself. result is all that the load
	// returned, kept for such a command.
	quiet  bool
	result *enrich.Loaded

	// loaded is the configuration of the run and target what it is applied
	// with, once read. Both are nil when there is none.
	loaded *enrich.Config
	target *enrich.Target
}

var _ command.OptionsSet = (*enrichOptions)(nil)

const (
	flagNoConfig    = "no-config"
	flagNoOrgConfig = "no-org-config"
	flagConfig      = "config"
	flagOrgConfig   = "org-config"
)

// Config returns the flag configuration of the enrichment options.
func (eo *enrichOptions) Config() *command.OptionsSetConfig {
	if eo.config == nil && eo.givenOnly {
		const given = ": a file, a URL or a VCS locator (git+https://host/org/repo@ref#path). None is read unless given; its repository variables are those of the git repository the command runs in"
		eo.config = &command.OptionsSetConfig{
			Flags: map[string]command.FlagConfig{
				flagConfig: {
					Long: flagConfig,
					Help: "enrichment configuration to write on the top level components of the output" + given,
				},
				flagOrgConfig: {
					Long: flagOrgConfig,
					Help: "enrichment configuration of the organization, the base of the one given with --" + flagConfig + given,
				},
			},
		}
	}
	if eo.config == nil {
		eo.config = &command.OptionsSetConfig{
			Flags: map[string]command.FlagConfig{
				flagNoConfig: {
					Long: flagNoConfig,
					Help: "do not read the enrichment configuration of the repository (" + enrich.RepositoryFile + ") nor its organization's",
				},
				flagNoOrgConfig: {
					Long: flagNoOrgConfig,
					Help: "do not read the enrichment configuration of the organization (" + enrich.OrganizationFile + " in its " + enrich.OrganizationRepository + " repository)",
				},
				flagConfig: {
					Long: flagConfig,
					Help: "enrichment configuration to read in place of the repository's " + enrich.RepositoryFile + ": a file, a URL or a VCS locator (git+https://host/org/repo@ref#path)",
				},
				flagOrgConfig: {
					Long: flagOrgConfig,
					Help: "enrichment configuration to read in place of the organization's: a file, a URL or a VCS locator",
				},
			},
		}
	}
	return eo.config
}

// AddFlags adds the enrichment flags to a command.
func (eo *enrichOptions) AddFlags(cmd *cobra.Command) {
	flags := cmd.PersistentFlags()
	flags.BoolVar(&eo.NoConfig, eo.Config().LongFlag(flagNoConfig), false, eo.Config().HelpText(flagNoConfig))
	flags.BoolVar(&eo.NoOrgConfig, eo.Config().LongFlag(flagNoOrgConfig), false, eo.Config().HelpText(flagNoOrgConfig))
	flags.StringVar(&eo.ConfigPath, eo.Config().LongFlag(flagConfig), "", eo.Config().HelpText(flagConfig))
	flags.StringVar(&eo.OrgConfigPath, eo.Config().LongFlag(flagOrgConfig), "", eo.Config().HelpText(flagOrgConfig))
}

// AddGivenFlags adds the enrichment flags of a command whose input is no
// repository: the ones naming a configuration to read. None is looked for,
// so there is nothing to turn off.
func (eo *enrichOptions) AddGivenFlags(cmd *cobra.Command) {
	eo.givenOnly = true
	flags := cmd.PersistentFlags()
	flags.StringVar(&eo.ConfigPath, eo.Config().LongFlag(flagConfig), "", eo.Config().HelpText(flagConfig))
	flags.StringVar(&eo.OrgConfigPath, eo.Config().LongFlag(flagOrgConfig), "", eo.Config().HelpText(flagOrgConfig))
}

// Validate refuses the flags that contradict each other.
func (eo *enrichOptions) Validate() error {
	var errs []error
	if eo.NoConfig && (eo.ConfigPath != "" || eo.OrgConfigPath != "") {
		errs = append(errs, fmt.Errorf("--%s reads no enrichment configuration: it cannot be given with --%s or --%s", flagNoConfig, flagConfig, flagOrgConfig))
	}
	if eo.NoOrgConfig && eo.OrgConfigPath != "" {
		errs = append(errs, fmt.Errorf("--%s cannot be given with --%s", flagNoOrgConfig, flagOrgConfig))
	}
	return errors.Join(errs...)
}

// ValidateEnrichmentFor refuses also a configuration given that has nowhere
// to go: the tree view shows none of it, so naming one with it is a
// mistake, as asking for external references is. A command that reads the
// repository's configuration by default just does not read it then.
func (eo *enrichOptions) ValidateEnrichmentFor(format string) error {
	errs := []error{eo.Validate()}
	if eo.givenOnly && (eo.ConfigPath != "" || eo.OrgConfigPath != "") && !slices.Contains(sbomFormats, format) {
		errs = append(errs, errors.New("an enrichment configuration can only be written when output set to SPDX or CycloneDX"))
	}
	return errors.Join(errs...)
}

// LoadEnrichment reads the enrichment configuration for the code under a
// directory: the one of the repository the directory is in and the one of
// the organization the repository lives under. Offline, nothing is fetched.
// For a command whose input is no repository, the directory is the one the
// command runs in: it is not looked in for a configuration, only the ones
// given are read, and its repository, when it is in one, is where the
// variables of the repository come from.
// What is read is kept to be applied to the run's outputs, and what of it
// the format they are written in does not keep is warned of.
func (eo *enrichOptions) LoadEnrichment(ctx context.Context, dir, format string, offline bool) error {
	eo.loaded, eo.target, eo.result = nil, nil, nil
	if eo.NoConfig || (eo.givenOnly && eo.ConfigPath == "" && eo.OrgConfigPath == "") {
		return nil
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("resolving %q: %w", dir, err)
	}

	// The repository's configuration is at the top of the repository,
	// wherever in it the directory read is. A directory in no repository
	// is looked in itself.
	target := &enrich.Target{ParseEntity: readEntity}
	opts := &enrich.LoadOptions{
		Dir: abs, Config: eo.ConfigPath, OrgConfig: eo.OrgConfigPath,
		NoOrg: eo.NoOrgConfig, Offline: offline,
	}
	if top, found := repositoryTop(abs); found {
		opts.Dir = top
		if rel, rerr := filepath.Rel(top, abs); rerr == nil && rel != "." {
			target.Path = filepath.ToSlash(rel)
		}
		if target.Variables, err = readEnrichmentVariables(top); err != nil {
			return err
		}
		opts.Host, opts.Owner = target.Variables[enrich.VarHost], target.Variables[enrich.VarOwner]
	}

	if eo.givenOnly {
		// The directory says nothing of the input: not where its
		// configuration is, nor its organization's, nor where its
		// codebases are.
		opts.Dir, opts.Host, opts.Owner, target.Path = "", "", "", ""
	}

	return eo.load(ctx, opts, target, format)
}

// load reads the configurations and keeps what they hold, with what it is
// applied with, saying what the user should know of it.
func (eo *enrichOptions) load(ctx context.Context, opts *enrich.LoadOptions, target *enrich.Target, format string) error {
	loaded, err := enrich.Load(ctx, opts)
	if err != nil {
		return err
	}
	eo.result = loaded
	if loaded.Config != nil {
		eo.loaded, eo.target = loaded.Config, target
	}
	if eo.quiet {
		return nil
	}
	for _, warning := range loaded.Warnings {
		cliLog().Warnf("enrichment configuration: %s", warning)
	}
	for _, location := range []string{loaded.Organization, loaded.Repository} {
		if location != "" {
			cliLog().Infof("read enrichment configuration from %s", location)
		}
	}
	if loaded.Config != nil {
		for _, warning := range formatLossWarnings(format, loaded.Config) {
			cliLog().Warnf("enrichment configuration: %s", warning)
		}
	}
	return nil
}

// repositoryFileReader reads a file of a repository on a forge, at a
// revision or at its default branch (release.ReadFile).
type repositoryFileReader func(ctx context.Context, ref *release.Reference, revision, filePath string) ([]byte, error)

// LoadReleaseEnrichment reads the enrichment configuration for a release:
// the one of its repository, as it was at the tag the release was cut from,
// and the one of the organization the repository lives under, both through
// the API of the forge. The tag and the commit are those of the release as
// it was read, which a reference to the latest release does not say. Its
// variables are the ones a release has: where the repository lives, the tag,
// which is also the version, and the commit, but not when it was committed.
func (eo *enrichOptions) LoadReleaseEnrichment(ctx context.Context, format string, ref *release.Reference, tag, commit string, read repositoryFileReader) error {
	eo.loaded, eo.target = nil, nil
	if eo.NoConfig || ref == nil {
		return nil
	}
	if read == nil {
		read = release.ReadFile
	}
	source := func(repo *release.Reference, revision, filePath string) *enrich.Source {
		location := repo.RepoURL() + " " + filePath
		if revision != "" {
			location = repo.RepoURL() + "@" + revision + " " + filePath
		}
		return &enrich.Source{
			Location: location,
			Read: func(ctx context.Context) ([]byte, error) {
				data, err := read(ctx, repo, revision, filePath)
				if errors.Is(err, release.ErrFileNotFound) {
					return nil, fmt.Errorf("%w: %s", enrich.ErrNotFound, location)
				}
				return data, err
			},
		}
	}

	revision := &git.Revision{Commit: commit}
	if tag != "" {
		revision.Tags = []string{tag}
	}
	target := &enrich.Target{
		ParseEntity: readEntity,
		Variables:   enrichmentVariables(ref.RepoURL(), tag, revision),
	}
	opts := &enrich.LoadOptions{
		Config: eo.ConfigPath, OrgConfig: eo.OrgConfigPath, NoOrg: eo.NoOrgConfig,
		RepositorySource: source(ref, tag, enrich.RepositoryFile),
	}
	// The organization is the outermost group the repository is under, and
	// its configuration is at the default branch of its own repository.
	if owner, _, found := strings.Cut(ref.Repo, "/"); found && owner != "" {
		org := &release.Reference{Forge: ref.Forge, Host: ref.Host, Repo: owner + "/" + enrich.OrganizationRepository}
		opts.OrganizationSource = source(org, "", enrich.OrganizationFile)
	}
	return eo.load(ctx, opts, target, format)
}

// Enrich writes the configured values on the top level components of a
// node list. Without a configuration it does nothing.
func (eo *enrichOptions) Enrich(nl *protosbom.NodeList) error {
	if eo.loaded == nil {
		return nil
	}
	warnings, err := eo.loaded.Apply(nl, eo.target)
	for _, warning := range warnings {
		cliLog().Warnf("enrichment configuration: %s", warning)
	}
	if err != nil {
		return fmt.Errorf("enrichment configuration: %w", err)
	}
	return nil
}

// EnrichDocument returns what the configuration sets on the document: its
// comment, and its authors unless some were given (those of the command
// line stand in place of the configured ones).
func (eo *enrichOptions) EnrichDocument(given []*protosbom.Person) ([]documentOption, error) {
	if eo.loaded == nil {
		return nil, nil
	}
	comment, authors, warnings, err := eo.loaded.DocumentValues(eo.target)
	for _, warning := range warnings {
		cliLog().Warnf("enrichment configuration: %s", warning)
	}
	if err != nil {
		return nil, fmt.Errorf("enrichment configuration: %w", err)
	}

	var opts []documentOption
	if comment != "" {
		opts = append(opts, withComment(comment))
	}
	if len(given) == 0 && len(authors) > 0 {
		people := make([]*protosbom.Person, 0, len(authors))
		for _, author := range authors {
			person, err := readEntity(author)
			if err != nil {
				return nil, fmt.Errorf("enrichment configuration: document: authors: %q: %w", author, err)
			}
			people = append(people, person)
		}
		opts = append(opts, withAuthors(people))
	}
	return opts, nil
}

// DocumentOptions returns what a document is written with: the authors
// given, the contexts its data was read in and what the configuration sets
// on it.
func (eo *enrichOptions) DocumentOptions(authors []*protosbom.Person, contexts []api.GenerationContext) ([]documentOption, error) {
	configured, err := eo.EnrichDocument(authors)
	if err != nil {
		return nil, err
	}
	return append([]documentOption{withAuthors(authors), withContexts(contexts)}, configured...), nil
}

// repositoryTop returns the top of the git repository a directory is in:
// the directory itself or the nearest one above it that holds a .git
// directory.
func repositoryTop(abs string) (top string, found bool) {
	top = abs
	for {
		if info, err := os.Stat(filepath.Join(top, ".git")); err == nil && info.IsDir() {
			return top, true
		}
		parent := filepath.Dir(top)
		if parent == top {
			return "", false
		}
		top = parent
	}
}

// readEnrichmentVariables reads from the repository at a directory the
// values of the variables an enrichment configuration can reference.
func readEnrichmentVariables(top string) (map[string]string, error) {
	version, _, err := git.RepoVersion(top)
	if err != nil {
		return nil, fmt.Errorf("reading the version of the repository: %w", err)
	}
	remote, err := git.RemoteURL(top)
	if err != nil {
		return nil, err
	}
	revision, err := git.HeadRevision(top)
	if err != nil {
		return nil, fmt.Errorf("reading the revision of the repository: %w", err)
	}
	return enrichmentVariables(remote, version, revision), nil
}

// enrichmentVariables are the values of the variables of a repository and
// the revision it is at. A repository with no origin has none of the
// variables that say where it lives.
func enrichmentVariables(remote, version string, revision *git.Revision) map[string]string {
	vars := map[string]string{enrich.VarVersion: version}

	if u, err := url.Parse(remote); err == nil && u.Hostname() != "" {
		repoPath := strings.TrimSuffix(strings.Trim(u.Path, "/"), ".git")
		vars[enrich.VarHost] = strings.ToLower(u.Hostname())
		vars[enrich.VarRepositoryURL] = strings.TrimSuffix(strings.TrimSuffix(remote, "/"), ".git")
		vars[enrich.VarRepositoryPath] = repoPath
		if repoPath != "" {
			vars[enrich.VarRepository] = path.Base(repoPath)
			if owner := path.Dir(repoPath); owner != "." {
				vars[enrich.VarOwner] = owner
			}
		}
	}

	if revision != nil {
		vars[enrich.VarCommit] = revision.Commit
		vars[enrich.VarCommitShort] = revision.Commit
		if len(revision.Commit) > 7 {
			vars[enrich.VarCommitShort] = revision.Commit[:7]
		}
		if !revision.Time.IsZero() {
			vars[enrich.VarCommitDate] = revision.Time.UTC().Format("2006-01-02")
			vars[enrich.VarCommitYear] = revision.Time.UTC().Format("2006")
		}
		// The tag is the one the version comes from when the commit
		// carries several, and the last of them otherwise.
		switch {
		case slices.Contains(revision.Tags, version):
			vars[enrich.VarTag] = version
		case len(revision.Tags) > 0:
			vars[enrich.VarTag] = revision.Tags[len(revision.Tags)-1]
		}
	}
	return vars
}
