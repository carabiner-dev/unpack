// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/carabiner-dev/protograph"
	"github.com/fatih/color"
	"github.com/policylabs/signer"
	"github.com/spf13/cobra"

	api "github.com/carabiner-dev/unpack/api/v1"
	"github.com/carabiner-dev/unpack/dependencies"
	"github.com/carabiner-dev/unpack/internal/git"
	"github.com/carabiner-dev/unpack/source/python"
	"github.com/carabiner-dev/unpack/source/sbt"
)

const (
	// The SBOM formats the output can be written in. A bare name selects
	// the version of that standard unpack writes by default; SPDX 3 is a
	// name of its own so that a caller asking for "spdx" keeps getting the
	// SPDX 2.3 it has always got.
	formatSPDX  = "spdx"
	formatSPDX3 = "spdx3"
	formatCDX   = "cyclonedx"
	formatCDXS  = "cdx"
	formatTree  = "tree"
)

type extractOptions struct {
	formatOptions
	filesOptions
	stitchOptions
	extRefOptions
	entityOptions
	decomposerOptions
	enrichOptions
	IgnorePatterns       []string
	Path                 string
	Networking           string
	IgnoreExtraCodebases bool
	MultipleOutputs      bool
	Unified              bool
	IncludeDev           bool
	IncludeBuild         bool
	IncludeOptional      bool
	Codebases            []string
	OutputPath           string
	OutputPrefix         string
	Platform             string
	PythonVersion        string
	SbtSnapshot          string
}

var validFormats = []string{formatSPDX, formatSPDX3, formatCDX, formatCDXS, formatTree}

// sbomFormats are the formats that produce a document, as opposed to the
// tree view. Only these can be attested.
var sbomFormats = []string{formatSPDX, formatSPDX3, formatCDX, formatCDXS}

// Validates the options in context with arguments
func (ro *extractOptions) Validate() error {
	errs := []error{
		ro.formatOptions.Validate(),
		ro.filesOptions.Validate(),
		ro.stitchOptions.Validate(),
		ro.ValidateFor(ro.Format),
		ro.ValidateEntitiesFor(ro.Format),
		ro.ValidateDecomposers(),
		ro.enrichOptions.Validate(),
	}
	if ro.Path == "" {
		errs = append(errs, errors.New("path not defined"))
	}

	errs = append(errs, validateNetworking(ro.Networking))

	// The platform is os or os/arch: what each value may be is the
	// business of the ecosystems that read it, but the shape is not.
	if ro.Platform != "" {
		goos, goarch, hasArch := strings.Cut(ro.Platform, "/")
		if goos == "" || (hasArch && goarch == "") || strings.Contains(goarch, "/") {
			errs = append(errs, fmt.Errorf("invalid platform %q (want os or os/arch, as in linux/arm64)", ro.Platform))
		}
	}

	// One document of everything and one per codebase are different asks,
	// and a codebase picked out has nothing to be unified with.
	if ro.Unified && ro.MultipleOutputs {
		errs = append(errs, errors.New("cannot specify unified and multi at the same time"))
	}
	// Several codebases are several documents, or one of them together:
	// which, is for the caller to say.
	if len(ro.Codebases) > 1 && !ro.Unified && !ro.MultipleOutputs {
		errs = append(errs, errors.New("more than one codebase needs --multi or --unified"))
	}

	// Tree view can handle only one codebase
	if ro.Format == formatTree && ro.MultipleOutputs {
		errs = append(errs, errors.New("cannot specify multi and tree view at the same time"))
	}

	return errors.Join(errs...)
}

// AddFlags adds the subcommands flags
func (ro *extractOptions) AddFlags(cmd *cobra.Command) {
	ro.formatOptions.AddFlags(cmd)
	ro.filesOptions.AddFlags(cmd)
	ro.stitchOptions.AddFlags(cmd)
	ro.extRefOptions.AddFlags(cmd)
	ro.entityOptions.AddFlags(cmd)
	ro.enrichOptions.AddFlags(cmd)
	ro.AddDecomposerFlags(cmd)

	cmd.PersistentFlags().StringVarP(
		&ro.Path, "path", "p", ".", "path to the artifact to unpack",
	)

	cmd.PersistentFlags().StringSliceVarP(
		&ro.IgnorePatterns, "ignore", "i", []string{}, "path patterns to ignore from analysis and indexing",
	)

	cmd.PersistentFlags().StringVar(
		&ro.Networking, "networking", networkEssential,
		"network access level: essential (default), full, or disabled",
	)

	cmd.PersistentFlags().StringVar(
		&ro.Platform, "platform", "",
		"platform to resolve platform-conditional dependencies for, as os[/arch] (e.g. linux/arm64; default: the current platform)",
	)

	cmd.PersistentFlags().StringVar(
		&ro.PythonVersion, "python-version", "",
		"Python version to resolve dependencies for (default: the newest the lockfile supports)",
	)

	cmd.PersistentFlags().StringVar(
		&ro.SbtSnapshot, "sbt-snapshot", "",
		"GitHub dependency snapshot of an sbt build (written by sbt-dependency-submission) to read the build's dependencies from; enables the sbt decomposer",
	)

	cmd.PersistentFlags().BoolVar(
		&ro.IncludeDev, "include-dev", false, "include development/test dependencies",
	)

	cmd.PersistentFlags().BoolVar(
		&ro.IncludeBuild, "include-build", false, "include build tool dependencies",
	)

	cmd.PersistentFlags().BoolVar(
		&ro.IncludeOptional, "include-optional", false, "include optional dependencies",
	)

	cmd.PersistentFlags().BoolVar(
		&ro.IgnoreExtraCodebases, "ignore-other-codebases", false, "don't fail if more than one codebase found",
	)

	cmd.PersistentFlags().StringSliceVarP(
		&ro.Codebases, "codebase", "c", nil,
		"extract only a codebase by ID (e.g., 'golang:services/api'); with --multi or --unified, may be repeated",
	)

	cmd.PersistentFlags().BoolVar(
		&ro.MultipleOutputs, "multi", false, "extract all codebases independently",
	)

	cmd.PersistentFlags().BoolVar(
		&ro.Unified, "unified", false, "extract all codebases into one SBOM of the repository",
	)

	cmd.PersistentFlags().StringVarP(
		&ro.OutputPath, "output", "o", "", "directory to write the output to (defaults to STDOUT)",
	)

	cmd.PersistentFlags().StringVar(
		&ro.OutputPrefix, "output-prefix", "", "prefix to prepend to generated filenames before codebase id",
	)
}

func addExtract(parent *cobra.Command) {
	opts := &extractOptions{}

	extractCmd := &cobra.Command{
		Short: "read dependency data from codebases, artifacts and more",
		Long: fmt.Sprintf(`%s: dependency data extractor

Unpack extract takes a dependency source as an argument and applies a decomposer
to read its dependency data.

By default, dependencies are displayed as an ASCII tree in the terminal but 
the data can be exported as JSON or an SPDX or CycloneDX sbom.

Usage patterns:
  %[1]s extract /path/to/project           Extract from a specific path
  %[1]s extract golang:.                   Extract using codebase ID (path defaults to .)
  %[1]s extract --codebase=golang:.        Same as above, using flag
  %[1]s extract -c rust:tools/parser       Filter to specific codebase in current directory
  %[1]s extract --multi -f spdx            Extract all codebases as separate SPDX SBOMs
  %[1]s extract --multi -o sboms/          Write each codebase SBOM to a file in sboms/
  %[1]s extract --multi -o sboms/ --output-prefix myproject-
                                           Prepend "myproject-" to each output filename
  %[1]s extract --unified -f spdx          Extract all codebases into one SBOM
  %[1]s extract --unified -c golang:api -c npm:web
                                           One SBOM of those two codebases
  %[1]s extract --multi -c golang:api -c npm:web -o sboms/
                                           An SBOM of each of those two

With --unified the SBOM describes the repository at its commit, read from git
when the path is a repository, whether it holds one codebase or many. A
codebase at the top of the repository is the repository itself: its
dependencies are the repository's. One in a directory below is a component the
repository contains. Without it, the SBOM of a codebase describes the codebase.

When a codebase ID is provided (format: language:path), the search path defaults
to the current directory.

`, appname),
		Use:               "extract [flags] [path | codebase-id]",
		SilenceUsage:      false,
		PersistentPreRunE: initLogging,
		PreRunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				arg := args[0]
				// Check if the argument looks like a codebase ID
				// (contains a language, ":" and a relative path)
				if looksLikeCodebaseID(arg) {
					// Treat as codebase ID, default path to current directory
					opts.Codebases = append(opts.Codebases, arg)
				} else {
					// Treat as path
					opts.Path = arg
				}
			}

			// If --codebase is set but no path, default to current directory
			if len(opts.Codebases) > 0 && opts.Path == "" {
				opts.Path = "."
			}

			// Default to SPDX when --attest or --sign is used and
			// --format was not explicitly specified.
			opts.DefaultToSPDX(cmd)

			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := opts.Validate(); err != nil {
				return err
			}
			unpacker := dependencies.NewUnpacker()

			// Add all the source files from codebases
			unpacker.Options.IndexFiles = opts.Files

			// Add any extra paths to ignore
			unpacker.Options.IgnorePatterns = opts.IgnorePatterns
			///unpacker.Options.UseGitIgnore = opts.UseGitIgnore

			// If we only intend to extract a single codebase, and there are many,
			// we can ignore the others:
			unpacker.Options.FailOnSingleMulti = !opts.IgnoreExtraCodebases

			// The codebases asked for are picked out of the listing below:
			// each is then extracted on its own.

			// Set dependency inclusion options
			unpacker.Options.IncludeDev = opts.IncludeDev
			unpacker.Options.IncludeBuild = opts.IncludeBuild
			unpacker.Options.IncludeOptional = opts.IncludeOptional

			// Set the resolution target
			unpacker.Options.Platform = opts.Platform
			if opts.PythonVersion != "" {
				unpacker.Options.Drivers = append(unpacker.Options.Drivers, dependencies.DriverConfig{
					Decomposer: python.New(),
					Options:    &python.Options{PythonVersion: opts.PythonVersion},
				})
			}

			// sbt builds are only read from the snapshot sbt wrote of
			// them, so the decomposer only exists when given one.
			if opts.SbtSnapshot != "" {
				unpacker.RegisterDecomposerAs(sbtName, sbt.New(opts.SbtSnapshot))
			}

			// The decomposers the flags switch on or off, now that the
			// ones other flags bring in are there to be named.
			if err := opts.ApplyDecomposers(unpacker); err != nil {
				return err
			}

			unpacker.Options.Networking = networkLevel(opts.Networking)

			// Ensure the output directory exists when writing to files.
			// It is left readable to all: what is written there is to be
			// published, often by another step of a pipeline running as
			// someone else.
			if opts.OutputPath != "" {
				if err := os.MkdirAll(opts.OutputPath, os.FileMode(0o755)); err != nil { //nolint:gosec // G301: see above
					return fmt.Errorf("creating output directory: %w", err)
				}
			}

			codebases, err := unpacker.ListCodebases(cmd.Context(), opts.Path)
			if err != nil {
				return fmt.Errorf("listing codebases: %w", err)
			}

			// If specific codebases were requested, keep just those
			if len(opts.Codebases) > 0 {
				filtered, err := dependencies.SelectCodebases(codebases, opts.Codebases)
				if err != nil {
					if errors.Is(err, dependencies.ErrCodebaseNotFound) {
						return failListingCodebases(cmd, codebases, err.Error()+".", "Available codebases:")
					}
					return err
				}
				codebases = filtered
			}

			// Lets handle the cases here
			if len(codebases) == 0 {
				return errors.New("no codebases found in specified path")
			}

			if len(codebases) > 1 {
				if !opts.IgnoreExtraCodebases && !opts.MultipleOutputs && !opts.Unified {
					return failListingCodebases(cmd, codebases, "Multiple codebases found.",
						"Run unpack extract <codebase ID> (or unpack extract --multi or --unified with an SBOM format)")
				}
			}

			// What the repository and its organization configured to be
			// written on its SBOMs. The tree view shows none of it.
			if _, isSbom := opts.ProtobomFormat(); isSbom {
				if err := opts.LoadEnrichment(cmd.Context(), opts.Path, opts.Format, opts.Networking == networkDisabled); err != nil {
					return err
				}
			}

			// Create the signer once if --sign is enabled so that the
			// OIDC flow is not repeated for each codebase.
			var s *signer.Signer
			if opts.Sign {
				s = signer.NewSigner()
			}

			if opts.Unified {
				if err := handleUnified(cmd.Context(), opts, s, unpacker); err != nil {
					return err
				}
				opts.ReportUnused()
				return nil
			}

			for _, cb := range codebases {
				if err := handleCodeBase(cmd.Context(), opts, s, unpacker, cb.ID); err != nil {
					return err
				}
			}
			opts.ReportUnused()

			return nil
		},
	}

	opts.AddFlags(extractCmd)
	parent.AddCommand(extractCmd)
}

// errCodebaseSelection is returned when extract cannot tell which codebase
// to read: the one asked for is not there, or there are several and none
// was asked for.
var errCodebaseSelection = errors.New("no codebase selected")

// failListingCodebases fails the command with a message and the codebases
// there are to choose from.
//
// Both go to standard error. Standard output is where the SBOM goes, and
// is often a file: a listing written there would be taken for one. The
// command then fails without cobra printing the error or the usage a
// second time, which is what makes it exit with a status that is not
// zero.
func failListingCodebases(cmd *cobra.Command, codebases []dependencies.CodebaseInfo, message, hint string) error {
	stderr := cmd.ErrOrStderr()
	fmt.Fprintln(stderr)                                               //nolint:errcheck // nowhere to report a failed write to stderr
	fmt.Fprintf(stderr, "%s %s\n", color.RedString("Error:"), message) //nolint:errcheck // as above
	fmt.Fprintln(stderr, hint)                                         //nolint:errcheck // as above
	fmt.Fprintln(stderr)                                               //nolint:errcheck // as above
	if err := writeCodebasesTable(stderr, codebases); err != nil {
		return err
	}
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	return fmt.Errorf("%w: %s", errCodebaseSelection, message)
}

func handleCodeBase(ctx context.Context, opts *extractOptions, s *signer.Signer, unpacker *dependencies.Unpacker, id string) error {
	// Set the codebase filter to target this specific codebase and
	// extract using the base path (not the codebase ID).
	unpacker.Options.CodebaseFilter = id
	extraction, err := unpacker.CodebaseExtraction(ctx, opts.Path)
	if err != nil {
		// .. if it failed because there is more than one codebase,
		//  show the users the found codebases
		if errors.Is(err, dependencies.ErrMultipleCodebases) {
			fmt.Fprintf(os.Stderr, "%s Multiple codebases found:\n", color.RedString("Error:"))
			return listCodebases(ctx, &codebasesOptions{
				Path:           opts.Path,
				IgnorePatterns: opts.IgnorePatterns,
				Format:         codebasesFormatTable,
			})
		}
		return err
	}

	source, err := readSource(opts.Path)
	if err != nil {
		return err
	}
	return writeExtraction(opts, s, extraction, id, source)
}

// unifiedOutputID names the output of --unified where a codebase's id
// names that of one codebase.
const unifiedOutputID = "unified"

// handleUnified extracts every codebase under the path into one graph of
// the repository and writes it.
func handleUnified(ctx context.Context, opts *extractOptions, s *signer.Signer, unpacker *dependencies.Unpacker) error {
	repository, err := readRepository(opts.Path)
	if err != nil {
		return err
	}
	extraction, err := unpacker.UnifiedExtraction(ctx, opts.Path, repository, opts.Codebases...)
	if err != nil {
		return err
	}
	return writeExtraction(opts, s, extraction, unifiedOutputID, &attestedSource{Repository: repository, Unified: true})
}

// readSource says where the code under a path comes from, for what is
// attested about it: the git repository the path is in, at its top or
// above it, with its revision, and where in it the path is. A path in no
// repository has no source.
func readSource(dir string) (*attestedSource, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolving %q: %w", dir, err)
	}
	top, found := repositoryTop(abs)
	if !found {
		return nil, nil //nolint:nilnil // no repository is no source, and no error
	}

	source := &attestedSource{}
	if source.Repository.Version, source.Repository.Commit, err = git.RepoVersion(top); err != nil {
		return nil, fmt.Errorf("reading the version of the repository: %w", err)
	}
	if source.Repository.URL, err = git.RemoteURL(top); err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(top, abs)
	if err != nil {
		return nil, fmt.Errorf("locating %q in its repository: %w", dir, err)
	}
	if rel != "." {
		source.Path = filepath.ToSlash(rel)
	}
	return source, nil
}

// readRepository says which repository the path is, from git when it is
// one: its origin, the commit it is at and the version its tags give it.
// A path that is not a repository is named after its directory.
func readRepository(dir string) (dependencies.Repository, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return dependencies.Repository{}, fmt.Errorf("resolving %q: %w", dir, err)
	}
	repository := dependencies.Repository{}
	if _, serr := os.Stat(filepath.Join(abs, ".git")); serr == nil {
		if repository.Version, repository.Commit, err = git.RepoVersion(abs); err != nil {
			return repository, fmt.Errorf("reading the version of the repository: %w", err)
		}
		if repository.URL, err = git.RemoteURL(abs); err != nil {
			return repository, err
		}
	}
	if repository.URL == "" {
		repository.Name = filepath.Base(abs)
	}
	return repository, nil
}

// writeExtraction renders a graph as the options ask: stitched, with the
// entities and references given, in the format and to the place chosen. id
// names the output when it goes to a directory, and source says where the
// code came from, for the subjects of an attestation.
func writeExtraction(opts *extractOptions, s *signer.Signer, extraction *api.Extraction, id string, source *attestedSource) error {
	if extraction == nil || extraction.NodeList == nil {
		return errors.New("no dependency data found")
	}
	nodelist := extraction.NodeList
	if err := opts.Stitch(nodelist); err != nil {
		return fmt.Errorf("stitching supplemental SBOMs: %w", err)
	}
	// Where the code was read from is where to get it, which the
	// configuration may say otherwise.
	setDownloadLocations(nodelist, source)

	// The configured values first, so what the command line gives stands
	// over them.
	if err := opts.Enrich(nodelist); err != nil {
		return err
	}
	opts.Apply(nodelist)
	opts.ApplySupplier(nodelist)

	format, isSbom := opts.ProtobomFormat()
	if !isSbom {
		pg := protograph.New()
		if err := pg.GraphNodeList(nodelist); err != nil {
			return err
		}
		return nil
	}

	// Determine the output writer. When an output directory is set,
	// write each codebase to its own file. Otherwise write to stdout.
	var wr io.WriteCloser
	if opts.OutputPath != "" {
		filename := codebaseOutputFilename(opts, id)
		p := filepath.Join(opts.OutputPath, filename)
		f, err := os.Create(p)
		if err != nil {
			return fmt.Errorf("creating output file %s: %w", p, err)
		}
		defer func() {
			if cerr := f.Close(); cerr != nil {
				fmt.Fprintf(os.Stderr, "error closing %s: %v\n", p, cerr)
			}
		}()
		wr = f
		fmt.Fprintf(os.Stderr, "%s\n", p)
	} else {
		wr = os.Stdout
	}

	// In what context the codebase was read is its decomposer's to say.
	configured, err := opts.EnrichDocument(opts.DocumentAuthors())
	if err != nil {
		return err
	}
	document := append([]documentOption{withAuthors(opts.DocumentAuthors()), withContexts(extraction.Contexts)}, configured...)
	switch {
	case opts.Sign:
		err = nodeListToSignedAttestation(s, wr, format, nodelist, source, document...)
	case opts.Attest:
		err = nodeListToAttestation(wr, format, nodelist, source, document...)
	default:
		err = nodeListToSbom(wr, format, nodelist, document...)
	}

	if err != nil {
		return fmt.Errorf("rendering SBOM: %w", err)
	}
	return nil
}

// codebaseOutputFilename generates the output filename for a codebase ID.
// The ID (e.g. "golang:source/api") is sanitized by replacing colons and
// slashes with dashes and the appropriate extension is appended.
func codebaseOutputFilename(opts *extractOptions, id string) string {
	// Determine extension from format. SPDX 3 gets an extension of its own
	// for the same reason it gets a format name of its own: it is a different
	// model, and a consumer picking files off disk has to be able to tell the
	// two apart without opening them.
	var ext string
	switch opts.Format {
	case formatSPDX:
		ext = ".spdx.json"
	case formatSPDX3:
		ext = ".spdx3.json"
	case formatCDXS, formatCDX:
		ext = ".cdx.json"
	default:
		ext = ".json"
	}

	// Sanitize the codebase ID: replace colons and slashes with dashes
	sanitized := strings.ReplaceAll(id, ":", "-")
	sanitized = strings.ReplaceAll(sanitized, "/", "-")

	// Strip trailing dash from IDs like "golang:." which become "golang-."
	sanitized = strings.TrimSuffix(sanitized, "-.")
	sanitized = strings.TrimSuffix(sanitized, ".")

	return opts.OutputPrefix + sanitized + ext
}

// looksLikeCodebaseID checks if the argument appears to be a codebase ID.
// A codebase ID has the format "language:path" where language is a known decomposer.
func looksLikeCodebaseID(arg string) bool {
	language, path, found := strings.Cut(arg, ":")
	if !found {
		return false
	}

	// Must have both language and path parts
	if language == "" || path == "" {
		return false
	}

	return true
}
