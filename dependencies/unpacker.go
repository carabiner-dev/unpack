// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package dependencies

import (
	"context"
	"errors"
	"fmt"
	"maps"

	"github.com/protobom/protobom/pkg/sbom"

	api "github.com/carabiner-dev/unpack/api/v1"
	"github.com/carabiner-dev/unpack/internal/logging"
	"github.com/carabiner-dev/unpack/source/composer"
	"github.com/carabiner-dev/unpack/source/conan"
	"github.com/carabiner-dev/unpack/source/golang"
	"github.com/carabiner-dev/unpack/source/gradle"
	"github.com/carabiner-dev/unpack/source/maven"
	"github.com/carabiner-dev/unpack/source/npm"
	"github.com/carabiner-dev/unpack/source/nuget"
	"github.com/carabiner-dev/unpack/source/python"
	"github.com/carabiner-dev/unpack/source/ruby"
	"github.com/carabiner-dev/unpack/source/rust"
	"github.com/carabiner-dev/unpack/source/swift"
)

var ErrMultipleCodebases = errors.New("multiple codebases found")

// Ensure the codebase unpacker satisfies the unified Unpacker interface.
var _ api.Unpacker = (*Unpacker)(nil)

// Register the codebase unpacker so that subjects of type "codebase" (see the
// Codebase subject in codebase.go) are routed here by the registry.
func init() {
	api.RegisterUnpacker("codebase", func() api.Unpacker { return NewUnpacker() })
}

func NewUnpacker() *Unpacker {
	return &Unpacker{
		Options:   DefaultOptions,
		impl:      &defaultImplementation{},
		available: maps.Clone(optionalDecomposers),
		decomposers: map[string]api.Decomposer{
			"rust":   rust.New(),
			"golang": golang.New(),
			"npm":    npm.New(),
			"python": python.New(),
			"php":    composer.New(),
			"ruby":   ruby.New(),
			"maven":  maven.New(),
			"conan":  conan.New(),
			"swift":  swift.New(),
			"nuget":  nuget.New(),
			"gradle": gradle.New(),
		},
	}
}

type Options struct {
	// FailOnSingleMulti makes Unpacker return an error on calls that return a
	// single nodelist but obtain more than one from the configured decomposers.
	// This can happen when a directory contains code for more than one language
	// or multiple projects in the same directory.
	//
	// By default this is on as turning it off causes unpacker to behave in a
	// non-deterministic way as it can return different data depending on the
	// order of the configured decomposers
	FailOnSingleMulti bool

	// IndexFiles instructs the unpacker to add all files to the resulting
	// nodelist after running source decomposers in a directory. This runs
	// the file decomposer indexer which will hash all files in the source
	// directory.
	IndexFiles bool

	// ReadGitVersion instructs the unpacker to read the current version from
	// the git history and pass it to the decomposers to use as the version
	// for the root nodes.
	ReadGitVersion bool

	// Decomposers switches decomposers on or off by name, the name of
	// the language as codebase IDs have it (golang, npm, ...). A
	// decomposer that runs by default is left out with false; one that
	// only runs when asked for is brought in with true. Names not listed
	// keep their default, and a name the unpacker does not know is an
	// error when the unpacker runs. See DecomposerNames.
	Decomposers map[string]bool

	// ReadLicenseFile instructs the unpacker to read the license of a
	// codebase from its license file (LICENSE, COPYING, ...) when the
	// decomposer found none: a root node the manifest declares no license
	// for takes the one the file's text is recognized as. The file is
	// looked for in the codebase's directory and then in those above it,
	// up to the root of the git repository it is in.
	ReadLicenseFile bool

	// IgnorePatterns are additional paths to ignore, as gitignore-style
	// patterns. They apply both when detecting codebases and when
	// cataloging files into the SBOM.
	IgnorePatterns []string

	// UseGitIgnore instructs the unpacker to honor the project's .gitignore
	// when cataloging files into the SBOM (see IndexFiles). It does not
	// affect codebase detection: a codebase is found even when its lock or
	// manifest is gitignored, as Composer libraries routinely do.
	UseGitIgnore bool

	// CodebaseFilter filters to a specific codebase by ID (e.g., "golang:services/api";
	// the older "golang:./services/api" is accepted too).
	// If empty, all codebases are included.
	CodebaseFilter string

	// Networking controls how much network access decomposers are allowed.
	// Defaults to NetworkEssential.
	Networking api.NetworkLevel

	// IncludeDev includes development/test dependencies.
	IncludeDev bool

	// IncludeBuild includes build tool dependencies.
	IncludeBuild bool

	// IncludeOptional includes optional dependencies.
	IncludeOptional bool

	// Platform is the platform dependency data is resolved for, as
	// os[/arch] in Go's vocabulary. Empty means the platform unpack runs
	// on. See api.DecomposerOptions.Platform.
	Platform string

	// Drivers carries decomposer-specific options to the decomposers that
	// take them. Every extraction receives all of them; a decomposer only
	// ever reads its own.
	Drivers []DriverConfig
}

// DriverConfig pairs a decomposer with the options to hand it. The
// decomposer is only a key: any instance of the right type addresses the
// one the unpacker runs.
type DriverConfig struct {
	Decomposer api.Decomposer
	Options    any
}

var DefaultOptions = Options{
	FailOnSingleMulti: true,
	ReadGitVersion:    true,
	ReadLicenseFile:   true,
	UseGitIgnore:      true,
	IndexFiles:        false,
}

type Sources struct {
	Paths     []string
	Artifacts []string
}

// Unpacker is the main tool to extract dependency data
type Unpacker struct {
	Options     Options
	impl        unpackerImplementation
	decomposers map[string]api.Decomposer

	// available are the decomposers that run only when switched on, by
	// name, each with how to make one (see Options.Decomposers).
	available map[string]func() api.Decomposer
}

// Extract reads dependency data from a subject. The dependencies unpacker
// handles codebase subjects: it scans the subject's path for codebases and runs
// the configured decomposers over them, returning the resulting nodelists.
func (unpacker *Unpacker) Extract(ctx context.Context, subject api.DecomposableSubject) ([]*sbom.NodeList, error) {
	extractions, err := unpacker.Extractions(ctx, subject)
	return api.NodeLists(extractions), err
}

var _ api.ExtractionUnpacker = (*Unpacker)(nil)

// Extractions is Extract, returning with each nodelist the context its
// decomposer reads in.
func (unpacker *Unpacker) Extractions(ctx context.Context, subject api.DecomposableSubject) ([]*api.Extraction, error) {
	if subject == nil {
		return nil, fmt.Errorf("dependencies unpacker received a nil subject")
	}
	cb, ok := subject.(*Codebase)
	if !ok {
		return nil, fmt.Errorf(
			"dependencies unpacker cannot process subject of type %q", subject.DecomposableType(),
		)
	}
	return unpacker.extractSources(ctx, Sources{Paths: []string{cb.Path}})
}

// extractSources launches the analyzers in the given sources and returns the
// resulting nodelists, each with the context its decomposer reads in.
func (unpacker *Unpacker) extractSources(ctx context.Context, sources Sources) ([]*api.Extraction, error) {
	// Index the specified directories
	codeIndices, err := unpacker.impl.IndexPaths(ctx, &unpacker.Options, sources)
	if err != nil {
		return nil, fmt.Errorf("indexing codebases: %w", err)
	}

	decomposers, err := unpacker.activeDecomposers()
	if err != nil {
		return nil, err
	}

	codebases, err := unpacker.impl.ScanPaths(ctx, &unpacker.Options, decomposers, codeIndices)
	if err != nil {
		return nil, fmt.Errorf("scaning for codebases: %w", err)
	}

	// Apply codebase filter if specified
	if unpacker.Options.CodebaseFilter != "" {
		codebases, err = unpacker.filterCodebases(codebases, sources.Paths)
		if err != nil {
			return nil, fmt.Errorf("filtering codebases: %w", err)
		}
	}

	// Each codebase is extracted on its own, so that its roots can be
	// told which codebase they are.
	base := "."
	if len(sources.Paths) > 0 {
		base = sources.Paths[0]
	}
	extractions := []*api.Extraction{}
	for decomposer, paths := range codebases {
		for _, absPath := range paths {
			read, err := unpacker.impl.ExtractCodeBases(
				ctx, &unpacker.Options, map[api.Decomposer][]string{decomposer: {absPath}},
			)
			if err != nil {
				return nil, fmt.Errorf("extracting data from codebases: %w", err)
			}
			id, err := unpacker.codebaseID(decomposer, base, absPath)
			if err != nil {
				return nil, err
			}
			for _, extraction := range read {
				for _, root := range extraction.NodeList.GetRootNodes() {
					api.SetCodebase(root, id)
				}
			}
			extractions = append(extractions, read...)
		}
	}
	return extractions, nil
}

// codebaseID is the id of the codebase a decomposer found at a path, as
// ListCodebases gives it: the decomposer's language and the path relative
// to the directory read, in the platform's canonical form.
func (unpacker *Unpacker) codebaseID(decomposer api.Decomposer, base, absPath string) (string, error) {
	language := ""
	for lang, d := range unpacker.decomposers {
		if d == decomposer {
			language = lang
			break
		}
	}
	relPath, err := unpacker.impl.RelativePath(base, absPath)
	if err != nil {
		return "", fmt.Errorf("computing relative path: %w", err)
	}
	canonical, err := CanonicalCodebasePath(relPath)
	if err != nil {
		return "", fmt.Errorf("canonicalizing %q: %w", relPath, err)
	}
	id, err := GenerateCodebaseID(language, canonical)
	if err != nil {
		return "", fmt.Errorf("naming codebase at %q: %w", relPath, err)
	}
	return id, nil
}

// filterCodebases filters the codebase map to only include the codebase matching the filter ID.
func (unpacker *Unpacker) filterCodebases(codebases map[api.Decomposer][]string, basePaths []string) (map[api.Decomposer][]string, error) {
	filterLang, filterPath, err := ParseCodebaseID(unpacker.Options.CodebaseFilter)
	if err != nil {
		return nil, fmt.Errorf("parsing codebase filter: %w", err)
	}

	// Build reverse lookup from decomposer to language name
	decomposerToLanguage := make(map[api.Decomposer]string)
	for lang, d := range unpacker.decomposers {
		decomposerToLanguage[d] = lang
	}

	// Determine the base path for relative path calculations
	basePath := "."
	if len(basePaths) > 0 {
		basePath = basePaths[0]
	}

	filtered := make(map[api.Decomposer][]string)
	found := false

	for decomposer, paths := range codebases {
		language := decomposerToLanguage[decomposer]
		if language != filterLang {
			continue
		}

		for _, absPath := range paths {
			relPath, err := unpacker.impl.RelativePath(basePath, absPath)
			if err != nil {
				return nil, fmt.Errorf("computing relative path: %w", err)
			}
			// The filter's path is canonical (ParseCodebaseID); compare the
			// computed one in the same form.
			canonical, err := CanonicalCodebasePath(relPath)
			if err != nil {
				return nil, fmt.Errorf("canonicalizing %q: %w", relPath, err)
			}

			if canonical == filterPath {
				filtered[decomposer] = []string{absPath}
				found = true
				break
			}
		}
	}

	if !found {
		return nil, fmt.Errorf("codebase %q not found", unpacker.Options.CodebaseFilter)
	}

	return filtered, nil
}

// ExtractFromCodeBaseWithContext
func (unpacker *Unpacker) ExtractCodebase(path string) (*sbom.NodeList, error) {
	return unpacker.ExtractCodebaseWithContext(context.Background(), path)
}

// ExtractCodeBaseWithContext extracts data from a single directory.
func (unpacker *Unpacker) ExtractCodebaseWithContext(ctx context.Context, path string) (*sbom.NodeList, error) {
	extraction, err := unpacker.CodebaseExtraction(ctx, path)
	if err != nil || extraction == nil {
		return nil, err
	}
	return extraction.NodeList, nil
}

// CodebaseExtraction is ExtractCodebaseWithContext, returning with the
// nodelist the context its decomposer reads in. It returns nil when the
// directory holds no codebase.
func (unpacker *Unpacker) CodebaseExtraction(ctx context.Context, path string) (*api.Extraction, error) {
	extractions, err := unpacker.Extractions(ctx, &Codebase{Path: path})
	if err != nil {
		return nil, fmt.Errorf("extracting codebases: %w", err)
	}

	switch len(extractions) {
	case 0:
		return nil, nil
	case 1:
		return extractions[0], nil
	default:
		// Fail if FailOnSingleMulti is set:
		if unpacker.Options.FailOnSingleMulti {
			return nil, ErrMultipleCodebases
		}

		logging.FromContext(ctx).Warnf("%d codebases found, only returning the first", len(extractions))
		return extractions[0], nil
	}
}

func (unpacker *Unpacker) RegisterDecomposer(d api.Decomposer) {
	unpacker.decomposers[fmt.Sprintf("%T", d)] = d
}

// RegisterDecomposerAs registers a decomposer under a language name, the
// one codebase IDs carry (sbt:.), for decomposers that only run when the
// caller enables them.
func (unpacker *Unpacker) RegisterDecomposerAs(language string, d api.Decomposer) {
	unpacker.decomposers[language] = d
}

func (unpacker *Unpacker) UnregisterDecomposer(d api.Decomposer) {
	delete(unpacker.decomposers, fmt.Sprintf("%T", d))
}

// ListCodebases discovers and lists all codebases found in the given path.
func (unpacker *Unpacker) ListCodebases(ctx context.Context, path string) ([]CodebaseInfo, error) {
	// Index the specified path
	codeIndices, err := unpacker.impl.IndexPaths(ctx, &unpacker.Options, Sources{
		Paths: []string{path},
	})
	if err != nil {
		return nil, fmt.Errorf("indexing path: %w", err)
	}

	// Scan for codebases
	decomposers, err := unpacker.activeDecomposers()
	if err != nil {
		return nil, err
	}

	codebaseMap, err := unpacker.impl.ScanPaths(ctx, &unpacker.Options, decomposers, codeIndices)
	if err != nil {
		return nil, fmt.Errorf("scanning for codebases: %w", err)
	}

	// Build reverse lookup from decomposer to language name
	decomposerToLanguage := make(map[api.Decomposer]string)
	for lang, d := range unpacker.decomposers {
		decomposerToLanguage[d] = lang
	}

	// Convert to CodebaseInfo list
	var result []CodebaseInfo
	for decomposer, paths := range codebaseMap {
		language := decomposerToLanguage[decomposer]
		for _, absPath := range paths {
			// Calculate relative path
			relPath, err := unpacker.impl.RelativePath(path, absPath)
			if err != nil {
				return nil, fmt.Errorf("computing relative path: %w", err)
			}

			// The id and path are the platform's canonical ones.
			canonical, err := CanonicalCodebasePath(relPath)
			if err != nil {
				return nil, fmt.Errorf("canonicalizing %q: %w", relPath, err)
			}
			id, err := GenerateCodebaseID(language, canonical)
			if err != nil {
				return nil, fmt.Errorf("naming codebase at %q: %w", relPath, err)
			}
			result = append(result, CodebaseInfo{
				ID:       id,
				Language: language,
				Path:     canonical,
				AbsPath:  absPath,
			})
		}
	}

	return result, nil
}
