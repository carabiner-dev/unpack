// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package dependencies

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/protobom/protobom/pkg/sbom"
	"sigs.k8s.io/release-utils/helpers"

	api "github.com/carabiner-dev/unpack/api/v1"
	"github.com/carabiner-dev/unpack/code"
	"github.com/carabiner-dev/unpack/filesystem"
	"github.com/carabiner-dev/unpack/internal/git"
	"github.com/carabiner-dev/unpack/internal/logging"
)

type unpackerImplementation interface {
	// IndexPaths constructs an index of the code directories for easy
	// lookup of recognized files by decomposers
	IndexPaths(context.Context, *Options, Sources) (map[string]*code.PathIndex, error)

	// ScanPaths runs the indexed filesystems through the configured decomposers
	// to extract codebases, that is directories containing source code that
	// a decomposer can use to extract dependencies
	ScanPaths(context.Context, *Options, map[string]api.Decomposer, map[string]*code.PathIndex) (map[api.Decomposer][]string, error)

	// ExtractCodeBases runs the found codebases throuhg the decomposers and returns
	// the resulting nodelists, each with the context its decomposer reads in.
	ExtractCodeBases(context.Context, *Options, map[api.Decomposer][]string) ([]*api.Extraction, error)

	// RelativePath computes the relative path from base to target, with
	// forward slashes on every system.
	RelativePath(base, target string) (string, error)
}

type defaultImplementation struct{}

func (di *defaultImplementation) IndexPaths(
	ctx context.Context, opts *Options, src Sources,
) (map[string]*code.PathIndex, error) {
	indexer := code.Indexer{}
	ret := map[string]*code.PathIndex{}
	if src.Paths == nil {
		return ret, nil
	}
	for _, path := range src.Paths {
		// The index only serves codebase detection, so it never honors the
		// project's .gitignore: lock files are routinely ignored (a Composer
		// library does not commit its composer.lock) and the codebase is
		// still there. Options.UseGitIgnore governs cataloging files into
		// the SBOM, which happens in ExtractCodeBases.
		idx, err := indexer.CatalogDirectoriesWithContext(
			ctx,
			path, code.WithUseGitignore(false),
			code.WithExtraIgnorePattners(opts.IgnorePatterns),
		)
		if err != nil {
			return nil, fmt.Errorf("indexing %q: %w", path, err)
		}
		ret[path] = idx
	}
	return ret, nil
}

// gitDirectory returns the .git directory of the repository a codebase is
// in (see repositoryRoot), and nothing when it is in none or when its
// .git is a file, as that of a worktree or a submodule is: those are not
// read.
func gitDirectory(cbPath string) string {
	abs, err := filepath.Abs(cbPath)
	if err != nil {
		return ""
	}
	root := repositoryRoot(abs)
	if root == "" || !helpers.IsDir(filepath.Join(root, ".git")) {
		return ""
	}
	return filepath.Join(root, ".git")
}

// ScanPaths analyuses paths and returns a set of locations where codebases were
// found.
func (di *defaultImplementation) ScanPaths(
	ctx context.Context, opts *Options,
	decomposers map[string]api.Decomposer, indices map[string]*code.PathIndex,
) (map[api.Decomposer][]string, error) {
	ret := map[api.Decomposer][]string{}
	for _, d := range decomposers {
		if sd, ok := d.(api.SourceDecomposer); ok {
			for path, idx := range indices {
				locations, err := sd.FindCodeBases(idx)
				if err != nil {
					return nil, fmt.Errorf("finding codebases in %q: %w", path, err)
				}
				if len(locations) == 0 {
					continue
				}
				ret[d] = locations
			}
		}
	}
	return ret, nil
}

func (di *defaultImplementation) ExtractCodeBases(
	ctx context.Context, opts *Options, codebaseMap map[api.Decomposer][]string,
) ([]*api.Extraction, error) {
	ret := []*api.Extraction{}
	for d, codebases := range codebaseMap {
		for _, cbPath := range codebases {
			// If the codebase is in a git repo, compute the version from the
			// tag data. The repository is the one the codebase is in, at its
			// top or in a directory of it: the code of a subdirectory is at
			// the commit of its repository too.
			// The decomposer also gets what the history says about the
			// commit, to name it the way its ecosystem does when that is
			// not the form of the version computed here.
			var ver, hashHex string
			revision := &git.Revision{}
			if gitDir := gitDirectory(cbPath); opts.ReadGitVersion && gitDir != "" {
				var err error
				ver, hashHex, err = git.RepoVersion(gitDir)
				if err != nil {
					return nil, fmt.Errorf("reading version from repo: %w", err)
				}
				revision, err = git.HeadRevision(gitDir)
				if err != nil {
					return nil, fmt.Errorf("reading revision from repo: %w", err)
				}
			}

			dOpts := &api.DecomposerOptions{
				WorkDir:         cbPath,
				Version:         ver,
				CommitHash:      hashHex,
				CommitTime:      revision.Time,
				Tags:            revision.Tags,
				AncestorTags:    revision.AncestorTags,
				Networking:      opts.Networking,
				Platform:        opts.Platform,
				IncludeDev:      opts.IncludeDev,
				IncludeBuild:    opts.IncludeBuild,
				IncludeOptional: opts.IncludeOptional,
			}
			for _, driver := range opts.Drivers {
				dOpts.SetDriverOptions(driver.Decomposer, driver.Options)
			}

			nl, err := api.ExtractWithContext(ctx, d, dOpts)
			if err != nil {
				return nil, fmt.Errorf("from %q with %T: %w", cbPath, d, err)
			}

			// This should never happen but we need it to
			// prevent a panic below
			if len(nl.GetRootElements()) == 0 {
				return nil, fmt.Errorf("no root element found on resulting nodelist")
			}

			// What the manifest did not say of the license, the license
			// file may.
			if opts.ReadLicenseFile {
				applyLicenseFile(ctx, nl, cbPath)
			}

			// Index the source files if the options is set
			if opts.IndexFiles {
				if err := indexFiles(ctx, opts, nl, cbPath); err != nil {
					return nil, err
				}
			}
			extraction := api.NewExtraction(nl)
			extraction.AddContextOf(d)
			ret = append(ret, extraction)
		}
	}
	return ret, nil
}

// indexFiles lists the files under a directory in a node list, as the
// options say to read them, each named by its path from the directory.
// They hang from the first root of the list, which contains them.
func indexFiles(ctx context.Context, opts *Options, nl *sbom.NodeList, dir string) error {
	log := logging.FromContext(ctx)
	log.Debugf("indexing all files in %s", dir)
	fsd, err := filesystem.New()
	if err != nil {
		return fmt.Errorf("creating fs decomposer: %w", err)
	}
	fsd.Options.IgnorePatterns = append(fsd.Options.IgnorePatterns, opts.IgnorePatterns...)
	fsd.Options.NoGitignore = !opts.UseGitIgnore

	nlFiles, err := fsd.IndexFSWithContext(ctx, os.DirFS(dir))
	if err != nil {
		return fmt.Errorf("indexing filesystem: %w", err)
	}

	log.Debugf("read data from %d files", len(nlFiles.GetRootElements()))

	// Mix the resulting nodes into the code nodelist
	if err := nl.RelateNodeListAtID(nlFiles, nl.GetRootElements()[0], sbom.Edge_contains); err != nil {
		return fmt.Errorf("adding file nodes: %w", err)
	}
	return nil
}

// RelativePath computes the relative path from base to target, with
// forward slashes on every system.
// Returns "." for the root directory, otherwise returns the relative path without "./" prefix.
func (di *defaultImplementation) RelativePath(base, target string) (string, error) {
	absBase, err := filepath.Abs(base)
	if err != nil {
		return "", fmt.Errorf("getting absolute path for base: %w", err)
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", fmt.Errorf("getting absolute path for target: %w", err)
	}

	relPath, err := filepath.Rel(absBase, absTarget)
	if err != nil {
		return "", fmt.Errorf("computing relative path: %w", err)
	}

	// The path names a codebase, in its id and in what is said of it, the
	// same on every system: with forward slashes, also where the system
	// separates directories otherwise.
	return filepath.ToSlash(relPath), nil
}
