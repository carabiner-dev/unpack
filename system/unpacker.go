// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package system

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"

	"github.com/protobom/protobom/pkg/sbom"

	api "github.com/carabiner-dev/unpack/api/v1"
	"github.com/carabiner-dev/unpack/system/apk"
	"github.com/carabiner-dev/unpack/system/composer"
	"github.com/carabiner-dev/unpack/system/deb"
	"github.com/carabiner-dev/unpack/system/python"
	"github.com/carabiner-dev/unpack/system/rpm"
)

// Ensure the system unpacker satisfies the unified Unpacker interface.
var _ api.Unpacker = (*Unpacker)(nil)

// Register the SystemPackages unpacker so that subjects of type "system" are
// routed here by the registry.
func init() {
	api.RegisterUnpacker(SubjectType, func() api.Unpacker { return NewUnpacker() })
}

// Options configures the SystemPackages unpacker.
type Options struct {
	// IncludeFiles instructs system decomposers to emit a Node for every file
	// installed by each package, related to the package via a "contains"
	// edge. Off by default because it can multiply node count by a large
	// factor (a typical RHEL system has ~10⁵ files).
	IncludeFiles bool
}

// DefaultOptions is the zero-value configuration used by NewUnpacker.
var DefaultOptions = Options{}

// NewUnpacker returns a SystemPackages unpacker pre-loaded with the default
// system decomposers.
func NewUnpacker() *Unpacker {
	return &Unpacker{
		Options: DefaultOptions,
		decomposers: map[string]SystemDecomposer{
			"rpm":      rpm.New(),
			"deb":      deb.New(),
			"apk":      apk.New(),
			"python":   python.New(),
			"composer": composer.New(),
		},
	}
}

// Unpacker is the SystemPackages unpacker. It runs each configured
// SystemDecomposer against the subject's filesystem and aggregates the
// resulting NodeLists.
type Unpacker struct {
	Options     Options
	decomposers map[string]SystemDecomposer
}

// Extract reads installed-package data from the given system subject. Each
// decomposer that produces a NodeList contributes one entry to the result; a
// decomposer that doesn't find its database returns (nil, nil) and is
// skipped.
func (u *Unpacker) Extract(ctx context.Context, subject api.DecomposableSubject) ([]*sbom.NodeList, error) {
	extractions, err := u.Extractions(ctx, subject)
	return api.NodeLists(extractions), err
}

var _ api.ExtractionUnpacker = (*Unpacker)(nil)

// Extractions is Extract, returning with each NodeList the context its
// decomposer reads in.
func (u *Unpacker) Extractions(_ context.Context, subject api.DecomposableSubject) ([]*api.Extraction, error) {
	extractions, _, err := u.read(subject, true, false)
	return extractions, err
}

// FileOwnership is what the package managers of a system say they
// installed.
type FileOwnership struct {
	// Files is the path of every file a package manager installed, sorted
	// and without duplicates, as the decomposers that implement FileOwner
	// report them: absolute, and not resolved against the system's
	// symlinks. It is empty for a system no package manager manages and
	// for one whose databases record no file lists.
	Files []string

	// Distribution reports whether the files of the distribution itself
	// are among them, all of them: a DistributionOwner listed the files of
	// every package it installed. A file in a system directory that is
	// not in Files then belongs to no package. Where it is false, Files
	// holds what language package managers installed and at most part of
	// the distribution, and says nothing about the rest of the system.
	Distribution bool
}

// OwnedFiles returns the Files of the system's FileOwnership.
func (u *Unpacker) OwnedFiles(ctx context.Context, subject api.DecomposableSubject) ([]string, error) {
	ownership, err := u.FileOwnership(ctx, subject)
	if ownership == nil {
		return nil, err
	}
	return ownership.Files, err
}

// FileOwnership asks the decomposers that implement FileOwner which files
// their package managers installed. A decomposer that fails does not stop
// the others; its error is returned with what they reported.
func (u *Unpacker) FileOwnership(_ context.Context, subject api.DecomposableSubject) (*FileOwnership, error) {
	_, ownership, err := u.read(subject, false, true)
	return ownership, err
}

// ExtractionsWithOwnership returns what Extractions and FileOwnership
// return, reading each database once where its decomposer can (see
// PackageFilesExtractor). A caller that needs both should ask for them
// here.
func (u *Unpacker) ExtractionsWithOwnership(
	_ context.Context, subject api.DecomposableSubject,
) ([]*api.Extraction, *FileOwnership, error) {
	return u.read(subject, true, true)
}

// read runs the decomposers over the subject for the packages, for the
// files their package managers installed, or for both. What was not asked
// for is returned nil. A decomposer that fails does not stop the others;
// its error is returned with what they reported.
func (u *Unpacker) read(
	subject api.DecomposableSubject, packages, files bool,
) ([]*api.Extraction, *FileOwnership, error) {
	if subject == nil {
		return nil, nil, fmt.Errorf("system unpacker received a nil subject")
	}
	s, ok := subject.(System)
	if !ok {
		return nil, nil, fmt.Errorf(
			"system unpacker cannot process subject of type %q", subject.DecomposableType(),
		)
	}

	src, err := s.FileSystem()
	if err != nil {
		return nil, nil, fmt.Errorf("opening system filesystem: %w", err)
	}

	opts := &api.DecomposerOptions{
		IncludeFiles: u.Options.IncludeFiles,
	}
	var extractions []*api.Extraction
	var ownership *FileOwnership
	if files {
		ownership = &FileOwnership{}
	}
	var errs []error
	var listed, partial bool
	for name, d := range u.decomposers {
		nl, owned, err := readDecomposer(d, src, opts, packages, files)
		if err != nil {
			errs = append(errs, fmt.Errorf("decomposer %q: %w", name, err))
			continue
		}
		if nl != nil {
			extraction := api.NewExtraction(nl)
			extraction.AddContextOf(d)
			extractions = append(extractions, extraction)
		}
		if owned == nil {
			continue
		}
		ownership.Files = append(ownership.Files, owned.Files...)
		if _, ok := d.(DistributionOwner); ok {
			listed = listed || len(owned.Files) > 0
			partial = partial || !owned.Complete
		}
	}
	if files {
		// A decomposer that failed may be the one that knows the
		// distribution.
		ownership.Distribution = listed && !partial && len(errs) == 0
		slices.Sort(ownership.Files)
		ownership.Files = slices.Compact(ownership.Files)
	}
	return extractions, ownership, errors.Join(errs...)
}

// readDecomposer asks one decomposer for its packages, for the files its
// package manager installed, or for both, in one read of its database
// where it can give both from one. The files are nil when they were not
// asked for, the decomposer does not report any, or its database is not
// there.
func readDecomposer(
	d SystemDecomposer, src fs.FS, opts *api.DecomposerOptions, packages, files bool,
) (nl *sbom.NodeList, owned *api.PackageFiles, err error) {
	if both, ok := d.(PackageFilesExtractor); ok && packages && files {
		return both.ExtractWithPackageFiles(src, opts)
	}
	if packages {
		if nl, err = d.ExtractFromFS(src, opts); err != nil {
			return nil, nil, err
		}
	}
	if !files {
		return nl, nil, nil
	}
	switch owner := d.(type) {
	case DistributionOwner:
		if owned, err = owner.PackageFiles(src, &api.DecomposerOptions{}); err != nil {
			return nil, nil, err
		}
	case FileOwner:
		paths, err := owner.OwnedFiles(src, &api.DecomposerOptions{})
		if err != nil {
			return nil, nil, err
		}
		if paths != nil {
			owned = &api.PackageFiles{Files: paths}
		}
	}
	return nl, owned, nil
}

// RegisterDecomposer adds a decomposer to the unpacker. The decomposer must
// implement SystemDecomposer; other decomposers are rejected silently to
// match the existing Unpacker interface (which can't return an error here).
func (u *Unpacker) RegisterDecomposer(d api.Decomposer) {
	sd, ok := d.(SystemDecomposer)
	if !ok {
		return
	}
	u.decomposers[fmt.Sprintf("%T", d)] = sd
}

// UnregisterDecomposer removes a decomposer from the unpacker.
func (u *Unpacker) UnregisterDecomposer(d api.Decomposer) {
	delete(u.decomposers, fmt.Sprintf("%T", d))
}
