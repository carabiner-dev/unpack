// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package system

import (
	"io/fs"

	"github.com/protobom/protobom/pkg/sbom"

	api "github.com/carabiner-dev/unpack/api/v1"
)

// SystemDecomposer extracts installed-package data from a system's
// filesystem. It extends api.Decomposer so decomposers can be registered
// through the shared registry while exposing a filesystem-aware Extract path
// that the SystemPackages unpacker uses.
//
// Implementations look for an installed-package database under the FS root
// (for RPM that is var/lib/rpm/...) and return its contents as a NodeList.
type SystemDecomposer interface {
	api.Decomposer

	// ExtractFromFS reads installed-package data from source and returns it as
	// a protobom NodeList. The FS root is the system's root, so paths are
	// looked up relative to it (e.g. "var/lib/rpm/Packages"). Returning
	// (nil, nil) means the decomposer's database is not present on this
	// system, which is not an error.
	ExtractFromFS(source fs.FS, opts *api.DecomposerOptions) (*sbom.NodeList, error)
}

// FileOwner is implemented by the system decomposers that read the database
// of a system's package manager and can say which files it installed.
type FileOwner interface {
	// OwnedFiles returns the path of every file the installed packages
	// own, in no particular order. Paths are absolute ("/usr/bin/ls") and
	// spelled as the database records them: a path that crosses a symlink
	// on the system, such as /bin on a merged-/usr distribution, is not
	// resolved. Directories are left out. Returning (nil, nil) means the
	// decomposer's database is not present, which is not an error; a
	// database that records no file lists returns none either.
	OwnedFiles(source fs.FS, opts *api.DecomposerOptions) ([]string, error)
}

// DistributionOwner is implemented by the FileOwner decomposers whose
// package manager installs the distribution itself (dpkg, apk, rpm), as
// opposed to the software of one language installed on top of it (pip,
// Composer). Only the former can say that a file in a system directory
// belongs to no package, and only when it knows the files of every package
// it installed.
type DistributionOwner interface {
	FileOwner

	// PackageFiles returns the files OwnedFiles does, saying also whether
	// the database has the file list of every installed package. Returns
	// (nil, nil) when the decomposer's database is not present.
	PackageFiles(source fs.FS, opts *api.DecomposerOptions) (*api.PackageFiles, error)
}

// PackageFilesExtractor is implemented by the DistributionOwner
// decomposers that return the packages and their files from one read of
// the database, for those whose database is costly to open, as rpm's is:
// it is copied out of the filesystem first.
type PackageFilesExtractor interface {
	DistributionOwner

	// ExtractWithPackageFiles returns what ExtractFromFS and PackageFiles
	// return, both nil when the decomposer's database is not present.
	ExtractWithPackageFiles(source fs.FS, opts *api.DecomposerOptions) (*sbom.NodeList, *api.PackageFiles, error)
}
