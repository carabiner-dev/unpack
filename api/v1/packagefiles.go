// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package v1

// PackageFiles is what the database of a distribution's package manager
// says of the files it installed. The system decomposers that read such a
// database return it (see system.DistributionOwner).
type PackageFiles struct {
	// Files are the paths of the files the installed packages own:
	// absolute, spelled as the database records them, directories left
	// out.
	Files []string

	// Complete is false when the database names a package whose file list
	// it does not have, as images trimmed down to a few packages' files
	// are made. The files of that package are then on the system with
	// nothing to tell them from those no package installed.
	Complete bool
}
