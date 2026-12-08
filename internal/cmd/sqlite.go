// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	// The rpm decomposer reads the databases of recent RPM distributions
	// (RHEL 9, Fedora 33 and later), which are in SQLite, through the
	// database/sql driver named "sqlite" and links none in: only one
	// driver can hold the name in a program, so the choice is left to
	// each program. This is the command's.
	_ "modernc.org/sqlite"
)
