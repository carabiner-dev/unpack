// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"database/sql"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestSQLiteDriver checks that the command links in the driver the rpm
// decomposer reads SQLite databases with. Without it every image of a
// recent RPM distribution fails to scan.
func TestSQLiteDriver(t *testing.T) {
	t.Parallel()
	require.Contains(t, sql.Drivers(), "sqlite")
}
