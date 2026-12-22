// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// uncomment removes the "#" from the settings of a scaffold, leaving its
// explanations: a setting has no space after its "#".
func uncomment(t *testing.T, text string, only func(setting string) bool) string {
	t.Helper()
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		trimmed := strings.TrimLeft(line, " ")
		if len(trimmed) < 2 || trimmed[0] != '#' || trimmed[1] == ' ' {
			continue
		}
		if only != nil && !only(trimmed[1:]) {
			continue
		}
		lines[i] = line[:len(line)-len(trimmed)] + trimmed[1:]
	}
	return strings.Join(lines, "\n")
}

func TestScaffold(t *testing.T) {
	t.Parallel()
	for _, organization := range []bool{false, true} {
		text := string(Scaffold(organization))

		// As written it is a configuration, of nothing.
		conf, err := Parse([]byte(text))
		require.NoError(t, err)
		fields, types := conf.Configured()
		require.Empty(t, fields)
		require.Empty(t, types)
		require.Nil(t, conf.Locked)

		// No line is longer than a terminal, but for the one URL that is.
		for _, line := range strings.Split(text, "\n") {
			if !strings.Contains(line, "registry.npmjs.org") {
				require.LessOrEqual(t, len(line), 80, line)
			}
			require.Equal(t, strings.TrimRight(line, " \t"), line)
		}

		// With every setting uncommented it is a configuration of all
		// there is to configure.
		conf, err = Parse([]byte(uncomment(t, text, nil)))
		require.NoError(t, err)
		fields, types = conf.Configured()
		all := slices.DeleteFunc(LockableFields(), func(field string) bool { return field == fieldReferences })
		slices.Sort(all)
		require.Equal(t, all, fields)
		require.GreaterOrEqual(t, len(types), 15)
		require.Len(t, conf.Codebases, 2)
		// The type it drops is dropped.
		funding, isSet := conf.Component.References[mustReferenceType(t, "funding")]
		require.True(t, isSet)
		require.Empty(t, funding.Entries)

		// It names every variable and every reference type.
		for _, name := range Variables() {
			require.Contains(t, text, "${"+name+"}", name)
		}
		for _, name := range ReferenceTypeNames() {
			require.Regexp(t, `(?m)[# ]`+name+`(:| |$)`, text, name)
		}
		require.NotContains(t, text, "@reference-types@")

		// Only an organization has locks.
		require.Equal(t, organization, conf.Locked != nil)
		require.Equal(t, organization, strings.Contains(text, "#locked:"))
		if organization {
			require.True(t, conf.Locked.Has(fieldSupplier))
			require.Contains(t, text, OrganizationFile+", at the top")
		} else {
			require.Contains(t, text, RepositoryFile+", at the top")
		}
	}
}

// A section can be uncommented with one of its settings alone.
func TestScaffoldOneSetting(t *testing.T) {
	t.Parallel()
	text := string(Scaffold(false))
	// The references of the component, which are the first there are.
	seen := false
	conf, err := Parse([]byte(uncomment(t, text, func(setting string) bool {
		if setting == "references:" {
			first := !seen
			seen = true
			return first
		}
		return setting == "component:" || strings.HasPrefix(setting, "issue-tracker:")
	})))
	require.NoError(t, err)
	fields, types := conf.Configured()
	require.Empty(t, fields)
	require.Equal(t, []ReferenceType{mustReferenceType(t, "issue-tracker")}, types)
}

func mustReferenceType(t *testing.T, name string) ReferenceType {
	t.Helper()
	refType, err := parseReferenceType(name)
	require.NoError(t, err)
	return refType
}
