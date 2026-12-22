// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	yamplate "github.com/carabiner-dev/yamplate"
)

// The variables a value can reference. Those of the repository and its
// revision are the same for a whole run; those of a component are of the
// component a value is written on.
const (
	// VarHost is the host of the repository ("github.com").
	VarHost = "HOST"
	// VarOwner is the account or organization the repository is under
	// ("carabiner-dev"); with nested groups, all of them.
	VarOwner = "OWNER"
	// VarRepository is the name of the repository ("unpack").
	VarRepository = "REPOSITORY"
	// VarRepositoryPath is the owner and the name ("carabiner-dev/unpack").
	VarRepositoryPath = "REPOSITORY_PATH"
	// VarRepositoryURL is the web address of the repository.
	VarRepositoryURL = "REPOSITORY_URL"
	// VarCommit is the commit the SBOM is generated at, VarCommitShort its
	// abbreviation.
	VarCommit      = "COMMIT"
	VarCommitShort = "COMMIT_SHORT"
	// VarCommitDate is the date of the commit (2026-12-21), VarCommitYear
	// its year.
	VarCommitDate = "COMMIT_DATE"
	VarCommitYear = "COMMIT_YEAR"
	// VarVersion is the version of the revision: its tag, or one derived
	// from the last tag and the commit.
	VarVersion = "VERSION"
	// VarTag is the tag on the commit, empty when it has none.
	VarTag = "TAG"

	// VarComponentName, VarComponentVersion and VarComponentPurl are of
	// the component a value is written on.
	VarComponentName    = "COMPONENT_NAME"
	VarComponentVersion = "COMPONENT_VERSION"
	VarComponentPurl    = "COMPONENT_PURL"
	// VarCodebase is the identifier of the codebase the component is the
	// top of ("npm:dashboard"), VarCodebaseLanguage and VarCodebasePath
	// its two parts. They are empty on a component that is no codebase's.
	VarCodebase         = "CODEBASE"
	VarCodebaseLanguage = "CODEBASE_LANGUAGE"
	VarCodebasePath     = "CODEBASE_PATH"
)

// repositoryVariables are the variables any value can reference.
var repositoryVariables = []string{
	VarHost, VarOwner, VarRepository, VarRepositoryPath, VarRepositoryURL,
	VarCommit, VarCommitShort, VarCommitDate, VarCommitYear, VarVersion, VarTag,
}

// componentVariables are the variables only the values of a component can
// reference: a document is no component.
var componentVariables = []string{
	VarComponentName, VarComponentVersion, VarComponentPurl,
	VarCodebase, VarCodebaseLanguage, VarCodebasePath,
}

// Variables lists the variables the values of a component can reference.
// Those of a document are the same without the component's.
func Variables() []string {
	return slices.Concat(repositoryVariables, componentVariables)
}

// checkVariables checks that every variable the configuration references
// is one unpack defines where it is referenced, so a misspelled name is
// found when the configuration is read and not when it is used.
func (c *Config) checkVariables() error {
	var errs []error
	check := func(where string, allowed []string, values ...string) {
		for _, value := range values {
			for _, name := range yamplate.Variables(value) {
				if slices.Contains(allowed, name) {
					continue
				}
				if slices.Contains(componentVariables, name) {
					errs = append(errs, fmt.Errorf("%s: variable %q is of a component and has no value here", where, name))
					continue
				}
				errs = append(errs, fmt.Errorf("%s: unknown variable %q (one of %s)", where, name, strings.Join(allowed, ", ")))
			}
		}
	}

	if c.Document != nil {
		check("document", repositoryVariables, append(c.Document.Authors, deref(c.Document.Comment))...)
	}
	if c.Component != nil {
		check("component", Variables(), c.Component.values()...)
	}
	keys := make([]string, 0, len(c.Codebases))
	for key := range c.Codebases {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		if component := c.Codebases[key]; component != nil {
			check(fmt.Sprintf("codebase %q", key), Variables(), component.values()...)
		}
	}
	return errors.Join(errs...)
}

// values lists every value configured for the component.
func (c *Component) values() []string {
	values := []string{
		deref(c.Homepage), deref(c.DownloadLocation), deref(c.Summary), deref(c.Description),
		deref(c.Comment), deref(c.Copyright), deref(c.LicenseComments), deref(c.SourceInfo),
		deref(c.Supplier), deref(c.Originator),
	}
	values = append(values, c.Attribution...)
	for _, set := range c.References {
		if set == nil {
			continue
		}
		for _, ref := range set.Entries {
			values = append(values, ref.URL, ref.Comment)
		}
	}
	return values
}

// deref is the string a pointer points to, empty for none.
func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
