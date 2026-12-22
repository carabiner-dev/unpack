// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

// Package enrich reads the enrichment configuration of a repository: the
// values its maintainers want written on the SBOMs unpack generates, that
// no manifest holds (a homepage, where to report an issue, a copyright
// text).
//
// A configuration describes the document, the project's top level
// component and, keyed by codebase identifier or a pattern of them, the
// top level components of the codebases the repository holds:
//
//	document:
//	  comment: Generated for ${OWNER}/${REPOSITORY}
//	component:
//	  homepage: https://example.com
//	  references:
//	    issue-tracker: ${REPOSITORY_URL}/issues
//	codebases:
//	  "npm:dashboard":
//	    homepage: https://dash.example.com
//	  "golang:*":
//	    references:
//	      documentation: https://pkg.go.dev/${COMPONENT_NAME}
//
// Only descriptive fields can be set. What identifies a component (its
// name, version, purl, hashes, licenses) is what unpack found and is not
// configurable.
//
// Values may reference variables (${NAME}), which are replaced when the
// values are written on a component: the names are checked when the
// configuration is read, the values are known only then.
package enrich
