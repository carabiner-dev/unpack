// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"strings"
)

// Scaffold returns a configuration file to start from: every field there
// is, with an example value and what it is for, all of it commented out.
// It configures nothing until its settings are uncommented, and it is a
// valid configuration with any of them, or all, uncommented.
//
// The file of an organization also has the locks, which that of a
// repository has no use for.
//
// A setting is commented out with a "#" right before it, and an
// explanation is a comment that starts with "# ": the two are told apart
// by the space.
func Scaffold(organization bool) []byte {
	header, parts := scaffoldRepositoryHeader, []string{scaffoldBody}
	if organization {
		header, parts = scaffoldOrganizationHeader, []string{scaffoldBody, scaffoldLocked}
	}
	text := header + scaffoldUsage + strings.Join(parts, "")
	text = strings.ReplaceAll(text, scaffoldTypesMark, scaffoldReferenceTypes())
	return []byte(text)
}

// scaffoldTypesMark is where the list of the reference types goes.
const scaffoldTypesMark = "    # @reference-types@\n"

// scaffoldReferenceTypes lists the types a reference can be of, as comment
// lines of the references section.
func scaffoldReferenceTypes() string {
	const prefix, width = "    #   ", 76
	var out strings.Builder
	line := prefix
	for _, name := range ReferenceTypeNames() {
		if len(line)+len(name)+1 > width && line != prefix {
			out.WriteString(strings.TrimRight(line, " ") + "\n")
			line = prefix
		}
		line += name + " "
	}
	out.WriteString(strings.TrimRight(line, " ") + "\n")
	return out.String()
}

const scaffoldRepositoryHeader = `# Enrichment configuration of this repository, for unpack.
#
# unpack reads this file (` + RepositoryFile + `, at the top of the repository) when it
# generates an SBOM of the repository, and writes what it configures on the
# document and on its top level components: what no manifest holds, such as
# where to report an issue, the security policy or who supplies the software.
#
# The organization may have a configuration of its own, in ` + OrganizationFile + ` of its
# ` + OrganizationRepository + ` repository. This file is read over it: a field set here replaces
# the organization's, unless the organization locked it.
`

const scaffoldOrganizationHeader = `# Enrichment configuration of this organization, for unpack.
#
# unpack reads this file (` + OrganizationFile + `, at the top of the organization's ` + OrganizationRepository + `
# repository) when it generates an SBOM of any repository of the
# organization, and writes what it configures on the document and on its
# top level components: what no manifest holds, such as where to report an
# issue, the security policy or who supplies the software.
#
# A repository may have a configuration of its own, in ` + RepositoryFile + ` at its
# top. It is read over this one: a field set there replaces the one here,
# unless it is locked (see "locked", at the end).
`

const scaffoldUsage = `#
# Nothing here is set yet. Every setting is commented out with a "#" right
# before it: remove that "#" from the ones you want, and from the sections
# they are in ("component:", "references:"). Lines that start with "# " are
# explanations, and stay.
#
# Values may use variables, written ${NAME}, which unpack replaces when it
# writes the value. A value using a variable that is empty, such as the tag
# of a commit with none, is not written. To write a literal ${NAME}, put
# another $ before it.
#
#   Of the repository and the revision the SBOM is of:
#     ${HOST}               github.com
#     ${OWNER}              example
#     ${REPOSITORY}         widgets
#     ${REPOSITORY_PATH}    example/widgets
#     ${REPOSITORY_URL}     https://github.com/example/widgets
#     ${COMMIT}             the commit
#     ${COMMIT_SHORT}       its first seven characters
#     ${COMMIT_DATE}        the day it was committed, as 2026-12-21
#     ${COMMIT_YEAR}        2026
#     ${VERSION}            the tag of the commit, or a version made from
#                           the nearest one (v1.2.3-4+0a1b2c3d)
#     ${TAG}                the tag of the commit, empty when it has none
#
#   Of the component a value is written on (not usable under "document"):
#     ${COMPONENT_NAME}     its name
#     ${COMPONENT_VERSION}  its version
#     ${COMPONENT_PURL}     its package URL
#     ${CODEBASE}           the codebase it is the top of (npm:apps/web)
#     ${CODEBASE_LANGUAGE}  npm
#     ${CODEBASE_PATH}      apps/web
#
# Not every SBOM format keeps everything: unpack warns of what the format
# it writes drops. Full reference:
# https://github.com/carabiner-dev/unpack/blob/main/docs/enrichment.md

`

const scaffoldBody = `# The SBOM document itself.
#document:
  # A comment on the document.
  #comment: SBOM of ${OWNER}/${REPOSITORY} at ${VERSION}

  # Who wrote the document. Each is "Organization: <name>" or
  # "Person: <name>", optionally followed by an email in parentheses.
  # --author on the command line replaces them.
  #authors:
    #- "Organization: Example Inc (sbom@example.com)"
    #- "Person: Jane Doe"

# The top level components of the SBOM: the repository in an SBOM of the
# whole repository, the root package in an SBOM of one codebase.
#
# Only descriptive fields can be set. What identifies a component (its
# name, version, package URL, hashes and licenses) is what unpack found.
#component:
  # The home page of the project. Without it, the repository's URL.
  #homepage: https://example.com

  # Where the component is downloaded from. Without it, the repository at
  # the commit the SBOM is of.
  #download_location: ${REPOSITORY_URL}/archive/refs/tags/${TAG}.tar.gz

  # A one line summary, a longer description and a free comment.
  #summary: A short line saying what the project is
  #description: A longer text describing what the project does.
  #comment: Anything else a reader of the SBOM should know.

  # The copyright text.
  #copyright: Copyright ${COMMIT_YEAR} Example Inc

  # A comment on the licenses of the component: how they were found, or
  # what the license files do not say.
  #license_comments: Licensed under Apache-2.0; some test data is CC0-1.0.

  # Where the component's data came from, and how it was put together.
  #source_info: Built from the sources in ${REPOSITORY_URL}

  # Attribution texts, such as the notices the license asks to reproduce.
  #attribution:
    #- This product includes software developed by Example Inc.

  # Who supplies the software, and who first made it when that is someone
  # else. Each is "Organization: <name>" or "Person: <name>", optionally
  # followed by an email in parentheses. --supplier on the command line
  # replaces the supplier.
  #supplier: "Organization: Example Inc (security@example.com)"
  #originator: "Person: Jane Doe (jane@example.com)"

  # Links to resources about the component, by type. A type takes a URL, a
  # mapping of url and comment, or a list of either. They are added to the
  # references unpack finds, and one of a type replaces those the
  # organization configured for that type.
  #references:
    # Where the project lives on the web, and its documentation.
    #website: https://example.com
    #documentation:
      #- ${REPOSITORY_URL}#readme
      #- url: https://docs.example.com/${REPOSITORY}
        #comment: User guide

    # Where to report a problem and where to ask for help.
    #issue-tracker: ${REPOSITORY_URL}/issues
    #support: ${REPOSITORY_URL}/discussions
    #mailing-list: https://groups.example.com/g/${REPOSITORY}
    #chat: https://chat.example.com/${REPOSITORY}
    #social: https://social.example.com/@example

    # The releases: the notes of this one, and the list of all of them.
    #release-notes: ${REPOSITORY_URL}/releases/tag/${TAG}
    #release-history: ${REPOSITORY_URL}/releases

    # How to report a vulnerability, and to whom.
    #security-policy:
      #url: ${REPOSITORY_URL}/security/policy
      #comment: How to report a vulnerability
    #security-contact: mailto:security@example.com

    # Security assessments of the project, where they are published.
    #risk-assessment: https://example.com/security/risk-assessment
    #security-threat-model: https://example.com/security/threat-model
    #security-adversary-model: https://example.com/security/adversary-model
    #security-pentest-report: https://example.com/security/pentest-2026.pdf

    # The end of the project's support, when it has been announced.
    #eol-notice: https://example.com/end-of-life

    # A type set to null has no references: it drops the ones the
    # organization configured for it.
    #funding: null

    # Every type there is ("vcs" is not one of them: where the source of
    # a component is, unpack writes itself):
    # @reference-types@

# The same fields as "component", for the top level component of one
# codebase of the repository, or of several.
#
# A key is the identifier of a codebase, as "unpack ls" prints it, with its
# path from the top of the repository: "golang:.", "npm:apps/web". Or a
# pattern, where * stands for any run of characters and ? for one: "npm:*"
# is every npm codebase, "*:services/*" every codebase under services.
#
# A codebase gets the values of every key that matches it, the patterns
# first and its own identifier last, each written over the ones before. In
# an SBOM of that codebase alone they go over those of "component".
#codebases:
  #"npm:*":
    #references:
      #documentation: https://www.npmjs.com/package/${COMPONENT_NAME}

  #"npm:apps/web":
    #homepage: https://app.example.com
    #summary: The web application (${CODEBASE_LANGUAGE}, in ${CODEBASE_PATH})
    #download_location: https://registry.npmjs.org/${COMPONENT_NAME}/-/${COMPONENT_NAME}-${COMPONENT_VERSION}.tgz
    #comment: Identified in the SBOM as ${COMPONENT_PURL}, codebase ${CODEBASE}
`

const scaffoldLocked = `
# The fields that are the organization's to set: what a repository
# configures for them in its own file is left out, with a warning.
#
# It is the word "all", or a list of fields: one of "component" (locked
# there and in every codebase), "references" for every reference type or
# "references.<type>" for one, "document.comment" and "document.authors".
#
# A lock keeps a repository's file from setting a field. It does not keep
# whoever runs unpack from running it without this configuration.
#locked:
  #- supplier
  #- copyright
  #- references.security-policy
  #- references.security-contact
  #- document.authors
`
