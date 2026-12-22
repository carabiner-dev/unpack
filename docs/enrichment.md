# Enrichment configuration

An SBOM generated from a source tree says what the manifests say. What no
manifest holds, where to report an issue, the security policy, a copyright
text, who supplies the software, is written in an enrichment configuration:
a YAML file in the repository that `unpack extract` reads and writes on the
SBOMs it generates.

```yaml
# .unpack.yaml
document:
  comment: SBOM of ${OWNER}/${REPOSITORY} at ${COMMIT_SHORT}
  authors:
    - "Organization: Example Inc (sbom@example.com)"

component:
  homepage: https://example.com
  download_location: ${REPOSITORY_URL}/releases/tag/${TAG}
  copyright: Copyright ${COMMIT_YEAR} Example Inc
  supplier: "Organization: Example Inc (security@example.com)"
  references:
    issue-tracker: ${REPOSITORY_URL}/issues
    security-policy: ${REPOSITORY_URL}/security/policy
    release-notes:
      url: ${REPOSITORY_URL}/releases/tag/${TAG}
      comment: Notes of ${TAG}

codebases:
  "npm:dashboard":
    homepage: https://dash.example.com
  "golang:*":
    references:
      documentation: https://pkg.go.dev/${COMPONENT_NAME}
```

## Starting one

`unpack config init` writes a configuration to start from in the current
directory: every field there is, each with an example value and a comment
saying what it is for, all of it commented out. The file configures nothing
until you uncomment the settings you want.

```bash
unpack config init          # .unpack.yaml, the file of a repository
unpack config init --org    # unpack.yaml, the file of an organization
unpack config init -o -     # to the standard output
```

A setting is commented out with a `#` right before it, and an explanation
starts with `# `. Uncomment a setting together with the sections it is in
(`component:`, `references:`). A file that is already there is left alone
unless `--force` is given.

## Seeing what is in effect

`unpack config view` reads the configuration the way `unpack extract` does,
with the same flags, and prints what comes of it: where the repository's
file and the organization's were read from, the values of the variables of
the repository, and the effective configuration, the repository's merged
over its organization's.

```bash
unpack config view
unpack config view path/to/repository
unpack config view --org-config ../.github/unpack.yaml
```

When both were read, each value says where it came from:

```yaml
component:
  homepage: https://widgets.example.com # repository, replaces the organization's
  summary: Widgets # repository
  copyright: Copyright Example Inc # organization
  supplier: 'Organization: Example Inc' # organization, locked
```

What the repository set and lost to a lock is listed in the notes at the
top. Variables are shown as they are written: what they are replaced with
depends on the component each value is written on. The output is itself a
configuration, which reads back as the effective one.

## Where it is read from

| | By default | Somewhere else | Turned off |
| --- | --- | --- | --- |
| The repository's | `.unpack.yaml` at the top of the git repository the code is in, wherever in it the directory read is | `--config` | `--no-config` (reads neither) |
| The organization's | `unpack.yaml` at the top of the `.github` repository of the repository's owner, on the same host | `--org-config` | `--no-org-config` |

`--config` and `--org-config` take a file, an `http(s)` URL or a VCS
locator (`git+https://github.com/example/.github@main#sbom/unpack.yaml`).

A configuration that is not where it is by default is no configuration. One
whose location was given has to be there, and any other failure to read one,
or one that does not parse, fails the run: an SBOM must not silently miss
what was configured for it. A file is at most one megabyte.

The owner comes from the `origin` remote. A directory that is in no git
repository is looked in itself for `.unpack.yaml`, and has no organization.
With `--networking disabled` nothing is fetched: the organization's
configuration is not looked for, and a location given that needs the network
is an error.

A forge answers the same for a repository that does not exist and for a
private one read without credentials, so an owner with no `.github`
repository is reported with a warning and the run goes on.

`unpack extract` reads the configuration only when writing an SBOM: the
tree view shows none of it.

### The other commands

`unpack image`, `unpack artifact` and `unpack sbom` take something that is
not a repository, and nothing says which repository, or which owner, an
image or a document belongs to. They look for no configuration, neither a
repository's nor an organization's: they read the ones given with `--config`
and `--org-config`, and have no flags to turn them off.

```bash
# In the checkout the image was built from
unpack image --format spdx3 --config .unpack.yaml ghcr.io/example/widgets:v1.2.3
```

The variables of the repository are those of the git repository the command
runs in, when it runs in one; elsewhere they are empty, and the values
referencing them are not written. `component` goes on the roots of the
output. `codebases` applies where a root says which codebase it is, which
those of an image or an artifact do not.

What a root can hold depends on what it is: an artifact is a file, and the
formats have no homepage, supplier or external references for a file.

### Releases

`unpack release` knows the repository and the tag of the release it reads,
and finds the configurations by itself, as `unpack extract` does: the
repository's `.unpack.yaml` as it was at the tag the release was cut from,
and `unpack.yaml` of the `.github` repository of its owner. It has the same
four flags.

```bash
unpack release --format spdx3 github:example/widgets@v1.2.3
```

Both files are read through the API of the forge, one request each and no
clone, with the token the release itself is read with (`GITHUB_TOKEN`,
`GITLAB_TOKEN`). A forge answers the same for a file that is not there, a
repository that does not exist and one the token may not read: any of them
is no configuration, and nothing is said of it. Any other failure fails the
run.

The variables are those of the release: where the repository lives, the tag,
which is also `VERSION`, and the commit. A release does not say when its
commit was made, so `COMMIT_DATE` and `COMMIT_YEAR` are empty. `component`
goes on the release, the root of the SBOM; `codebases` has nothing to apply
to.

## What can be set

The file has four keys, all optional. Anything else in it is an error.

### `document`

| Field | |
| --- | --- |
| `comment` | The document's comment. In SPDX 2.3 the sentence stating the generation context follows it. |
| `authors` | The authors of the document, a list of entities. `--author` on the command line replaces them. |

### `component`

The values of the top level components: the roots of the SBOM. In a unified
SBOM (`--unified`) that is the repository; in one of a single codebase, the
codebase's root, or each member of a workspace.

| Field | |
| --- | --- |
| `homepage` | |
| `download_location` | |
| `summary`, `description`, `comment` | |
| `copyright` | The copyright text |
| `license_comments` | |
| `source_info` | |
| `attribution` | A list of texts |
| `supplier`, `originator` | An entity. `--supplier` on the command line replaces the supplier. |
| `references` | External references, by type |

An entity is written as on the command line: `Organization: <name>` or
`Person: <name>`, optionally followed by an email in parentheses.

Only descriptive fields can be set. What identifies a component, its name,
version, package URL, hashes and licenses, is what unpack found.

A value replaces the one unpack detected. References are added after the
ones the component has, and one it already has (same type, same URL) is not
added again.

### `references`

A type has any number of references. Its value is a URL, a mapping of `url`
and `comment`, or a list of either:

```yaml
references:
  issue-tracker: https://example.com/issues
  documentation:
    - https://docs.example.com
    - url: https://example.com/handbook
      comment: Contributor handbook
  chat: null    # none: drops the ones inherited
```

The types are protobom's, in lower case with dashes:

`attestation` `binary` `bom` `bower` `build-meta` `build-system`
`certification-report` `chat` `codified-infrastructure`
`component-analysis-report` `configuration` `distribution-intake`
`documentation` `download` `dynamic-analysis-report` `eol-notice` `evidence`
`export-control-assessment` `formulation` `funding` `issue-tracker`
`license` `log` `mailing-list` `maturity-report` `maven-central` `metrics`
`model-card` `npm` `nuget` `other` `poam` `privacy-assessment`
`product-metadata` `purchase-order` `quality-assessment-report`
`quality-metrics` `release-history` `release-notes` `risk-assessment`
`runtime-analysis-report` `secure-software-attestation`
`security-adversary-model` `security-advisory` `security-contact`
`security-fix` `security-other` `security-pentest-report` `security-policy`
`security-swid` `security-threat-model` `social` `source-artifact`
`static-analysis-report` `support` `vulnerability-assertion`
`vulnerability-disclosure-report` `vulnerability-exploitability-assessment`
`website`

`vcs` cannot be configured: it says where the source of a component is, and
unpack writes it from the repository.

### `codebases`

The same fields as `component`, for the top level component of a codebase,
keyed by its identifier as `unpack ls` prints it (`golang:.`,
`npm:apps/dashboard`). The path is from the top of the repository, also when
a directory below it is the one read.

A key may be a pattern: `*` stands for any run of characters, slashes
included, and `?` for one. `"npm:*"` is every npm codebase,
`"*:services/*"` every codebase under `services`.

A codebase gets the values of every key matching it, each written over the
ones before: the patterns from the least specific to the most, then its own
identifier. In an SBOM of that codebase alone they go over `component`. In a
unified SBOM the codebases the repository contains get their own values and
not `component`, which is the repository's; a codebase at the top of the
repository is the repository node, and gets both.

In a workspace the values go to the root that is the codebase's own package,
or to every member when it has none.

### `locked`

See [The organization's configuration](#the-organizations-configuration).

## Variables

A value may reference variables as `${NAME}`. They are replaced when the
value is written on a component, and take nothing from the environment.
`$${NAME}` writes a literal `${NAME}`. A name that is not in this list is an
error when the file is read.

| Variable | | Example |
| --- | --- | --- |
| `HOST` | Host of the `origin` remote | `github.com` |
| `OWNER` | Path of the repository up to its name | `example` |
| `REPOSITORY` | Name of the repository | `widgets` |
| `REPOSITORY_PATH` | Owner and name | `example/widgets` |
| `REPOSITORY_URL` | Web address of the repository | `https://github.com/example/widgets` |
| `COMMIT` | Commit at HEAD | |
| `COMMIT_SHORT` | Its first seven characters | |
| `COMMIT_DATE` | Date it was committed, UTC | `2026-12-21` |
| `COMMIT_YEAR` | | `2026` |
| `VERSION` | Version of the revision: the tag at HEAD, or one derived from the nearest tag | `v1.2.3` |
| `TAG` | Tag at HEAD. Empty on a commit with none. | `v1.2.3` |
| `COMPONENT_NAME` | Name of the component being written on | |
| `COMPONENT_VERSION` | Its version | |
| `COMPONENT_PURL` | Its package URL | |
| `CODEBASE` | Identifier of the codebase the component is the top of | `npm:apps/dashboard` |
| `CODEBASE_LANGUAGE` | | `npm` |
| `CODEBASE_PATH` | | `apps/dashboard` |

The variables of a component and a codebase have no meaning in `document`,
and are refused there.

A value referencing a variable that is empty where it is written is **not
written**, and a warning says so: `download_location: ${REPOSITORY_URL}/releases/tag/${TAG}`
sets nothing on a commit with no tag, and what unpack detected stays. The
`CODEBASE` variables are empty on a component that is the top of no
codebase, or of several (a repository with more than one at its top).

## The organization's configuration

The organization's file has the same format. It is the base for every
repository of the owner: the repository's values replace it field by field,
in `document`, in `component` and in each `codebases` key the two share.
References are replaced by type, so a repository configuring `issue-tracker`
keeps the organization's `security-policy`, and drops a type it sets to
`null`.

`locked` names the fields the organization keeps to itself. A repository's
values for them are left out, with a warning for each:

```yaml
# unpack.yaml in the organization's .github repository
component:
  supplier: "Organization: Example Inc (security@example.com)"
  references:
    security-policy: https://example.com/security
    security-contact: mailto:security@example.com
    issue-tracker: https://github.com/example/${REPOSITORY}/issues

locked:
  - supplier
  - references.security-policy
  - references.security-contact
```

`locked` is the word `all` or a list of: a field of `component`
(`supplier`, `copyright`...), locked in `component` and in every codebase;
`references`, for every type, or `references.<type>` for one;
`document.comment`; `document.authors`.

A lock keeps a repository's file from setting a field. It is not a control
over what an SBOM says: whoever runs unpack can run it with
`--no-org-config`, and the command line stands over both files.

## What each format keeps

Not every format has a place for every field or a name for every reference
type. A field with no place is not written. A reference whose type the
format has no name for is written, with its URL and comment, as a reference
of type `other`: a reader looking for the issue tracker does not find it.
unpack warns of both, and names the format that keeps everything configured
when one does.

| | SPDX 3 (`spdx3`) | CycloneDX (`cyclonedx`) | SPDX 2.3 (`spdx`) |
| --- | --- | --- | --- |
| Fields not written | `license_comments` | `summary`, `comment`, `license_comments`, `source_info`, `attribution`, `document.comment` | none |
| Reference types kept | all but the ones below | all but the ones below | only `bower`, `maven-central`, `npm`, `nuget`, `security-advisory`, `security-fix`, `security-other` |

Types written as `other`:

- **SPDX 3**: `attestation`, `bom`, `codified-infrastructure`,
  `configuration`, `distribution-intake`, `evidence`, `formulation`, `log`,
  `maturity-report`, `model-card`, `poam`, `quality-metrics`,
  `security-contact`, `security-swid`, `vulnerability-assertion`.
- **CycloneDX**: `binary`, `bower`, `eol-notice`,
  `export-control-assessment`, `funding`, `maven-central`, `metrics`, `npm`,
  `nuget`, `privacy-assessment`, `product-metadata`, `purchase-order`,
  `quality-assessment-report`, `release-history`,
  `secure-software-attestation`, `security-fix`, `security-other`,
  `security-policy`, `security-swid`, `vulnerability-disclosure-report`.

For references that policies read (issue tracker, documentation, security
policy and contact, release notes), SPDX 3 keeps the most: of those it
loses only `security-contact`.

## Order of precedence

From the weakest to the strongest:

1. What unpack detected.
2. The organization's configuration.
3. The repository's configuration, except in the fields the organization
   locked.
4. The command line: `--supplier`, `--author`, `--ext-ref`.
