# Unpack: The Dependency-Aware File Unpacker

[![Go Build and Test](https://github.com/carabiner-dev/unpack/actions/workflows/go-build-and-test.yaml/badge.svg)](https://github.com/carabiner-dev/unpack/actions/workflows/go-build-and-test.yaml)
[![Go Report Card](https://goreportcard.com/badge/github.com/carabiner-dev/unpack)](https://goreportcard.com/report/github.com/carabiner-dev/unpack)
[![LICENSE](https://img.shields.io/github/license/carabiner-dev/unpack)](./LICENSE)

**Unpack** is a versatile CLI tool and library for analyzing software components. It goes beyond simple file extraction, providing deep insights into dependencies within codebases, artifacts, and Software Bills of Materials (SBOMs).

Whether you're a developer, security researcher, or compliance officer, Unpack helps you understand the composition of your software.

## Key Features

- **Dependency Extraction**: Analyzes source code to discover dependencies for various languages.
- **Artifact Inspection**: Reads the dependency data built into artifacts, such as the module list a Go executable carries, on their own or inside container images.
- **SBOM Parsing**: Reads and understands major SBOM formats: SPDX 2.2, 2.3 and 3.0.1, and CycloneDX.
- **Multiple Output Formats**: Displays dependencies as a visual tree or exports to standard SBOM formats.
- **Extensible Architecture**: Easily extendable to support new languages and package managers.
- **Attestation Support**: Wraps SBOM outputs in an in-toto attestation for verifiable supply chain security.
- **Minimum Elements**: Names suppliers, authors and the context a document was generated in, alongside hashes, licenses and identifiers.

---

## Installation

### From Releases

Built binaries are available for Linux, macOS, and Windows.

[**Download the latest prerelease**](https://github.com/carabiner-dev/unpack/releases/latest)

### From Source

To install the latest development version directly from the source, use the Go compiler:

```bash
go install github.com/carabiner-dev/unpack@main
```

## Usage

Unpack provides two main commands: `extract` and `sbom`.

### `unpack extract`: Analyze Source Code

Use `extract` to discover dependencies directly from a source code repository.

**Example: Basic Tree View**
```bash
# Analyze the codebase in the current directory and display a dependency tree
unpack extract .
```

```text
pkg:golang/github.com/carabiner-dev/unpack@v0.1.0-pre3.1+0400cac1
  ├ pkg:golang/github.com/titanous/rocacheck@v0.0.0-20171023193734-afe73141d399
  ├ pkg:golang/google.golang.org/protobuf@v1.36.5
  │   ├ pkg:golang/github.com/google/go-cmp@v0.5.5
  ...
```

**Example: Generate an SPDX SBOM**
```bash
# Output the dependency graph as an SPDX 2.3 JSON file
unpack extract --format=spdx /path/to/your/code > my-project.spdx.json

# ...or as SPDX 3.0.1
unpack extract --format=spdx3 /path/to/your/code > my-project.spdx3.json
```

The output formats are:

| `--format` | Writes |
|---|---|
| `tree` | an ASCII dependency tree (the default) |
| `spdx` | SPDX 2.3, JSON |
| `spdx3` | SPDX 3.0.1, JSON-LD |
| `cyclonedx`, `cdx` | CycloneDX 1.7, JSON |

**Example: Target a Platform**

Some ecosystems resolve different dependencies for different platforms.
Python is one: a `uv.lock` holds the resolution for every environment the
project supports, and the extraction reads it for one.

```bash
# What does this project install on an ARM Linux box running Python 3.10?
unpack extract --platform linux/arm64 --python-version 3.10 /path/to/your/code
```

By default unpack resolves for the platform it runs on, and for Python,
the newest interpreter version the lockfile supports.

**Example: Create a Signed Attestation**
```bash
# Generate an SBOM and wrap it in a signed in-toto attestation.
# Attesting without naming a format writes SPDX 3.0.1.
unpack extract --attest /path/to/your/code

# ...or name the format yourself
unpack extract --attest --format=spdx /path/to/your/code
```

Attestations are made under the predicate type of what they carry:
`https://spdx.dev/Document/v3` for SPDX 3, `https://spdx.dev/Document` for
SPDX 2, and `https://cyclonedx.org/bom` for CycloneDX.

**Example: Name the Supplier and the Authors**
```bash
# Who supplies the software the SBOM describes, and who wrote the SBOM.
# --author can be repeated; both need an SBOM format.
unpack extract --format=spdx \
  --supplier "Organization: Example Inc (security@example.com)" \
  --author "Organization: Example Inc" \
  --author "Person: Jane Doe (jane@example.com)" \
  /path/to/your/code
```

Each value is written the way SPDX writes an entity: `Organization:` or
`Person:`, the name, and optionally an email in parentheses. The
supplier goes on the root component and the authors on the document.
Dependencies get their suppliers from their ecosystem's own data; see
[Suppliers](docs/decomposers/README.md#suppliers). The flags are also on
`unpack sbom`, `unpack image`, `unpack artifact` and `unpack release`.

**Example: Describe the Project in a Configuration File**
```yaml
# .unpack.yaml, at the top of the repository
component:
  homepage: https://example.com
  supplier: "Organization: Example Inc (security@example.com)"
  references:
    issue-tracker: ${REPOSITORY_URL}/issues
    security-policy: ${REPOSITORY_URL}/security/policy
codebases:
  "npm:dashboard":
    homepage: https://dash.example.com
```

What no manifest holds, where to report an issue, the security policy, a
copyright text, goes in an enrichment configuration, which `extract` reads
by default and writes on the SBOM's top level components. An organization
keeps one for all its repositories in `unpack.yaml` of its `.github`
repository, and can lock the fields a repository may not change. `--config`
and `--org-config` read them from a file, a URL or a VCS locator;
`--no-config` and `--no-org-config` turn them off. `unpack config init`
writes a file to start from, with every field commented out. See
[Enrichment configuration](docs/enrichment.md) for the fields, the variables
and what each format keeps.

Every SBOM also states the context it was generated in, a source tree or
something already built, as its decomposers report it; see
[Generation context](docs/decomposers/README.md#generation-context).

### `unpack sbom`: Process Existing SBOMs

Use `sbom` to read, convert, and re-export existing SBOM files.

```bash
# Read an SBOM and display its contents as a tree
unpack sbom -p /path/to/sbom.spdx.json

# Convert an SBOM to CycloneDX
unpack sbom -p /path/to/sbom.spdx.json --format=cyclonedx

# Convert an SPDX 2.3 SBOM to SPDX 3.0.1
unpack sbom -p /path/to/sbom.spdx.json --format=spdx3

# Read an SBOM out of the attestation carrying it
unpack sbom -p /path/to/sbom.intoto.json
```

SBOMs often travel wrapped in a security envelope rather than as bare
documents. `sbom` reads them either way: when the file is not a bill of
materials itself, it is opened as a sigstore bundle, a DSSE envelope or a
plain in-toto statement, and the SBOM is read from the predicate inside.
This makes `unpack sbom --attest` output readable straight back.

Note that opening an envelope is not verifying it. Signatures travel along
with the statement but `sbom` does not check them, so the data it returns is
exactly as trustworthy as the file it came from. Verify attestations with a
tool that does before trusting what they carry.

### Stitching SBOMs: `--add-sbom`

Some components an analysis finds cannot be opened: a binary with no
embedded dependency data, a vendored library, a package the system did not
install. If an SBOM for it exists, hand it to `unpack` and it is stitched in.
Every command that produces dependency data takes `--add-sbom` with a file or
a directory of files, in any format `unpack sbom` reads, bare or enveloped.

```bash
# Enrich an image scan with the SBOMs of the binaries it ships
unpack image --add-sbom ./sboms/ -f spdx ghcr.io/example/app:1.2.3

# Complete a shallow SBOM with the documents describing its components
unpack sbom -p app.spdx.json --add-sbom deps/ -f spdx
```

Before the analysis, the supplements are parsed and the components they
describe are remembered by hash and purl. Whenever the analysis finds one
of them, the supplement's data goes under it: merged into the component
when the two are the same kind of thing, or hung below a file as the package
it was generated from. Supplements chain, so a document describing a
dependency of another document's subject applies too. Components two
supplements both describe are collapsed into one. Every stitched component
carries a reference to the document it came from, and supplements that
described nothing found are reported.

### `unpack ls`: List Discovered Codebases

Use `ls` to scan a directory and list the codebases found, along with their IDs. These IDs can then be used with the `extract` command.

**Example: List codebases in a directory (table format)**
```bash
# List all discovered codebases in the current directory
unpack ls .
```
```
ID                     LANGUAGE   PATH
golang:.               golang     .
npm:frontend           npm        frontend
rust:backend/api       rust       backend/api
```

**Example: List codebases in JSON format**
```bash
unpack ls --format=json /path/to/project
```

**Example: List codebases ignoring specific patterns**
```bash
unpack ls --ignore "*/testdata/*" --ignore "temp/" .
```

### Choosing decomposers: `--enable` and `--disable`

Each language is read by a decomposer that goes by the language's name,
the one codebase IDs start with (`conan`, `golang`, `gradle`, `maven`, `npm`,
`nuget`, `php`, `python`, `ruby`, `rust`, `swift`). `extract` and `ls` take two flags to choose
among them, both repeatable or comma separated:

```bash
# Leave the JavaScript and Ruby codebases of a repository out
unpack extract --multi --disable npm,ruby .

# Run a decomposer that is off unless asked for
unpack extract --enable cmake .
```

`--disable` leaves out a decomposer that runs by default. `--enable`
brings in one that does not: a decomposer whose reading is an
approximation, or is of something other than what the project is built
from, is not run without being asked for. There are three: `cmake` and
`pkgconf`, for C and C++ projects, and `githubactions`, for the
workflows of a repository. A name unpack does not
know is an error that lists the ones it does, and `--help` shows them.

The sbt decomposer is the exception: it reads a file only its own flag
can name, so it is enabled with `--sbt-snapshot`.

### `unpack artifact`: Inspect Built Artifacts

Some artifacts carry their own dependency data. A Go executable records
the exact modules linked into it, with versions and checksums, and a Rust
executable built with cargo-auditable records its crate graph. `artifact`
reads them straight out of the file: no source tree, no build.

```bash
# Show the module tree built into a Go binary
unpack artifact ./bin/tool

# Scan a release directory; files that are not recognized artifacts are skipped
unpack artifact -f spdx ./dist

# Attest what a binary is made of
unpack artifact --sign -o tool.bundle.json ./bin/tool
```

Container image scans run the same probe over the image filesystem, so a Go
binary in a distroless image shows up with its modules next to the OS
package inventory. The scan skips the files the package manager installed,
which belong to the installed packages, and looks at everything else. Where
the package manager lacks the file list of some package, or there is none,
it also skips the distribution's own directories, such as `/usr/bin` and
`/usr/lib`, and looks where applications land: `/app`, `/opt`, `/usr/local`,
the root. An executable the scan can read nothing from, such as a C program,
is listed as a file with its hashes, so that software no package accounts
for still shows up.
Use `unpack image --no-artifacts` to skip the scan, `--skip-artifact gobinary`
to leave out one kind of artifact, `--skip-path` to leave out more paths,
`--no-unclaimed` to leave out the programs it cannot read, and
`--scan-system-dirs` to scan everything.

## Supported Ecosystems

Unpack includes decomposers for eleven package ecosystems. See the
[decomposer documentation](docs/decomposers/README.md) for details.
Container image scans additionally report installed Python environments
(site-packages) and Composer vendor directories next to the OS package
inventory, and the modules built into any
[Go executable](docs/decomposers/gobinary.md) they hold.

| Ecosystem | Lock file | Manifest | Remote enrichment |
| --- | --- | --- | --- |
| [Go](docs/decomposers/golang.md) | `go.sum` | `go.mod` | Go module proxy |
| [Maven](docs/decomposers/maven.md) | _(none)_ | `pom.xml` | Maven Central |
| [PHP (Composer)](docs/decomposers/composer.md) | `composer.lock` | `composer.json` | _(none — licenses and authors are in the lock)_ |
| [JavaScript](docs/decomposers/npm.md) | `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` | `package.json` | npm registry (suppliers, licenses) |
| [Python](docs/decomposers/python.md) | `uv.lock`, `poetry.lock`, `requirements.txt` | `pyproject.toml` (poetry) | PyPI JSON API |
| [Swift](docs/decomposers/swift.md) | `Package.resolved` | _(not read)_ | _(none)_ |
| [.NET (NuGet)](docs/decomposers/nuget.md) | `packages.lock.json` | Project files, `Directory.Packages.props`, `packages.config` | _(none)_ |
| [Gradle](docs/decomposers/gradle.md) | `gradle.lockfile`, `buildscript-gradle.lockfile` | `gradle/libs.versions.toml` | _(none)_ |
| [C and C++ (Conan)](docs/decomposers/conan.md) | `conan.lock` | `conanfile.txt` | _(none)_ |
| [C and C++ (pkg-config)](docs/decomposers/pkgconf.md) | _(none)_ | `*.pc`, `*.pc.in`, with `--enable pkgconf` | _(none)_ |
| [GitHub Actions](docs/decomposers/githubactions.md) | _(none)_ | `.github/workflows/*.yml`, with `--enable githubactions` | _(none)_ |
| [C and C++ (CMake)](docs/decomposers/cmake.md) | _(none)_ | `CMakeLists.txt`, `*.cmake`, with `--enable cmake` | _(none)_ |
| [Ruby (Bundler)](docs/decomposers/ruby.md) | `Gemfile.lock` | _(not read)_ | rubygems.org API |
| [Rust](docs/decomposers/rust.md) | `Cargo.lock` | `Cargo.toml` | crates.io API |
| [sbt](docs/decomposers/sbt.md) | _(a dependency snapshot, `--sbt-snapshot`)_ | _(not read)_ | Maven Central (hashes) |

| Artifact | Reads | Remote enrichment |
| --- | --- | --- |
| [Go executables](docs/decomposers/gobinary.md) | Embedded build information | Go module proxy + deps.dev |
| [Java archives](docs/decomposers/jar.md) | `pom.properties` and manifests inside jars, WARs and EARs | _(none)_ |
| [Rust executables](docs/decomposers/rustbinary.md) | The cargo-auditable record | crates.io API |

Support for more ecosystems is planned.

## Logging

`--log-level` sets what unpack reports on standard error (`debug`, `info`,
`warning`, `error`; `info` by default). At `debug` the decomposers say
where the data they read fell short: a requirement the lock has no
package for, a registry that stopped answering.

As a library unpack logs nothing unless asked to. It logs through the
[clog](https://github.com/chainguard-dev/clog) logger in the context it
is called with, and a context with none is silent, so a program decides
what is printed and where:

```go
logger := clog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
ctx := clog.WithLogger(context.Background(), logger)

nodelists, err := unpacker.Extract(ctx, subject)
```

Unpackers pass the context on to their decomposers
(`ExtractWithContext`); a decomposer called directly with `Extract` runs
with a background context and logs nothing. The same goes for the
functions that take no context, such as `sbom.ParseDocument` or a stitch
catalog's `Load`: each has a `WithContext` variant that logs to the
context's logger, and the plain one is silent. Nothing in the library
writes to a global logger.

## Contributing

We welcome contributions! Whether it's reporting a bug, suggesting a feature, or submitting a pull request, your feedback is valuable.

- **Open an Issue**: If you find a problem or have an idea for an improvement, please [open a new issue](https://github.com/carabiner-dev/unpack/issues).
- **Pull Requests**: File an issue before sending a pull request, and read the [contributing guide](CONTRIBUTING.md) first.

## License

This tool and its libraries are released under the Apache 2.0 License and copyright by
Carabiner Systems, Inc. See the [LICENSE](./LICENSE) file for more details. Feel free to
open issues to report problems or request features. Patches are welcome!
