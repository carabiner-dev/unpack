// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package image

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/protobom/protobom/pkg/sbom"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	api "github.com/carabiner-dev/unpack/api/v1"
	"github.com/carabiner-dev/unpack/internal/testbin"
	"github.com/carabiner-dev/unpack/system"
)

// apkDB is a minimal two-package apk installed database, enough for the
// system decomposers to find and extract.
const apkDB = `C:Q1D35YJ+ThpzYxvtont4QxqLokDgU=
P:musl
V:1.2.6-r2
A:x86_64
T:the musl c library (libc) implementation
U:https://musl.libc.org/
L:MIT
o:musl
m:Natanael Copa <ncopa@alpinelinux.org>
F:lib
R:ld-musl-x86_64.so.1
a:0:0:755
Z:Q1HDbpApgJLhKPJN6IjaA7wJ3Oa4o=

P:busybox-binsh
V:1.37.0-r30
A:x86_64
T:busybox ash /bin/sh
L:GPL-2.0-only
o:busybox
`

const alpineOSRelease = "ID=alpine\nVERSION_ID=3.24.0\n"

// pushTestImage builds a single-arch image carrying an apk database and
// whatever extra entries the test adds, and pushes it to the test registry,
// returning its reference and digest.
func pushTestImage(t *testing.T, registryHost string, extra ...tarEntrySpec) (string, v1.Hash) {
	t.Helper()

	entries := append([]tarEntrySpec{
		dir("lib"), dir("lib/apk"), dir("lib/apk/db"),
		file("lib/apk/db/installed", apkDB),
		dir("etc"),
		file("etc/os-release", alpineOSRelease),
	}, extra...)
	return pushImage(t, registryHost, "test/minialpine:v1", entries...)
}

// pushImage builds a single-arch image out of the entries and pushes it to
// the test registry under the given repository and tag, returning its
// reference and digest.
func pushImage(t *testing.T, registryHost, repoTag string, entries ...tarEntrySpec) (string, v1.Hash) {
	t.Helper()

	layer := makeLayer(t, entries...)
	img := makeImage(t, layer)
	img, err := mutate.ConfigFile(img, &v1.ConfigFile{Architecture: "amd64", OS: "linux"})
	require.NoError(t, err)

	refStr := registryHost + "/" + repoTag
	ref, err := name.ParseReference(refStr)
	require.NoError(t, err)
	require.NoError(t, remote.Write(ref, img))

	digest, err := img.Digest()
	require.NoError(t, err)
	return refStr, digest
}

// startRegistry runs an in-memory OCI registry and returns its host:port.
func startRegistry(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	return u.Host
}

func TestExtractSingleArch(t *testing.T) {
	t.Parallel()

	host := startRegistry(t)
	refStr, digest := pushTestImage(t, host)

	u := NewUnpacker()
	lists, err := u.Extract(t.Context(), &Reference{Ref: refStr})
	require.NoError(t, err)
	require.Len(t, lists, 1)
	nl := lists[0]

	// One root: the image node.
	roots := nl.GetRootNodes()
	require.Len(t, roots, 1)
	img := roots[0]

	assert.Equal(t, refStr, img.GetName())
	assert.Equal(t, "v1", img.GetVersion())
	assert.Equal(t, []sbom.Purpose{sbom.Purpose_CONTAINER}, img.GetPrimaryPurpose())
	assert.Equal(t, "linux/amd64", img.GetDescription())

	// The manifest digest lands in the hashes.
	assert.Equal(t, digest.Hex, img.GetHashes()[int32(sbom.HashAlgorithm_SHA256)])

	// The purl carries digest, arch, repository and tag.
	purl := img.GetIdentifiers()[int32(sbom.SoftwareIdentifierType_PURL)]
	assert.True(t, strings.HasPrefix(purl, "pkg:oci/minialpine@sha256%3A"), purl)
	assert.Contains(t, purl, "arch=amd64")
	assert.Contains(t, purl, "tag=v1")
	assert.Contains(t, purl, url.QueryEscape(host+"/test/minialpine"))

	// The apk packages hang off the image node via a contains edge.
	pkgsByName := map[string]*sbom.Node{}
	for _, n := range nl.GetNodes() {
		if n.GetId() != img.GetId() {
			pkgsByName[n.GetName()] = n
		}
	}
	require.Len(t, pkgsByName, 2)
	require.Contains(t, pkgsByName, "musl")
	require.Contains(t, pkgsByName, "busybox-binsh")
	assert.Contains(t,
		pkgsByName["musl"].GetIdentifiers()[int32(sbom.SoftwareIdentifierType_PURL)],
		"pkg:apk/alpine/musl@1.2.6-r2",
	)

	edge := nl.GetEdgeByType(img.GetId(), sbom.Edge_contains)
	require.NotNil(t, edge, "image node should contain the packages")
	assert.ElementsMatch(t,
		[]string{pkgsByName["musl"].GetId(), pkgsByName["busybox-binsh"].GetId()},
		edge.GetTo(),
	)
}

// TestExtractSingleArchArtifacts puts a Go executable in the image and
// checks that the artifact scan finds it, hangs it off the image node and
// can be switched off, wholesale or by decomposer.
func TestExtractSingleArchArtifacts(t *testing.T) {
	t.Parallel()

	exe, _ := testbin.Build(t)
	bin, err := os.ReadFile(exe)
	require.NoError(t, err)

	host := startRegistry(t)
	refStr, _ := pushTestImage(t, host,
		dir("usr"), dir("usr/local"), dir("usr/local/bin"),
		file("usr/local/bin/tool", string(bin)),
		file("usr/local/bin/script", "#!/bin/sh\necho hi\n"),
		// A copy in a system directory that no package owns.
		dir("usr/bin"), file("usr/bin/systool", string(bin)),
	)

	// contained splits what the image node contains into file nodes and
	// the names of the rest, the system packages.
	contained := func(nl *sbom.NodeList) (files []*sbom.Node, pkgs []string) {
		img := nl.GetRootNodes()[0]
		edge := nl.GetEdgeByType(img.GetId(), sbom.Edge_contains)
		require.NotNil(t, edge)
		for _, id := range edge.GetTo() {
			n := nl.GetNodeByID(id)
			if n.GetType() == sbom.Node_FILE {
				files = append(files, n)
			} else {
				pkgs = append(pkgs, n.GetName())
			}
		}
		return files, pkgs
	}

	t.Run("default", func(t *testing.T) {
		t.Parallel()
		u := NewUnpacker()
		u.Options.Networking = api.NetworkDisabled
		lists, err := u.Extract(t.Context(), &Reference{Ref: refStr})
		require.NoError(t, err)
		require.Len(t, lists, 1)
		nl := lists[0]

		files, pkgs := contained(nl)
		require.Len(t, files, 2, "the script is not an artifact; no package owns the copy in /usr/bin")
		assert.Equal(t, "usr/bin/systool", files[0].GetName())
		tool := files[1]
		assert.Equal(t, "usr/local/bin/tool", tool.GetName())
		sum := sha256.Sum256(bin)
		assert.Equal(t, hex.EncodeToString(sum[:]), tool.GetHashes()[int32(sbom.HashAlgorithm_SHA256)])

		// The file was generated from the unpack module, which carries the
		// module linked into the binary.
		gen := nl.GetEdgeByType(tool.GetId(), sbom.Edge_generatedFrom)
		require.NotNil(t, gen)
		require.Len(t, gen.GetTo(), 1)
		assert.Equal(t, "github.com/carabiner-dev/unpack", nl.GetNodeByID(gen.GetTo()[0]).GetName())
		var uuidFound bool
		for _, n := range nl.GetNodes() {
			if strings.HasPrefix(n.GetIdentifiers()[int32(sbom.SoftwareIdentifierType_PURL)], "pkg:golang/github.com/google/uuid@") {
				uuidFound = true
			}
		}
		assert.True(t, uuidFound, "the linked module is in the graph")

		// The system packages are still there.
		assert.ElementsMatch(t, []string{"musl", "busybox-binsh"}, pkgs)
	})

	t.Run("skip artifacts", func(t *testing.T) {
		t.Parallel()
		u := NewUnpacker()
		u.Options.SkipArtifacts = true
		lists, err := u.Extract(t.Context(), &Reference{Ref: refStr})
		require.NoError(t, err)
		files, pkgs := contained(lists[0])
		assert.Empty(t, files)
		assert.ElementsMatch(t, []string{"musl", "busybox-binsh"}, pkgs)
	})

	t.Run("scan system dirs", func(t *testing.T) {
		t.Parallel()
		u := NewUnpacker()
		u.Options.Networking = api.NetworkDisabled
		u.Options.ScanSystemDirs = true
		lists, err := u.Extract(t.Context(), &Reference{Ref: refStr})
		require.NoError(t, err)
		files, _ := contained(lists[0])
		names := make([]string, 0, len(files))
		for _, f := range files {
			names = append(names, f.GetName())
		}
		assert.ElementsMatch(t, []string{"usr/bin/systool", "usr/local/bin/tool"}, names)
	})

	t.Run("extra skip", func(t *testing.T) {
		t.Parallel()
		u := NewUnpacker()
		u.Options.Networking = api.NetworkDisabled
		u.Options.ArtifactSkip = []string{"/usr/local/"}
		lists, err := u.Extract(t.Context(), &Reference{Ref: refStr})
		require.NoError(t, err)
		files, _ := contained(lists[0])
		require.Len(t, files, 1, "the extra skip removes the tool in /usr/local")
		assert.Equal(t, "usr/bin/systool", files[0].GetName())
	})

	t.Run("hash algorithms", func(t *testing.T) {
		t.Parallel()
		u := NewUnpacker()
		u.Options.Networking = api.NetworkDisabled
		u.Options.ArtifactAlgorithms = []intoto.HashAlgorithm{intoto.AlgorithmSHA256}
		lists, err := u.Extract(t.Context(), &Reference{Ref: refStr})
		require.NoError(t, err)
		require.Len(t, lists, 1)

		files, _ := contained(lists[0])
		require.Len(t, files, 2)
		sum := sha256.Sum256(bin)
		for _, f := range files {
			assert.Equal(t,
				map[int32]string{int32(sbom.HashAlgorithm_SHA256): hex.EncodeToString(sum[:])},
				f.GetHashes(), "%s carries the hashes asked for and no other", f.GetName(),
			)
		}

		// One an SBOM cannot carry is refused.
		u = NewUnpacker()
		u.Options.Networking = api.NetworkDisabled
		u.Options.ArtifactAlgorithms = []intoto.HashAlgorithm{intoto.AlgorithmGitBlob}
		_, err = u.Extract(t.Context(), &Reference{Ref: refStr})
		require.ErrorContains(t, err, "unsupported hash algorithm")
	})

	t.Run("skip gobinary", func(t *testing.T) {
		t.Parallel()
		u := NewUnpacker()
		u.Options.ArtifactDecomposers = map[string]bool{"gobinary": false}
		u.Options.SkipUnclaimed = true
		lists, err := u.Extract(t.Context(), &Reference{Ref: refStr})
		require.NoError(t, err)
		files, _ := contained(lists[0])
		assert.Empty(t, files)
	})

	t.Run("unclaimed executables", func(t *testing.T) {
		t.Parallel()
		// With nothing to read the executables, they are recorded as
		// files and nothing more.
		u := NewUnpacker()
		u.Options.ArtifactDecomposers = map[string]bool{"gobinary": false}
		lists, err := u.Extract(t.Context(), &Reference{Ref: refStr})
		require.NoError(t, err)
		nl := lists[0]
		files, _ := contained(nl)
		require.Len(t, files, 2, "the script is not an executable")
		for _, f := range files {
			assert.Len(t, f.GetHashes(), 3)
			assert.Nil(t, nl.GetEdgeByType(f.GetId(), sbom.Edge_generatedFrom))
		}
		assert.Equal(t, "usr/bin/systool", files[0].GetName())
		assert.Equal(t, "usr/local/bin/tool", files[1].GetName())
	})
}

// TestExtractArtifactsOwnedFiles checks what the artifact scan leaves out
// by default: the files the package manager installed, wherever they are,
// in an image that records them, and the system directories in one that
// does not.
func TestExtractArtifactsOwnedFiles(t *testing.T) {
	t.Parallel()

	exe, _ := testbin.Build(t)
	data, err := os.ReadFile(exe)
	require.NoError(t, err)
	bin := string(data)

	// The package owns a file in /usr/bin, one in /opt, and one it ships
	// under /bin, which the image links to /usr/bin.
	const db = `P:tools
V:1.0-r0
A:x86_64
F:usr/bin
R:owned
F:opt/tools
R:owned
F:bin
R:linked
`
	host := startRegistry(t)
	managed, _ := pushImage(t, host, "test/managed:v1",
		dir("lib"), dir("lib/apk"), dir("lib/apk/db"),
		file("lib/apk/db/installed", db),
		dir("etc"), file("etc/os-release", alpineOSRelease),
		dir("usr"), dir("usr/bin"), symlink("bin", "usr/bin"),
		file("usr/bin/owned", bin),
		file("usr/bin/linked", bin),
		file("usr/bin/added", bin),
		dir("opt"), dir("opt/tools"),
		file("opt/tools/owned", bin),
		file("opt/tools/added", bin),
	)
	unmanaged, _ := pushImage(t, host, "test/unmanaged:v1",
		dir("usr"), dir("usr/bin"),
		file("usr/bin/added", bin),
		dir("opt"), dir("opt/tools"),
		file("opt/tools/added", bin),
	)
	// No distribution package manager, but pip installed an executable
	// and Composer a package that carries one.
	const sitePackages = "usr/local/lib/python3.12/site-packages"
	language, _ := pushImage(t, host, "test/language:v1",
		dir("usr"), dir("usr/bin"),
		file("usr/bin/added", bin),
		dir("usr/local"), dir("usr/local/bin"),
		file("usr/local/bin/piptool", bin),
		file("usr/local/bin/added", bin),
		dir("usr/local/lib"), dir("usr/local/lib/python3.12"), dir(sitePackages),
		dir(sitePackages+"/piptool-1.0.dist-info"),
		file(sitePackages+"/piptool-1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: piptool\nVersion: 1.0\n"),
		file(sitePackages+"/piptool-1.0.dist-info/RECORD", "../../../bin/piptool,,\n"),
		dir("app"), dir("app/vendor"), dir("app/vendor/composer"),
		file("app/vendor/composer/installed.json",
			`{"packages": [{"name": "acme/tool", "version": "1.0.0", "install-path": "../acme/tool"}]}`),
		dir("app/vendor/acme"), dir("app/vendor/acme/tool"), dir("app/vendor/acme/tool/bin"),
		file("app/vendor/acme/tool/bin/tool", bin),
	)

	// dpkg names two packages and has the file list of one: what the
	// other installed cannot be told from what the image added.
	partial, _ := pushImage(t, host, "test/partial:v1",
		dir("var"), dir("var/lib"), dir("var/lib/dpkg"), dir("var/lib/dpkg/status.d"),
		file("var/lib/dpkg/status.d/tool", "Package: tool\nVersion: 1.0\nArchitecture: all\n"),
		file("var/lib/dpkg/status.d/tool.md5sums", "bbc8c6a09a87423a4a4cb43c1c9a9d49  opt/tools/owned\n"),
		file("var/lib/dpkg/status.d/coreutils", "Package: coreutils\nVersion: 9.1\nArchitecture: amd64\n"),
		dir("usr"), dir("usr/bin"),
		file("usr/bin/cat", bin),
		dir("opt"), dir("opt/tools"),
		file("opt/tools/owned", bin),
		file("opt/tools/added", bin),
	)

	artifacts := func(t *testing.T, u *Unpacker, refStr string) []string {
		t.Helper()
		u.Options.Networking = api.NetworkDisabled
		lists, err := u.Extract(t.Context(), &Reference{Ref: refStr})
		require.NoError(t, err)
		require.Len(t, lists, 1)
		var names []string
		for _, n := range lists[0].GetNodes() {
			if n.GetType() == sbom.Node_FILE {
				names = append(names, n.GetName())
			}
		}
		return names
	}

	t.Run("managed", func(t *testing.T) {
		t.Parallel()
		assert.ElementsMatch(t,
			[]string{"opt/tools/added", "usr/bin/added"},
			artifacts(t, NewUnpacker(), managed),
			"only what no package owns, system directories included",
		)
	})

	t.Run("managed scanning everything", func(t *testing.T) {
		t.Parallel()
		u := NewUnpacker()
		u.Options.ScanSystemDirs = true
		assert.ElementsMatch(t,
			[]string{
				"opt/tools/added", "opt/tools/owned",
				"usr/bin/added", "usr/bin/linked", "usr/bin/owned",
			},
			artifacts(t, u, managed),
		)
	})

	t.Run("partial file lists", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t,
			[]string{"opt/tools/added"},
			artifacts(t, NewUnpacker(), partial),
			"the listed file is left out, and so are the system directories",
		)
	})

	t.Run("language packages only", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t,
			[]string{"usr/local/bin/added"},
			artifacts(t, NewUnpacker(), language),
			"what pip and Composer installed is left out, and so are the system directories",
		)
	})

	t.Run("unmanaged", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t,
			[]string{"opt/tools/added"},
			artifacts(t, NewUnpacker(), unmanaged),
			"without a package database the system directories are skipped",
		)
	})
}

func TestExtractSingleArchIncludeFiles(t *testing.T) {
	t.Parallel()

	host := startRegistry(t)
	refStr, _ := pushTestImage(t, host)

	u := NewUnpacker()
	u.Options.IncludeFiles = true
	lists, err := u.Extract(t.Context(), &Reference{Ref: refStr})
	require.NoError(t, err)
	require.Len(t, lists, 1)

	// 1 image node + 2 packages + 1 musl file record (the R: loader file;
	// the F: directory is not emitted).
	var files []*sbom.Node
	for _, n := range lists[0].GetNodes() {
		if n.GetType() == sbom.Node_FILE {
			files = append(files, n)
		}
	}
	require.Len(t, files, 1)
}

// archImage builds a platform image carrying an apk database whose musl
// package reports the given apk architecture.
func archImage(t *testing.T, goArch, apkArch string) v1.Image {
	t.Helper()
	db := strings.ReplaceAll(apkDB, "A:x86_64", "A:"+apkArch)
	layer := makeLayer(t,
		dir("lib"), dir("lib/apk"), dir("lib/apk/db"),
		file("lib/apk/db/installed", db),
		dir("etc"),
		file("etc/os-release", alpineOSRelease),
	)
	img := makeImage(t, layer)
	img, err := mutate.ConfigFile(img, &v1.ConfigFile{Architecture: goArch, OS: "linux"})
	require.NoError(t, err)
	return img
}

func TestExtractMultiArch(t *testing.T) {
	t.Parallel()

	host := startRegistry(t)

	amd64 := archImage(t, "amd64", "x86_64")
	arm64 := archImage(t, "arm64", "aarch64")
	// A buildx-style attestation entry that must be skipped, and an OCI
	// artifact (a sigstore bundle) with no platform and a JSON layer that
	// would break the squash if it were treated as an image.
	attestation := makeImage(t, makeLayer(t, file("attestation.json", "{}")))
	bundle := makeImage(t, makeLayer(t, file("bundle.json", "{}")))

	idx := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: amd64, Descriptor: v1.Descriptor{
			Platform: &v1.Platform{OS: "linux", Architecture: "amd64"},
		}},
		mutate.IndexAddendum{Add: arm64, Descriptor: v1.Descriptor{
			Platform: &v1.Platform{OS: "linux", Architecture: "arm64"},
		}},
		mutate.IndexAddendum{Add: attestation, Descriptor: v1.Descriptor{
			Platform:    &v1.Platform{OS: "unknown", Architecture: "unknown"},
			Annotations: map[string]string{"vnd.docker.reference.type": "attestation-manifest"},
		}},
		mutate.IndexAddendum{Add: bundle, Descriptor: v1.Descriptor{
			ArtifactType: "application/vnd.dev.sigstore.bundle.v0.3+json",
		}},
	)

	refStr := host + "/test/multi:v1"
	ref, err := name.ParseReference(refStr)
	require.NoError(t, err)
	require.NoError(t, remote.WriteIndex(ref, idx))
	indexDigest, err := idx.Digest()
	require.NoError(t, err)

	u := NewUnpacker()
	lists, err := u.Extract(t.Context(), &Reference{Ref: refStr})
	require.NoError(t, err)
	require.Len(t, lists, 1)
	nl := lists[0]

	// One root: the index node, carrying the index digest and a purl
	// without an arch qualifier.
	roots := nl.GetRootNodes()
	require.Len(t, roots, 1)
	idxNode := roots[0]
	assert.Equal(t, refStr, idxNode.GetName())
	assert.Equal(t, "v1", idxNode.GetVersion())
	assert.Equal(t, "multi-arch image index", idxNode.GetDescription())
	assert.Equal(t, indexDigest.Hex, idxNode.GetHashes()[int32(sbom.HashAlgorithm_SHA256)])
	idxPurl := idxNode.GetIdentifiers()[int32(sbom.SoftwareIdentifierType_PURL)]
	assert.NotContains(t, idxPurl, "arch=")
	assert.Contains(t, idxPurl, "tag=v1")

	// The index contains exactly the two platform images (no attestation).
	edge := nl.GetEdgeByType(idxNode.GetId(), sbom.Edge_contains)
	require.NotNil(t, edge)
	require.Len(t, edge.GetTo(), 2)

	archNodes := map[string]*sbom.Node{} // arch purl qualifier -> node
	for _, id := range edge.GetTo() {
		n := nl.GetNodeByID(id)
		require.NotNil(t, n)
		purl := n.GetIdentifiers()[int32(sbom.SoftwareIdentifierType_PURL)]
		switch {
		case strings.Contains(purl, "arch=amd64"):
			archNodes["amd64"] = n
		case strings.Contains(purl, "arch=arm64"):
			archNodes["arm64"] = n
		}
	}
	require.Len(t, archNodes, 2)

	for goArch, apkArch := range map[string]string{"amd64": "x86_64", "arm64": "aarch64"} {
		archNode := archNodes[goArch]

		// Platform images are addressed by digest-pinned references: the
		// digest in the name, the hashes, and the purl version; no tag.
		assert.Contains(t, archNode.GetName(), "@sha256:")
		assert.Equal(t, "linux/"+goArch, archNode.GetDescription())
		digest := archNode.GetHashes()[int32(sbom.HashAlgorithm_SHA256)]
		assert.NotEmpty(t, digest)
		assert.Contains(t, archNode.GetName(), digest)
		purl := archNode.GetIdentifiers()[int32(sbom.SoftwareIdentifierType_PURL)]
		assert.NotContains(t, purl, "tag=")

		// Each platform image contains its own packages, with the right
		// apk arch in their purls.
		pkgEdge := nl.GetEdgeByType(archNode.GetId(), sbom.Edge_contains)
		require.NotNil(t, pkgEdge, "platform image %s should contain packages", goArch)
		require.Len(t, pkgEdge.GetTo(), 2)
		var muslPurl string
		for _, id := range pkgEdge.GetTo() {
			n := nl.GetNodeByID(id)
			if n.GetName() == "musl" {
				muslPurl = n.GetIdentifiers()[int32(sbom.SoftwareIdentifierType_PURL)]
			}
		}
		assert.Contains(t, muslPurl, "arch="+apkArch, "musl purl for %s", goArch)
	}

	// Total: 1 index + 2 platform images + 2 packages each.
	assert.Len(t, nl.GetNodes(), 7)
}

func TestExtractIndexWithoutPlatformImages(t *testing.T) {
	t.Parallel()

	host := startRegistry(t)
	attestation := makeImage(t, makeLayer(t, file("attestation.json", "{}")))
	idx := mutate.AppendManifests(empty.Index, mutate.IndexAddendum{
		Add: attestation,
		Descriptor: v1.Descriptor{
			Platform: &v1.Platform{OS: "unknown", Architecture: "unknown"},
		},
	})
	refStr := host + "/test/empty-index:v1"
	ref, err := name.ParseReference(refStr)
	require.NoError(t, err)
	require.NoError(t, remote.WriteIndex(ref, idx))

	u := NewUnpacker()
	_, err = u.Extract(t.Context(), &Reference{Ref: refStr})
	require.ErrorContains(t, err, "no platform images")
	assert.NotContains(t, err.Error(), "the image itself is", "an ordinary tag gets no referrers hint")
}

// TestExtractReferrersTag points the unpacker at the fallback tag sigstore
// and cosign keep attachments under: an index of OCI artifacts with no
// platform images. The error must name the image the tag refers to.
func TestExtractReferrersTag(t *testing.T) {
	t.Parallel()

	host := startRegistry(t)
	bundle := makeImage(t, makeLayer(t, file("bundle.json", "{}")))
	idx := mutate.AppendManifests(empty.Index, mutate.IndexAddendum{
		Add:        bundle,
		Descriptor: v1.Descriptor{ArtifactType: "application/vnd.dev.sigstore.bundle.v0.3+json"},
	})
	const digest = "51b9a4c2a68d500b861f26e17588db0d6c66677c022041bb8729cd15c98d9642"
	for _, tag := range []string{"sha256-" + digest, "sha256-" + digest + ".sbom"} {
		refStr := host + "/test/app:" + tag
		ref, err := name.ParseReference(refStr)
		require.NoError(t, err)
		require.NoError(t, remote.WriteIndex(ref, idx))

		_, err = NewUnpacker().Extract(t.Context(), &Reference{Ref: refStr})
		require.ErrorContains(t, err, "no platform images")
		assert.ErrorContains(t, err, host+"/test/app@sha256:"+digest)
	}
}

func TestIsRunnable(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		desc v1.Descriptor
		want bool
	}{
		"platform image":       {v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}, true},
		"no platform":          {v1.Descriptor{}, true},
		"config artifact type": {v1.Descriptor{ArtifactType: "application/vnd.oci.image.config.v1+json"}, true},
		"docker config type":   {v1.Descriptor{ArtifactType: "application/vnd.docker.container.image.v1+json"}, true},
		"oci artifact":         {v1.Descriptor{ArtifactType: "application/vnd.dev.sigstore.bundle.v0.3+json"}, false},
		"artifact with platform": {
			v1.Descriptor{ArtifactType: "application/spdx+json", Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}, false,
		},
		"buildx annotation": {v1.Descriptor{Annotations: map[string]string{"vnd.docker.reference.type": "attestation-manifest"}}, false},
		"unknown platform":  {v1.Descriptor{Platform: &v1.Platform{OS: "unknown", Architecture: "unknown"}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, isRunnable(&tc.desc))
		})
	}
}

func TestExtractRejectsOtherSubjects(t *testing.T) {
	t.Parallel()
	u := NewUnpacker()
	_, err := u.Extract(t.Context(), &system.LocalSystem{})
	require.ErrorContains(t, err, "cannot process subject")
	_, err = u.Extract(t.Context(), nil)
	require.ErrorContains(t, err, "nil subject")
}

func TestExtractPerLayerNotImplemented(t *testing.T) {
	t.Parallel()
	u := NewUnpacker()
	u.Options.Mode = ModePerLayer
	_, err := u.Extract(t.Context(), &Reference{Ref: "example.com/a:b"})
	require.ErrorContains(t, err, "not implemented")
}

func TestOciPurl(t *testing.T) {
	t.Parallel()
	ref, err := name.ParseReference("ghcr.io/carabiner-dev/unpack:v1.2.3")
	require.NoError(t, err)
	digest := v1.Hash{Algorithm: "sha256", Hex: "abc123"}

	purl := ociPurl(ref, digest, "arm64")
	assert.Equal(t,
		"pkg:oci/unpack@sha256%3Aabc123?"+
			"arch=arm64&repository_url="+url.QueryEscape("ghcr.io/carabiner-dev/unpack")+"&tag=v1.2.3",
		purl,
	)
}
