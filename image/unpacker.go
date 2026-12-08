// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package image

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/google/uuid"
	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/protobom/protobom/pkg/sbom"
	"golang.org/x/sync/errgroup"

	api "github.com/carabiner-dev/unpack/api/v1"
	"github.com/carabiner-dev/unpack/artifact"
	"github.com/carabiner-dev/unpack/system"
)

// Ensure the image unpacker satisfies the unified Unpacker interface.
var _ api.Unpacker = (*Unpacker)(nil)

// Register the image unpacker so that subjects of type "image" are routed
// here by the registry.
func init() {
	api.RegisterUnpacker(SubjectType, func() api.Unpacker { return NewUnpacker() })
}

// ExtractionMode selects how the unpacker reads the image filesystem.
type ExtractionMode int

const (
	// ModeSquash flattens all layers into a single filesystem, the way a
	// container runtime presents the image, and extracts from the result.
	ModeSquash ExtractionMode = iota

	// ModePerLayer extracts from each layer individually. Not implemented
	// yet.
	ModePerLayer
)

// Options configures the image unpacker.
type Options struct {
	// Mode selects squashed or per-layer extraction. Defaults to ModeSquash.
	Mode ExtractionMode

	// IncludeFiles is passed through to the system decomposers: when set,
	// every file installed by a package is emitted as a Node related to its
	// package.
	IncludeFiles bool

	// SkipArtifacts turns off the scan of the image filesystem for
	// artifacts carrying their own dependency data, such as Go executables.
	// The scan is on by default and runs the artifact decomposers that opt
	// into images (see api.SubjectDefaults).
	SkipArtifacts bool

	// ArtifactDecomposers switches individual artifact decomposers on or
	// off by name ("gobinary"), overriding their own defaults for images.
	// Decomposers without an entry keep their default.
	ArtifactDecomposers map[string]bool

	// ArtifactSkip adds paths the artifact scan leaves out, as
	// gitignore-style patterns relative to the image root ("/opt/vendor/",
	// "*.so"), on top of what it leaves out by default (see
	// ScanSystemDirs).
	ArtifactSkip []string

	// SkipUnclaimed leaves out the executables no artifact decomposer
	// claims. By default the scan records each one it comes across as a
	// file, with its path and hashes: a program the image carries that no
	// package accounts for and whose contents nothing describes.
	SkipUnclaimed bool

	// ArtifactAlgorithms are the hashes computed for each file the
	// artifact scan records. Empty means artifact.DefaultAlgorithms
	// (SHA-1, SHA-256 and SHA-512). Set it to leave an algorithm out or
	// to add one; an algorithm an SBOM cannot carry fails the extraction
	// (see artifact.Options.Algorithms).
	ArtifactAlgorithms []intoto.HashAlgorithm

	// ScanSystemDirs makes the artifact scan cover everything in the
	// image. By default the scan leaves out what the system packages
	// inventory: the files a package manager installed, wherever they
	// are, and, in an image whose distribution's package manager (dpkg,
	// apk, rpm) does not have the file list of every package it
	// installed, the system directories as well (/usr/bin, /usr/lib,
	// ..., see artifact.DefaultSystemSkips).
	// ArtifactSkip still applies.
	ScanSystemDirs bool

	// Networking is the network access level handed to the artifact
	// decomposers, which may resolve and enrich what they read from an
	// artifact through package registries. The system decomposers work
	// offline and ignore it.
	Networking api.NetworkLevel

	// RecordLayers adds one structural node per image layer, related to
	// the image through a contains edge. Layers are identified by their
	// diff id — the digest of the uncompressed layer — and carry no
	// packages: the package inventory always reads from the squashed
	// filesystem.
	RecordLayers bool

	// Hooks receives download progress notifications, e.g. to render a
	// progress indicator. Optional.
	Hooks *PullHooks
}

// DefaultOptions is the zero-value configuration used by NewUnpacker.
var DefaultOptions = Options{}

// NewUnpacker returns an image unpacker with the default options.
func NewUnpacker() *Unpacker {
	return &Unpacker{Options: DefaultOptions}
}

// Unpacker extracts dependency data from container images. It downloads the
// image, squashes its layers into the filesystem a running container would
// see, and reads the installed system packages and the artifacts carrying
// their own dependency data out of it.
type Unpacker struct {
	Options Options
}

// Extract pulls the image referenced by the subject — or reads it from
// the subject's archive — and returns its dependency graph: a node
// describing the image with the system packages and the artifacts found in
// its filesystem as descendants.
func (u *Unpacker) Extract(ctx context.Context, subject api.DecomposableSubject) ([]*sbom.NodeList, error) {
	extractions, err := u.Extractions(ctx, subject)
	return api.NodeLists(extractions), err
}

var _ api.ExtractionUnpacker = (*Unpacker)(nil)

// Extractions is Extract, returning with the graph the contexts it was
// read in: an image is something built that is taken apart, and what is
// found in it adds the contexts of the decomposers that read it.
func (u *Unpacker) Extractions(ctx context.Context, subject api.DecomposableSubject) ([]*api.Extraction, error) {
	if subject == nil {
		return nil, fmt.Errorf("image unpacker received a nil subject")
	}
	ref, ok := subject.(*Reference)
	if !ok {
		return nil, fmt.Errorf(
			"image unpacker cannot process subject of type %q", subject.DecomposableType(),
		)
	}
	if u.Options.Mode == ModePerLayer {
		return nil, fmt.Errorf("per-layer extraction is not implemented yet")
	}

	if ref.Archive != "" {
		return u.extractArchive(ctx, ref)
	}

	nref, err := name.ParseReference(ref.Ref)
	if err != nil {
		return nil, fmt.Errorf("parsing image reference %q: %w", ref.Ref, err)
	}

	desc, err := remote.Get(nref, u.remoteOptions(ctx)...)
	if err != nil {
		return nil, fmt.Errorf("fetching %q: %w", ref.Ref, err)
	}

	var extraction *api.Extraction
	if desc.MediaType.IsIndex() {
		idx, err := desc.ImageIndex()
		if err != nil {
			return nil, fmt.Errorf("reading image index %q: %w", ref.Ref, err)
		}
		extraction, err = u.extractIndex(ctx, ref.Ref, nref, idx)
		if err != nil {
			return nil, err
		}
	} else {
		img, err := desc.Image()
		if err != nil {
			return nil, fmt.Errorf("reading image %q: %w", ref.Ref, err)
		}
		extraction, err = u.extractImage(ctx, ref.Ref, nref, img)
		if err != nil {
			return nil, err
		}
	}
	return []*api.Extraction{extraction}, nil
}

// extractIndex handles a multi-arch image index: each platform image is
// squashed and extracted concurrently, and the results are assembled under
// a node describing the index — index node → (contains) → one node per arch
// image → (contains) → its system packages.
func (u *Unpacker) extractIndex(ctx context.Context, refStr string, nref name.Reference, idx v1.ImageIndex) (*api.Extraction, error) {
	manifest, err := idx.IndexManifest()
	if err != nil {
		return nil, fmt.Errorf("reading index manifest: %w", err)
	}

	// Collect the platform images, skipping entries that are not runnable
	// images: OCI artifacts such as signatures, attestations and attached
	// SBOMs, and buildx attestation manifests.
	var members []*v1.Descriptor
	for i := range manifest.Manifests {
		m := &manifest.Manifests[i]
		if !m.MediaType.IsImage() || !isRunnable(m) {
			continue
		}
		members = append(members, m)
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("index %q has no platform images%s", refStr, referrersTagHint(nref))
	}

	// Extract every platform image in parallel. Each one is addressed by
	// its digest-pinned reference.
	lists := make([]*api.Extraction, len(members))
	g, gctx := errgroup.WithContext(ctx)
	for i, m := range members {
		g.Go(func() error {
			img, err := idx.Image(m.Digest)
			if err != nil {
				return fmt.Errorf("reading platform image %s: %w", m.Digest, err)
			}
			archRef := nref.Context().Name() + "@" + m.Digest.String()
			archNref, err := name.ParseReference(archRef)
			if err != nil {
				return fmt.Errorf("building platform reference: %w", err)
			}
			nl, err := u.extractImage(gctx, archRef, archNref, img)
			if err != nil {
				return fmt.Errorf("extracting %s: %w", platformString(m.Platform), err)
			}
			lists[i] = nl
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}

	digest, err := idx.Digest()
	if err != nil {
		return nil, fmt.Errorf("reading index digest: %w", err)
	}

	nl := sbom.NewNodeList()
	node := imageNode(refStr, nref, digest, "", "")
	node.Description = "multi-arch image index"
	nl.AddRootNode(node)
	for _, arch := range lists {
		if err := nl.RelateNodeListAtID(arch.NodeList, node.GetId(), sbom.Edge_contains); err != nil {
			return nil, fmt.Errorf("relating platform image to index node: %w", err)
		}
	}
	return api.NewExtraction(nl, api.MergedContexts(lists)...), nil
}

// isRunnable reports whether an index entry is a platform image rather
// than something else stored as a manifest. An entry whose artifact type
// is anything but an image config is an OCI 1.1 artifact (a sigstore
// bundle, a cosign signature, an attached SBOM); tools may state the
// config media type as the artifact type of a plain image, which is what
// OCI defines it to be. A buildx attestation manifest is marked by its
// annotation or by the "unknown/unknown" platform.
func isRunnable(desc *v1.Descriptor) bool {
	if at := types.MediaType(desc.ArtifactType); at != "" && at != types.OCIConfigJSON && at != types.DockerConfigJSON {
		return false
	}
	if desc.Annotations["vnd.docker.reference.type"] == "attestation-manifest" {
		return false
	}
	return desc.Platform == nil ||
		desc.Platform.OS != "unknown" || desc.Platform.Architecture != "unknown"
}

// referrersTag matches the fallback tags registries hold referrers under
// when the referrers API is unavailable: "sha256-<digest>", optionally with
// a suffix such as ".sig", ".att" or ".sbom", pointing at what is attached
// to the image with that digest.
var referrersTag = regexp.MustCompile(`^sha256-([0-9a-f]{64})(\..*)?$`)

// referrersTagHint returns a hint for an index without platform images when
// the reference is a referrers tag, naming the image the tag refers to.
func referrersTagHint(nref name.Reference) string {
	tag, ok := nref.(name.Tag)
	if !ok {
		return ""
	}
	m := referrersTag.FindStringSubmatch(tag.TagStr())
	if m == nil {
		return ""
	}
	return fmt.Sprintf(
		"; the tag holds what is attached to an image (signatures, attestations, SBOMs), the image itself is %s@sha256:%s",
		tag.Context().Name(), m[1],
	)
}

// platformString renders a platform for error messages, tolerating nil.
func platformString(p *v1.Platform) string {
	if p == nil {
		return "unknown platform"
	}
	return p.String()
}

// remoteOptions assembles the go-containerregistry options used for all
// registry operations: the caller's context and the ambient credentials
// (docker config et al.).
func (u *Unpacker) remoteOptions(ctx context.Context) []remote.Option {
	return []remote.Option{
		remote.WithContext(ctx),
		remote.WithAuthFromKeychain(fallbackKeychain{inner: authn.DefaultKeychain}),
	}
}

// fallbackKeychain resolves credentials through the wrapped keychain but
// degrades to anonymous access when resolution itself fails — for example
// when a docker credential helper is configured but broken (expired gcloud
// login, missing helper binary). Most images we unpack are public, and a
// broken helper should not prevent reading them; genuinely private images
// then fail with the registry's own authorization error instead.
type fallbackKeychain struct {
	inner authn.Keychain
}

func (k fallbackKeychain) Resolve(r authn.Resource) (authn.Authenticator, error) {
	auth, err := k.inner.Resolve(r)
	if err != nil {
		//nolint:nilerr // swallowing the error is this type's purpose: degrade to anonymous
		return authn.Anonymous, nil
	}
	return auth, nil
}

// extractImage squashes a single-arch image and returns a NodeList rooted
// at a node describing the image. The system packages and the artifacts
// found in the filesystem are related to it as what the image contains; an
// artifact's own dependency graph hangs below its file node.
func (u *Unpacker) extractImage(ctx context.Context, refStr string, nref name.Reference, img v1.Image) (*api.Extraction, error) {
	digest, err := img.Digest()
	if err != nil {
		return nil, fmt.Errorf("reading image digest: %w", err)
	}
	var arch, osName string
	if cfg, err := img.ConfigFile(); err == nil && cfg != nil {
		arch, osName = cfg.Architecture, cfg.OS
	}

	fsys, cleanup, err := squashToFS(ctx, img, u.Options.Hooks)
	if err != nil {
		return nil, fmt.Errorf("squashing image filesystem: %w", err)
	}
	defer cleanup() //nolint:errcheck // best-effort temp cleanup

	pkgLists, ownership, err := u.extractSystemPackages(ctx, fsys)
	if err != nil {
		return nil, err
	}
	owned, distribution := ownedFiles(fsys, ownership)
	artifactLists, err := u.extractArtifacts(ctx, fsys, owned, distribution)
	if err != nil {
		return nil, err
	}

	nl := sbom.NewNodeList()
	node := imageNode(refStr, nref, digest, arch, osName)
	nl.AddRootNode(node)
	for _, pkgs := range pkgLists {
		if err := nl.RelateNodeListAtID(pkgs.NodeList, node.GetId(), sbom.Edge_contains); err != nil {
			return nil, fmt.Errorf("relating packages to image node: %w", err)
		}
	}
	for _, art := range artifactLists {
		if err := nl.RelateNodeListAtID(art.NodeList, node.GetId(), sbom.Edge_contains); err != nil {
			return nil, fmt.Errorf("relating artifacts to image node: %w", err)
		}
	}
	if u.Options.RecordLayers {
		if err := recordLayers(nl, node, img); err != nil {
			return nil, err
		}
	}

	// The image is itself something built, read by taking it apart,
	// whatever is then found in it.
	extraction := api.NewExtraction(nl, api.ContextAnalyzed)
	extraction.AddContexts(api.MergedContexts(pkgLists)...)
	extraction.AddContexts(api.MergedContexts(artifactLists)...)
	return extraction, nil
}

// recordLayers adds the image's layers to the node list as structural
// nodes hanging off the image node, in layer order, each carrying its
// diff id as name and hash.
func recordLayers(nl *sbom.NodeList, image *sbom.Node, img v1.Image) error {
	layers, err := img.Layers()
	if err != nil {
		return fmt.Errorf("reading image layers: %w", err)
	}
	layerList := sbom.NewNodeList()
	for _, layer := range layers {
		diffID, err := layer.DiffID()
		if err != nil {
			return fmt.Errorf("reading layer diff id: %w", err)
		}
		node := &sbom.Node{
			Id:      uuid.NewString(),
			Type:    sbom.Node_PACKAGE,
			Name:    diffID.String(),
			Comment: "container image layer",
		}
		if algo := hashAlgorithm(diffID.Algorithm); algo != sbom.HashAlgorithm_UNKNOWN {
			node.Hashes = map[int32]string{int32(algo): diffID.Hex}
		}
		layerList.AddRootNode(node)
	}
	if err := nl.RelateNodeListAtID(layerList, image.GetId(), sbom.Edge_contains); err != nil {
		return fmt.Errorf("relating layers to image node: %w", err)
	}
	return nil
}

// extractSystemPackages routes the squashed filesystem to the SystemPackages
// unpacker through the registry, passing down the files option. When the
// artifact scan is to leave out the files of the packages, it also returns
// which those are, read in the same pass; the ownership is nil otherwise.
func (u *Unpacker) extractSystemPackages(
	ctx context.Context, fsys fs.FS,
) ([]*api.Extraction, *system.FileOwnership, error) {
	subject := &system.Filesystem{FS: fsys}
	unpacker, err := api.UnpackerFor(subject)
	if err != nil {
		return nil, nil, fmt.Errorf("locating system unpacker: %w", err)
	}
	su, ok := unpacker.(*system.Unpacker)
	if ok {
		su.Options.IncludeFiles = u.Options.IncludeFiles
	}

	if !ok || u.Options.SkipArtifacts || u.Options.ScanSystemDirs {
		lists, err := api.Extractions(ctx, unpacker, subject)
		if err != nil {
			return nil, nil, fmt.Errorf("extracting system packages: %w", err)
		}
		return lists, nil, nil
	}

	lists, ownership, err := su.ExtractionsWithOwnership(ctx, subject)
	if err != nil {
		return nil, nil, fmt.Errorf("extracting system packages: %w", err)
	}
	return lists, ownership, nil
}

// ownedFiles returns the files the image's package managers installed, as
// paths relative to the image root, for the artifact scan to leave out. A
// database records a path as the package ships it, which on a system that
// links directories together (/bin to /usr/bin, say) is not where the file
// is in the squashed filesystem, so the directory of each path is resolved
// through the image's symlinks. The set is empty when the image has no
// package manager or its databases record no files, and nil when there is
// no ownership, which is when the scan has no use for it. distribution
// says whether the distribution's own package manager listed the files of
// every package it installed.
func ownedFiles(fsys fs.FS, ownership *system.FileOwnership) (owned map[string]struct{}, distribution bool) {
	if ownership == nil {
		return nil, false
	}

	tfs, _ := fsys.(*tarFS) //nolint:errcheck // any other filesystem is taken as it is
	owned = make(map[string]struct{}, len(ownership.Files))
	for _, p := range ownership.Files {
		rel := path.Clean(strings.TrimPrefix(p, "/"))
		if rel == "." || !fs.ValidPath(rel) {
			continue
		}
		if tfs != nil {
			if dir, err := tfs.resolve(path.Dir(rel), maxLinkDepth); err == nil {
				rel = path.Join(dir, path.Base(rel))
			}
		}
		owned[rel] = struct{}{}
	}
	return owned, ownership.Distribution
}

// extractArtifacts routes the squashed filesystem to the artifact unpacker
// through the registry. The unpacker runs with its own defaults for images,
// adjusted by the options: the master switch, the per-decomposer overrides,
// the skip list and the networking level. The scan leaves out the files a
// package manager installed (owned). When the distribution's own package
// manager listed the files of all its packages, it covers the rest of the
// image, the system directories included.
func (u *Unpacker) extractArtifacts(
	ctx context.Context, fsys fs.FS, owned map[string]struct{}, distribution bool,
) ([]*api.Extraction, error) {
	if u.Options.SkipArtifacts {
		return nil, nil
	}
	subject := &artifact.Filesystem{FS: fsys}
	unpacker, err := api.UnpackerFor(subject)
	if err != nil {
		return nil, fmt.Errorf("locating artifact unpacker: %w", err)
	}
	if au, ok := unpacker.(*artifact.Unpacker); ok {
		opts := au.DefaultsFor(SubjectType)
		maps.Copy(opts.Decomposers, u.Options.ArtifactDecomposers)
		if u.Options.ScanSystemDirs || distribution {
			opts.Skip = nil
		}
		opts.SkipFiles = owned
		if u.Options.SkipUnclaimed {
			opts.RecordUnclaimed = false
		}
		opts.Skip = append(opts.Skip, u.Options.ArtifactSkip...)
		if len(u.Options.ArtifactAlgorithms) > 0 {
			opts.Algorithms = u.Options.ArtifactAlgorithms
		}
		opts.Networking = u.Options.Networking
		au.Options = opts
	}

	lists, err := api.Extractions(ctx, unpacker, subject)
	if err != nil {
		return nil, fmt.Errorf("extracting artifacts: %w", err)
	}
	return lists, nil
}

// imageNode builds the node describing a single-arch image: the reference
// as the name, the manifest digest in the hashes, and a pkg:oci purl.
func imageNode(refStr string, nref name.Reference, digest v1.Hash, arch, osName string) *sbom.Node {
	node := &sbom.Node{
		Id:             uuid.NewString(),
		Type:           sbom.Node_PACKAGE,
		Name:           refStr,
		PrimaryPurpose: []sbom.Purpose{sbom.Purpose_CONTAINER},
	}
	// Untagged archive images have no reference to derive a purl or a
	// version from; their name is the image digest.
	if nref != nil {
		node.Identifiers = map[int32]string{
			int32(sbom.SoftwareIdentifierType_PURL): ociPurl(nref, digest, arch),
		}
		if tag, ok := nref.(name.Tag); ok {
			node.Version = tag.TagStr()
		}
	}
	if algo := hashAlgorithm(digest.Algorithm); algo != sbom.HashAlgorithm_UNKNOWN {
		node.Hashes = map[int32]string{int32(algo): digest.Hex}
	}
	if osName != "" {
		// Record the platform on the node for human consumption; the purl
		// carries the arch qualifier for machines.
		node.Description = osName + "/" + arch
	}
	return node
}

// ociPurl builds a pkg:oci purl per the purl-spec oci definition: the name
// is the last path component of the repository, the version is the manifest
// digest, and qualifiers carry the arch, repository URL and tag.
//
//	pkg:oci/debian@sha256%3A244fd47e07d1...?repository_url=index.docker.io%2Flibrary%2Fdebian&tag=latest
func ociPurl(nref name.Reference, digest v1.Hash, arch string) string {
	repo := nref.Context()

	var b strings.Builder
	b.WriteString("pkg:oci/")
	b.WriteString(strings.ToLower(path.Base(repo.RepositoryStr())))
	b.WriteByte('@')
	// The digest is the purl version; its colon must be percent-encoded.
	b.WriteString(strings.ReplaceAll(digest.String(), ":", "%3A"))

	q := url.Values{}
	if arch != "" {
		q.Set("arch", strings.ToLower(arch))
	}
	q.Set("repository_url", repo.Name())
	if tag, ok := nref.(name.Tag); ok {
		q.Set("tag", tag.TagStr())
	}
	b.WriteByte('?')
	b.WriteString(q.Encode())
	return b.String()
}

// hashAlgorithm maps an OCI digest algorithm to protobom's enum.
func hashAlgorithm(algo string) sbom.HashAlgorithm {
	switch strings.ToLower(algo) {
	case "sha256":
		return sbom.HashAlgorithm_SHA256
	case "sha512":
		return sbom.HashAlgorithm_SHA512
	}
	return sbom.HashAlgorithm_UNKNOWN
}

// RegisterDecomposer is a no-op: the image unpacker has no decomposers of
// its own; it delegates to the unpackers of the subjects it discovers
// inside the image.
func (u *Unpacker) RegisterDecomposer(api.Decomposer) {}

// UnregisterDecomposer is a no-op; see RegisterDecomposer.
func (u *Unpacker) UnregisterDecomposer(api.Decomposer) {}
