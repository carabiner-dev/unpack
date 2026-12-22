// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/google/uuid"
	gintoto "github.com/in-toto/attestation/go/v1"
	"github.com/package-url/packageurl-go"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector/predicate/generic"
	intoto "github.com/policylabs/collector/statement/intoto"
	"github.com/policylabs/signer"
	"github.com/protobom/protobom/pkg/formats"
	"github.com/protobom/protobom/pkg/mod"
	"github.com/protobom/protobom/pkg/sbom"
	"github.com/protobom/protobom/pkg/writer"
	"google.golang.org/protobuf/types/known/timestamppb"
	"sigs.k8s.io/release-utils/version"

	api "github.com/carabiner-dev/unpack/api/v1"
	"github.com/carabiner-dev/unpack/dependencies"
)

type bcloser struct {
	Buffer bytes.Buffer
}

func (bc *bcloser) Close() error {
	return nil
}

func (bc *bcloser) Write(d []byte) (int, error) {
	return bc.Buffer.Write(d)
}

// predicateTypeFor returns the in-toto predicate type naming what a document
// in this format is.
//
// SPDX 3 has one of its own. It is a different serialization of a different
// model, not a new version of the same document, so a consumer has to be able
// to tell from the statement whether it can read the predicate without first
// parsing it.
func predicateTypeFor(format formats.Format) (string, error) {
	switch {
	case format == formats.SPDX3JSON:
		return "https://spdx.dev/Document/v3", nil
	case format.Type() == formats.SPDXFORMAT:
		return "https://spdx.dev/Document", nil
	case format.Type() == formats.CDXFORMAT:
		return "https://cyclonedx.org/bom", nil
	default:
		return "", fmt.Errorf("unsupported format to attest: %s", format)
	}
}

// attestedSource says where the code an attestation is about came from:
// the repository it was read from at its revision. With it the subjects
// of the attestation name the revision and say where to get it.
type attestedSource struct {
	// Repository is the repository and the revision it is at.
	Repository dependencies.Repository

	// Path is the directory that was read, relative to the top of the
	// repository, with forward slashes. It is empty for the top.
	Path string

	// Unified says the graph is the unified one of the repository: the
	// attestation is then about the repository, whatever its root is.
	Unified bool
}

// attestationSubjects returns the subjects of the attestation of a node
// list.
//
// They are its root nodes, each named by its package URL and with its
// hashes for a digest. A root with no hashes is a codebase, and its digest
// is the commit it was read at. Its package URL then states a version: the
// one it has in the graph, which is the one its ecosystem knows the commit
// by (a Go module's tag or pseudo-version), and the commit when it has
// none. With a source the subject also says where to get the code: the VCS
// locator of the revision, down to the directory of the codebase.
//
// The unified graph of a repository is about the repository: its one
// subject is the repository at the commit (see Repository.RevisionPurl),
// which is also the root of the graph.
func attestationSubjects(nl *sbom.NodeList, source *attestedSource) []*gintoto.ResourceDescriptor {
	if source != nil && source.Unified && source.Repository.Commit != "" {
		return []*gintoto.ResourceDescriptor{{
			Name:             source.Repository.RevisionPurl(),
			Digest:           map[string]string{commitAlgorithm: source.Repository.Commit},
			DownloadLocation: source.Repository.Locator(source.Path),
		}}
	}

	subjects := []*gintoto.ResourceDescriptor{}
	for _, n := range nl.GetRootNodes() {
		sub := &gintoto.ResourceDescriptor{
			Digest: map[string]string{},
		}

		for a, v := range n.GetHashes() {
			if _, ok := sbom.HashAlgorithm_name[a]; !ok {
				continue
			}
			sub.Digest[strings.ToLower(sbom.HashAlgorithm_name[a])] = v
		}

		// If the subject still has no hashes, then it's a codebase. Use the commit hash
		commit := ""
		if len(sub.GetDigest()) == 0 {
			for _, ref := range n.GetExternalReferences() {
				if ref.GetType() == sbom.ExternalReference_VCS {
					for algo, h := range ref.GetHashes() {
						sub.Digest[strings.ToLower(sbom.HashAlgorithm_name[algo])] = h
					}
				}
			}
			commit = sub.GetDigest()[commitAlgorithm]
		}

		sub.DownloadLocation = n.GetUrlDownload()
		if sub.GetDownloadLocation() == "" && commit != "" && source != nil {
			sub.DownloadLocation = source.Repository.Locator(path.Join(source.Path, codebasePath(n)))
		}
		sub.Name = versionedPurl(string(n.Purl()), n.GetVersion(), commit)
		subjects = append(subjects, sub)
	}
	return subjects
}

// commitAlgorithm is the name the digest of a subject has when it is the
// commit a codebase was read at.
var commitAlgorithm = strings.ToLower(sbom.HashAlgorithm_name[int32(sbom.HashAlgorithm_SHA1)])

// versionedPurl returns a package URL with a version: its own when it has
// one, then the version given and then the commit. What is not a package
// URL, or has nothing to take a version from, is returned as it is.
func versionedPurl(purl, ver, commit string) string {
	if ver == "" {
		ver = commit
	}
	if purl == "" || ver == "" {
		return purl
	}
	parsed, err := packageurl.FromString(purl)
	if err != nil || parsed.Version != "" {
		return purl
	}
	parsed.Version = ver
	return parsed.ToString()
}

// setDownloadLocations says, on the components that are the code that was
// read, where to get that code: the VCS locator of the revision of the
// repository, down to the directory of the codebase
// (git+https://host/org/repo@commit#dir, as SPDX writes one). Those are
// the roots of the list and the tops of the codebases in it, the ones a
// repository node contains included. A component that already says where
// it is downloaded from keeps what it says, and code that was read from no
// repository, or from one with no origin, gets nothing.
func setDownloadLocations(nl *sbom.NodeList, source *attestedSource) {
	if nl == nil || source == nil || source.Repository.URL == "" {
		return
	}
	for _, n := range nl.GetNodes() {
		if n.GetUrlDownload() != "" {
			continue
		}
		isCodebase := slices.ContainsFunc(n.GetProperties(), func(p *sbom.Property) bool {
			return p.GetName() == api.PropertyCodebase
		})
		if !isCodebase && !slices.Contains(nl.GetRootElements(), n.GetId()) {
			continue
		}
		n.UrlDownload = source.Repository.Locator(path.Join(source.Path, codebasePath(n)))
	}
}

// codebasePath is the directory of the codebase a root node is of,
// relative to the directory that was read: empty for one at its top, and
// for a node that is the root of no codebase.
func codebasePath(n *sbom.Node) string {
	for _, p := range n.GetProperties() {
		if p.GetName() != api.PropertyCodebase {
			continue
		}
		if _, dir, err := dependencies.ParseCodebaseID(p.GetData()); err == nil && dir != "." {
			return dir
		}
		return ""
	}
	return ""
}

// nodeLlistToAttestation writes the nodelist to an attestation. Its
// subjects are those attestationSubjects gives: source says where the code
// came from, and is nil when it was not read from a repository.
func nodeListToAttestation(wr io.WriteCloser, format formats.Format, nl *sbom.NodeList, source *attestedSource, opts ...documentOption) error {
	predicateType, err := predicateTypeFor(format)
	if err != nil {
		return err
	}

	// Create the new attestation
	att := intoto.NewStatement()
	att.PredicateType = attestation.PredicateType(predicateType)

	att.Subject = attestationSubjects(nl, source)

	// TODO(puerco): Drop the bcloser for a plain buffer once
	// https://github.com/protobom/protobom/pull/330 merges
	bc := bcloser{
		Buffer: bytes.Buffer{},
	}

	if err := nodeListToSbom(&bc, format, nl, opts...); err != nil {
		return fmt.Errorf("rendering SBOM to predicate: %w", err)
	}

	att.Predicate = &generic.Predicate{
		Type: attestation.PredicateType(predicateType),
		Data: bc.Buffer.Bytes(),
	}

	// Now render the attestation to the writer
	enc := json.NewEncoder(wr)
	enc.SetIndent("", "  ")
	if err := enc.Encode(att); err != nil {
		return fmt.Errorf("marshaling attestation: %w", err)
	}

	return nil
}

// nodeListToSignedAttestation creates an in-toto attestation from the nodelist
// and signs it into a sigstore bundle using the provided signer.
func nodeListToSignedAttestation(s *signer.Signer, wr io.WriteCloser, format formats.Format, nl *sbom.NodeList, source *attestedSource, opts ...documentOption) error {
	// First, render the attestation to a buffer
	buf := &bcloser{Buffer: bytes.Buffer{}}
	if err := nodeListToAttestation(buf, format, nl, source, opts...); err != nil {
		return fmt.Errorf("rendering attestation: %w", err)
	}

	// Sign the attestation statement into a sigstore bundle
	bndl, err := s.SignStatement(buf.Buffer.Bytes())
	if err != nil {
		return fmt.Errorf("signing attestation: %w", err)
	}

	// Write the signed artifact to the output
	if _, err := bndl.WriteTo(wr); err != nil {
		return fmt.Errorf("writing signed bundle: %w", err)
	}

	return nil
}

// documentOption sets something on the document a node list is written
// as, beyond what every document gets.
type documentOption func(*sbom.Document)

// withAuthors names the authors of the document.
func withAuthors(authors []*sbom.Person) documentOption {
	return func(doc *sbom.Document) {
		doc.Metadata.Authors = append(doc.Metadata.Authors, authors...)
	}
}

// withComment sets the document's comment.
func withComment(comment string) documentOption {
	return func(doc *sbom.Document) {
		doc.Metadata.Comment = comment
	}
}

// contextComments say each generation context in words, for the formats
// that have no field to state it in: at what point of the software's life
// the document's data was read, and so what there was to read.
//
// Every type a document can state has its sentence, not only the ones
// unpack's own decomposers read in: a document that is re-read keeps the
// types it came with, whichever they are.
var contextComments = map[api.GenerationContext]string{
	sbom.DocumentType_DESIGN:      "SBOM type: design. Describes software as it is planned, with components that may not exist yet.",
	api.ContextSource:             "SBOM type: source. Generated from a source tree and the dependency manifests and lock files in it, before a build.",
	api.ContextBuild:              "SBOM type: build. Generated from what the build recorded of the dependencies it resolved.",
	api.ContextAnalyzed:           "SBOM type: analyzed. Generated by analyzing an artifact after it was built.",
	sbom.DocumentType_DEPLOYED:    "SBOM type: deployed. Generated from the software present on a system.",
	sbom.DocumentType_RUNTIME:     "SBOM type: runtime. Generated by observing the software while it runs.",
	sbom.DocumentType_DISCOVERY:   "SBOM type: discovery. Generated from what was observed in an environment at a point in time.",
	sbom.DocumentType_DECOMISSION: "SBOM type: decommission. Describes software that is being, or has been, retired.",
}

// withContexts states the contexts the document's data was read in, which
// is for whatever read it to say: the unpacker hands them over with the
// graph, from the decomposers that ran. None means nothing is known, and
// the document states nothing.
func withContexts(contexts []api.GenerationContext) documentOption {
	return func(doc *sbom.Document) {
		for _, generation := range contexts {
			doc.Metadata.DocumentTypes = append(doc.Metadata.DocumentTypes, &sbom.DocumentType{Type: &generation})
		}
	}
}

// commentContext writes the generation context into the document's comment
// for the formats that cannot state it otherwise. CycloneDX has lifecycle
// phases and SPDX 3 an SBOM type; SPDX 2 has neither, and a document that
// says nothing of how it was made is one a reader cannot weigh. A comment
// the document was given is kept, with the context after it.
func commentContext(doc *sbom.Document, format formats.Format) {
	if format.Type() != formats.SPDXFORMAT || format == formats.SPDX3JSON {
		return
	}
	given := doc.GetMetadata().GetComment()
	comments := []string{}
	if given != "" {
		comments = append(comments, given)
	}
	for _, documentType := range doc.GetMetadata().GetDocumentTypes() {
		if comment, ok := contextComments[documentType.GetType()]; ok && !strings.Contains(given, comment) {
			comments = append(comments, comment)
		}
	}
	doc.Metadata.Comment = strings.Join(comments, " ")
}

func nodeListToSbom(wr io.WriteCloser, format formats.Format, nl *sbom.NodeList, opts ...documentOption) error {
	doc := &sbom.Document{
		Metadata: &sbom.Metadata{
			Id:   uuid.NewString(),
			Date: timestamppb.Now(),
			Tools: []*sbom.Tool{
				{
					Name:    appname,
					Version: version.GetVersionInfo().GitVersion,
					Vendor:  "Carabiner Systems, Inc",
				},
			},
		},
		NodeList: nl,
	}
	for _, opt := range opts {
		opt(doc)
	}
	commentContext(doc, format)

	// CycloneDX has one place for what a document describes, and a graph
	// with several roots, a workspace or a directory of packages, has
	// several things to put there. Such a graph is written with none:
	// its roots are the top-level components of the document, which is
	// CycloneDX all the same. A graph with one root is written as ever.
	w := writer.New(writer.WithFormat(format), writer.WithMod(mod.CYCLONEDX_MULTIROOT_HEADLESS))
	return w.WriteStream(doc, wr)
}
