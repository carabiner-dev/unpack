// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package dependencies

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/package-url/packageurl-go"
	"github.com/protobom/protobom/pkg/sbom"

	api "github.com/carabiner-dev/unpack/api/v1"
)

// The properties the unified graph keeps what it knows of a codebase in.
// A codebase at the top of the repository has no node of its own there:
// its root is the repository's, and what the root said of itself is
// recorded on the repository node under these names, once per codebase.
// The codebase itself is named by api.PropertyCodebase, which every root
// carries, unified or not.
const (
	PropertyUnifiedCodebase = api.PropertyCodebase
	PropertyUnifiedName     = "x-carabiner-unpack-name"
	PropertyUnifiedVersion  = "x-carabiner-unpack-version"
	PropertyUnifiedPurl     = "x-carabiner-unpack-purl"
	PropertyUnifiedPurpose  = "x-carabiner-unpack-purpose"
	PropertyUnifiedLicense  = "x-carabiner-unpack-license"
)

// ErrNoCodebases is returned when a tree holds no codebase to unify.
var ErrNoCodebases = errors.New("no codebases found")

// Repository says which repository a source tree is, and at which
// revision: the identity of the root of its unified graph.
type Repository struct {
	// URL is where the repository lives ("https://github.com/org/repo").
	// Without one the root is named by Name alone.
	URL string

	// Name names the repository when it has no URL, or when the URL's
	// path is not the name wanted.
	Name string

	// Commit is the revision the tree is at.
	Commit string

	// Version is the version of the revision, when it has one. The
	// commit stands for it otherwise.
	Version string
}

// RevisionPurl is the package URL of the repository at the revision the
// tree is at, to name exactly what was read: on a forge with a package
// URL type of its own (see forgePurlTypes) the version is the commit,
// which the forge resolves, and elsewhere it is the version, with the
// commit standing for it when there is none. It is empty for a repository
// with neither a URL nor a name.
func (repository Repository) RevisionPurl() string {
	host, repoPath := splitRepositoryURL(repository.URL)
	name := repository.Name
	if name == "" {
		name = repoPath
	}
	version := repository.Version
	if _, forge := forgePurlTypes[host]; (forge && repository.Commit != "") || version == "" {
		version = repository.Commit
	}
	return repositoryPurl(host, repoPath, name, version)
}

// Locator is the VCS locator of the revision the tree is at, as SPDX
// writes one: git+https://host/org/repo@commit, with #path after it for a
// path inside the repository. A repository with no URL has none.
func (repository Repository) Locator(subpath string) string {
	if repository.URL == "" {
		return ""
	}
	locator := "git+" + repository.URL
	if repository.Commit != "" {
		locator += "@" + repository.Commit
	}
	if subpath = strings.Trim(path.Clean("/"+subpath), "/"); subpath != "" {
		locator += "#" + subpath
	}
	return locator
}

// CodebaseExtraction is the graph of one codebase of a tree.
type CodebaseExtraction struct {
	Codebase   CodebaseInfo
	Extraction *api.Extraction
}

// ErrCodebaseNotFound is returned when a codebase asked for by its id is
// not in the tree.
var ErrCodebaseNotFound = errors.New("codebase not found")

// UnifiedExtraction reads the codebases under a path and returns one
// graph of them, rooted at the repository (see Unify): every codebase
// there is or, when ids are given, those alone. One that is asked for and
// is not there is an error (ErrCodebaseNotFound).
//
// With Options.IndexFiles the graph lists the files of the repository:
// all of those under the path, whichever codebases were read, hanging
// from the repository and named by their path from it. They are listed
// once, from the top, and not by each codebase from its directory: a file
// at the top belongs to no codebase, and one of a codebase inside another
// would be listed by both.
func (unpacker *Unpacker) UnifiedExtraction(
	ctx context.Context, dir string, repository Repository, ids ...string,
) (*api.Extraction, error) {
	codebases, err := unpacker.ListCodebases(ctx, dir)
	if err != nil {
		return nil, fmt.Errorf("listing codebases: %w", err)
	}
	if codebases, err = SelectCodebases(codebases, ids); err != nil {
		return nil, err
	}
	if len(codebases) == 0 {
		return nil, ErrNoCodebases
	}

	// Each codebase is read on its own, as a caller asking for one would,
	// on a copy of the unpacker so the filter does not outlive the call.
	extractions := make([]CodebaseExtraction, 0, len(codebases))
	for _, cb := range codebases {
		single := *unpacker
		single.Options.CodebaseFilter = cb.ID
		single.Options.IndexFiles = false
		read, err := single.Extractions(ctx, &Codebase{Path: dir})
		if err != nil {
			return nil, fmt.Errorf("extracting %s: %w", cb.ID, err)
		}
		for _, extraction := range read {
			extractions = append(extractions, CodebaseExtraction{Codebase: cb, Extraction: extraction})
		}
	}
	unified := Unify(repository, extractions)
	if unpacker.Options.IndexFiles {
		if err := indexFiles(ctx, &unpacker.Options, unified.NodeList, dir); err != nil {
			return nil, err
		}
	}
	return unified, nil
}

// SelectCodebases returns, of the codebases found in a tree, those named
// by the ids, in the order found: all of them when no id is given. An id
// is read as ParseCodebaseID reads it, so its older forms select too. One
// that names no codebase found is an error (ErrCodebaseNotFound).
func SelectCodebases(found []CodebaseInfo, ids []string) ([]CodebaseInfo, error) {
	if len(ids) == 0 {
		return found, nil
	}
	wanted := make(map[string]bool, len(ids))
	for _, id := range ids {
		language, canonical, err := ParseCodebaseID(id)
		if err != nil {
			return nil, fmt.Errorf("codebase %q: %w", id, err)
		}
		wanted[language+":"+canonical] = false
	}
	selected := make([]CodebaseInfo, 0, len(wanted))
	for _, cb := range found {
		if _, ok := wanted[cb.ID]; ok {
			wanted[cb.ID] = true
			selected = append(selected, cb)
		}
	}
	missing := []string{}
	for id, there := range wanted {
		if !there {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return nil, fmt.Errorf("%w: %s", ErrCodebaseNotFound, strings.Join(missing, ", "))
	}
	return selected, nil
}

// Unify puts the graphs of a repository's codebases into one, with a
// single root: the repository at its revision. It is the root whatever
// the tree holds, one codebase or many, so that a unified graph always
// describes the same thing. A graph rooted at a codebase is what reading
// that codebase on its own gives.
//
// A codebase is what the repository is made of, not something it depends
// on, so where a codebase's root goes is decided by where the codebase
// is:
//
//   - A codebase at the top of the repository is the repository. Its
//     root has no node in the unified graph: what hung from it hangs
//     from the repository node, and what it said of itself (its name,
//     version, package URL, purpose and licenses) is recorded there as
//     properties.
//   - A codebase below the top keeps its roots, which the repository
//     contains.
//
// A codebase that has several roots is a workspace: its own package and
// the members below it. At the top of the repository, the root its
// decomposer marked as the codebase's own (api.PropertyCodebaseRoot) is
// the repository and the members keep their nodes. A workspace with no
// package of its own has none marked and keeps every root.
//
// The codebases are taken in the order of their ids, whatever order they
// were read in, so the same tree gives the same graph.
func Unify(repository Repository, extractions []CodebaseExtraction) *api.Extraction {
	extractions = slices.Clone(extractions)
	slices.SortStableFunc(extractions, func(a, b CodebaseExtraction) int {
		return strings.Compare(a.Codebase.ID, b.Codebase.ID)
	})

	unified := sbom.NewNodeList()
	root := repositoryNode(repository)
	unified.AddRootNode(root)
	result := api.NewExtraction(unified)

	for _, ce := range extractions {
		if ce.Extraction == nil || ce.Extraction.NodeList == nil {
			continue
		}
		result.AddContexts(ce.Extraction.Contexts...)
		graph := ce.Extraction.NodeList
		roots := graph.GetRootNodes()
		blended := topRoot(ce.Codebase, roots)

		for _, node := range graph.GetNodes() {
			if blended != nil && node.GetId() == blended.GetId() {
				continue
			}
			unified.AddNode(node)
		}
		if blended != nil {
			blendRoot(root, blended, ce.Codebase.ID)
			addEdgesFrom(unified, graph, blended.GetId(), root.GetId())
		} else {
			addEdgesFrom(unified, graph, "", "")
		}
		contained := make([]string, 0, len(roots))
		for _, r := range roots {
			if r == blended {
				continue
			}
			api.SetCodebase(r, ce.Codebase.ID)
			contained = append(contained, r.GetId())
		}
		if len(contained) > 0 {
			unified.AddEdge(&sbom.Edge{Type: sbom.Edge_contains, From: root.GetId(), To: contained})
		}
	}
	return result
}

// rootCodebasePath is the canonical path of a codebase at the top of the
// tree.
const rootCodebasePath = "."

// topRoot returns the root of a codebase that is the repository itself,
// or nil when none is: the only root of a codebase at the top or, of
// several, the one marked as the codebase's own package.
func topRoot(codebase CodebaseInfo, roots []*sbom.Node) *sbom.Node {
	if codebase.Path != rootCodebasePath {
		return nil
	}
	if len(roots) == 1 {
		return roots[0]
	}
	for _, r := range roots {
		if api.IsCodebaseRoot(r) {
			return r
		}
	}
	return nil
}

// addEdgesFrom copies a graph's edges into the unified one, with the node
// replaced standing in for the one it replaces at either end.
func addEdgesFrom(unified, graph *sbom.NodeList, replaced, replacement string) {
	swap := func(id string) string {
		if replaced != "" && id == replaced {
			return replacement
		}
		return id
	}
	for _, e := range graph.GetEdges() {
		edge := &sbom.Edge{Type: e.GetType(), From: swap(e.GetFrom()), To: make([]string, 0, len(e.GetTo()))}
		for _, to := range e.GetTo() {
			edge.To = append(edge.To, swap(to))
		}
		unified.AddEdge(edge)
	}
}

// blendRoot records on the repository node what the root of a codebase at
// the top said of itself, and takes from it what the repository does not
// say and the codebase does: its licenses, its suppliers and its purpose.
// The repository's identity (its name, version and package URL) stands.
func blendRoot(repository, root *sbom.Node, codebaseID string) {
	record := func(name, data string) {
		if data != "" {
			repository.Properties = append(repository.Properties, &sbom.Property{Name: name, Data: data})
		}
	}
	api.SetCodebase(repository, codebaseID)
	record(PropertyUnifiedName, root.GetName())
	record(PropertyUnifiedVersion, root.GetVersion())
	record(PropertyUnifiedPurl, root.GetIdentifiers()[int32(sbom.SoftwareIdentifierType_PURL)])
	for _, purpose := range root.GetPrimaryPurpose() {
		record(PropertyUnifiedPurpose, purpose.String())
	}
	for _, license := range root.GetLicenses() {
		record(PropertyUnifiedLicense, license)
	}

	if len(repository.GetLicenses()) == 0 {
		repository.Licenses = slices.Clone(root.GetLicenses())
		repository.LicenseConcluded = root.GetLicenseConcluded()
	}
	if len(repository.GetSuppliers()) == 0 {
		repository.Suppliers = root.GetSuppliers()
	}
	if len(repository.GetPrimaryPurpose()) == 0 {
		repository.PrimaryPurpose = slices.Clone(root.GetPrimaryPurpose())
	}
	// What else the root pointed at (its home page, the repository its
	// manifest names) is still true of the repository. The commit the
	// decomposers record is the repository node's own.
	for _, ref := range root.GetExternalReferences() {
		if ref.GetType() == sbom.ExternalReference_VCS && ref.GetUrl() == "" {
			continue
		}
		repository.ExternalReferences = append(repository.ExternalReferences, ref)
	}
	// Its properties too, but for the mark that told it from the members
	// and the codebase's id, recorded above.
	for _, p := range root.GetProperties() {
		if p.GetName() != api.PropertyCodebaseRoot && p.GetName() != api.PropertyCodebase {
			repository.Properties = append(repository.Properties, p)
		}
	}
}

// repositoryNode is the root of a unified graph: the repository at its
// revision, as the release decomposer states a release's.
func repositoryNode(repository Repository) *sbom.Node {
	host, repoPath := splitRepositoryURL(repository.URL)
	name := repository.Name
	if name == "" {
		name = repoPath
	}
	version := repository.Version
	if version == "" {
		version = repository.Commit
	}
	node := &sbom.Node{
		Id:      uuid.NewString(),
		Type:    sbom.Node_PACKAGE,
		Name:    name,
		Version: version,
	}
	if repository.Commit != "" {
		node.Hashes = map[int32]string{int32(sbom.HashAlgorithm_SHA1): repository.Commit}
	}
	if purl := repositoryPurl(host, repoPath, name, version); purl != "" {
		node.Identifiers = map[int32]string{int32(sbom.SoftwareIdentifierType_PURL): purl}
	}
	if repository.URL != "" {
		node.UrlHome = repository.URL
		ref := &sbom.ExternalReference{Type: sbom.ExternalReference_VCS, Url: "git+" + repository.URL}
		if repository.Commit != "" {
			ref.Url += "@" + repository.Commit
			ref.Hashes = map[int32]string{int32(sbom.HashAlgorithm_SHA1): repository.Commit}
		}
		node.ExternalReferences = append(node.ExternalReferences, ref)
	}
	return node
}

// splitRepositoryURL returns the host and the path of a repository's URL,
// the path without slashes around it or a ".git" after it.
func splitRepositoryURL(repositoryURL string) (host, repoPath string) {
	u, err := url.Parse(repositoryURL)
	if err != nil || u.Host == "" {
		return "", ""
	}
	return strings.ToLower(u.Hostname()), strings.TrimSuffix(strings.Trim(u.Path, "/"), ".git")
}

// The forges whose repositories have a package URL type of their own.
var forgePurlTypes = map[string]string{
	"github.com": packageurl.TypeGithub,
	"gitlab.com": packageurl.TypeGitlab,
}

// repositoryPurl is the package URL of a repository at a version: of its
// forge's type where the forge has one, generic otherwise.
func repositoryPurl(host, repoPath, name, version string) string {
	if purlType, ok := forgePurlTypes[host]; ok && strings.Contains(repoPath, "/") {
		// Namespaces and names of these types are canonically lowercase.
		repo := strings.ToLower(repoPath)
		return packageurl.NewPackageURL(purlType, path.Dir(repo), path.Base(repo), version, nil, "").ToString()
	}
	if name == "" {
		return ""
	}
	namespace := ""
	if strings.Contains(name, "/") {
		namespace = path.Dir(name)
	}
	return packageurl.NewPackageURL(packageurl.TypeGeneric, namespace, path.Base(name), version, nil, "").ToString()
}
