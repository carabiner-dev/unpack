// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package rust

import (
	"fmt"
	"sort"
	"strconv"

	"github.com/google/uuid"
	"github.com/protobom/protobom/pkg/sbom"

	api "github.com/carabiner-dev/unpack/api/v1"
	"github.com/carabiner-dev/unpack/license"
)

// TODO(puerco): Enrich from https://crates.io/api/v1/crates/quote/1.0.35

// DependencyTree builds a complete dependency graph from Cargo files.
type DependencyTree struct {
	cargoToml *CargoToml
	cargoLock *CargoLock
	opts      *Options

	// Indexes for quick lookup
	pkgByKey  map[PackageKey]*LockPackage
	pkgByName map[string][]*LockPackage

	// Direct dependency types from Cargo.toml
	directDeps map[string]DependencyType

	// memberDeps holds the same for the project's other local packages,
	// by package name, when their manifests were given.
	memberDeps map[string]map[string]DependencyType

	// Cache of created nodes by package key
	nodeCache map[PackageKey]*sbom.Node
}

// NewDependencyTree creates a new dependency tree from parsed Cargo files.
func NewDependencyTree(toml *CargoToml, lock *CargoLock, opts *Options) *DependencyTree {
	pkgByKey, pkgByName := lock.BuildPackageIndex()

	return &DependencyTree{
		cargoToml:  toml,
		cargoLock:  lock,
		opts:       opts,
		pkgByKey:   pkgByKey,
		pkgByName:  pkgByName,
		directDeps: toml.GetDirectDependencies(),
		nodeCache:  make(map[PackageKey]*sbom.Node),
	}
}

// Build constructs the complete dependency graph as a protobom NodeList.
func (dt *DependencyTree) Build(opts *api.DecomposerOptions) (*sbom.NodeList, error) {
	nl := sbom.NewNodeList()

	roots := dt.rootPackages()
	if len(roots) == 0 {
		return nil, fmt.Errorf("no root package found in Cargo.lock")
	}

	// The root nodes come first, all of them, so that a root another
	// root depends on is found already made when the walk reaches it:
	// it is related as it is, and not made a second time.
	for _, root := range roots {
		rootNode := dt.createNode(root)

		// The license is the one Cargo.toml states, for the package it
		// describes.
		if dt.cargoToml.Package.License != "" && dt.isManifestPackage(root) {
			rootNode.Licenses = []string{license.Normalize(dt.cargoToml.Package.License, "")}
		}

		// Apply version/commit info from options
		if opts.Version != "" {
			rootNode.Version = opts.Version
			rootNode.Identifiers[int32(sbom.SoftwareIdentifierType_PURL)] = fmt.Sprintf("pkg:cargo/%s@%s", root.Name, opts.Version)
		}

		if opts.CommitHash != "" {
			rootNode.ExternalReferences = append(rootNode.ExternalReferences, &sbom.ExternalReference{
				Hashes: map[int32]string{
					int32(sbom.HashAlgorithm_SHA1): opts.CommitHash,
				},
				Type: sbom.ExternalReference_VCS,
			})
		}

		// Among the members of a workspace, the package the manifest
		// itself describes is the one at the top.
		if len(roots) > 1 && dt.cargoToml.Package.Name != "" && root.Name == dt.cargoToml.Package.Name {
			api.MarkCodebaseRoot(rootNode)
		}

		nl.AddRootNode(rootNode)
		dt.nodeCache[PackageKey{Name: root.Name, Version: root.Version}] = rootNode
	}

	// Build each root's dependency tree recursively
	for _, root := range roots {
		rootNode := dt.nodeCache[PackageKey{Name: root.Name, Version: root.Version}]
		visited := make(map[PackageKey]bool)
		if err := dt.buildSubtree(nl, root, rootNode, visited); err != nil {
			return nil, fmt.Errorf("building dependency tree: %w", err)
		}
	}

	return nl, nil
}

// rootPackages picks the packages the graph is rooted at, out of the local
// ones: those Cargo.lock gives no source, which are the project's own
// packages and anything it requires by path.
//
// A project that is a single package is rooted at it, and a local package
// beside it is a path dependency, reached as any other dependency is. In
// a workspace the members are the project, each a root, as every member
// is built from it; the manifest's own package, when it has one, comes
// first.
//
// The lock does not tell a member from a path dependency outside the
// workspace; the members' manifests do, when the tree was given them (see
// SetMemberManifests). A local package that is not among them and that
// something depends on is then a path dependency. Without the manifests,
// every local package is taken for a member.
func (dt *DependencyTree) rootPackages() []*LockPackage {
	local := dt.cargoLock.FindRootPackages()

	var manifest *LockPackage
	if name := dt.cargoToml.Package.Name; name != "" {
		for _, pkg := range local {
			if pkg.Name == name {
				manifest = pkg
				break
			}
		}
	}

	switch {
	case dt.cargoToml.Workspace == nil && manifest != nil:
		return []*LockPackage{manifest}
	case dt.cargoToml.Workspace == nil:
		// A lock that does not hold the package the manifest names:
		// nothing singles a local package out.
		return local
	}

	roots := make([]*LockPackage, 0, len(local))
	if manifest != nil {
		roots = append(roots, manifest)
	}
	required := dt.requiredLocalPackages(local)
	for _, pkg := range local {
		if pkg == manifest {
			continue
		}
		// With the members known, a local package that is not one and
		// that something requires is a path dependency. One nothing
		// requires stays a root whatever it is: it has no other way into
		// the graph, and a member whose manifest could not be read looks
		// just like it.
		if _, isMember := dt.memberDeps[pkg.Name]; !isMember && len(dt.memberDeps) > 0 && required[pkg] {
			continue
		}
		roots = append(roots, pkg)
	}
	return roots
}

// requiredLocalPackages says which of the local packages some package of
// the lock depends on.
func (dt *DependencyTree) requiredLocalPackages(local []*LockPackage) map[*LockPackage]bool {
	isLocal := make(map[*LockPackage]bool, len(local))
	for _, pkg := range local {
		isLocal[pkg] = true
	}

	required := map[*LockPackage]bool{}
	for i := range dt.cargoLock.Packages {
		pkg := &dt.cargoLock.Packages[i]
		for _, depRef := range pkg.Dependencies {
			dep, err := ResolveDependency(depRef, dt.pkgByKey, dt.pkgByName)
			if err != nil || dep == pkg {
				continue
			}
			if isLocal[dep] {
				required[dep] = true
			}
		}
	}
	return required
}

// buildSubtree recursively builds the dependency subtree for a package.
func (dt *DependencyTree) buildSubtree(nl *sbom.NodeList, pkg *LockPackage, parentNode *sbom.Node, visited map[PackageKey]bool) error {
	pkgKey := PackageKey{Name: pkg.Name, Version: pkg.Version}

	// Mark as visited to handle cycles
	if visited[pkgKey] {
		return nil
	}
	visited[pkgKey] = true

	// Process each dependency
	for _, depRef := range pkg.Dependencies {
		depPkg, err := ResolveDependency(depRef, dt.pkgByKey, dt.pkgByName)
		if err != nil {
			// Skip unresolved dependencies - they might be platform-specific
			continue
		}

		depKey := PackageKey{Name: depPkg.Name, Version: depPkg.Version}

		// Determine the edge type and filter based on options. This comes
		// before the node exists: a package left out here may still be
		// reached through another edge, and it is that edge which has to
		// find it new, to create it and walk what it depends on.
		edgeType := dt.determineEdgeType(pkg, depPkg)
		if edgeType == sbom.Edge_devDependency && !dt.opts.IncludeDevDependencies {
			continue
		}
		if edgeType == sbom.Edge_buildDependency && !dt.opts.IncludeBuildDependencies {
			continue
		}

		// Get or create node for this dependency
		depNode, exists := dt.nodeCache[depKey]
		if !exists {
			depNode = dt.createNode(depPkg)
			dt.nodeCache[depKey] = depNode
		}

		// Relate the dependency to its parent
		if err := nl.RelateNodeAtID(depNode, parentNode.GetId(), edgeType); err != nil {
			return fmt.Errorf("relating %s to %s: %w", depPkg.Name, pkg.Name, err)
		}

		// Recursively process this dependency's dependencies
		if !exists {
			if err := dt.buildSubtree(nl, depPkg, depNode, visited); err != nil {
				return err
			}
		}
	}

	return nil
}

// SetMemberManifests gives the tree the manifests of the project's local
// packages other than the one the root Cargo.toml describes, by package
// name (see ReadMemberManifests). With them, the dependencies of a
// workspace member are typed by what the member itself declares; without,
// they are all taken as normal dependencies.
func (dt *DependencyTree) SetMemberManifests(members map[string]*CargoToml) {
	renames := map[string]string{}
	if dt.cargoToml.Workspace != nil {
		for name := range dt.cargoToml.Workspace.Dependencies {
			if renamed := dt.cargoToml.Workspace.Dependencies[name].Package; renamed != "" {
				renames[name] = renamed
			}
		}
	}

	dt.memberDeps = make(map[string]map[string]DependencyType, len(members))
	for name, manifest := range members {
		if manifest == nil {
			continue
		}
		manifest.workspaceRenames = renames
		dt.memberDeps[name] = manifest.GetDirectDependencies()
	}
}

// declaredTypes returns the dependency types the manifest of a locked
// package declares, or nil when the tree has no manifest for it.
func (dt *DependencyTree) declaredTypes(pkg *LockPackage) map[string]DependencyType {
	if pkg.Source != "" {
		return nil
	}
	// The root manifest speaks for its own package first: a member
	// manifest of the same name is the same file.
	if name := dt.cargoToml.Package.Name; name != "" && name == pkg.Name {
		return dt.directDeps
	}
	if types, ok := dt.memberDeps[pkg.Name]; ok {
		return types
	}
	if dt.isManifestPackage(pkg) {
		return dt.directDeps
	}
	return nil
}

// determineEdgeType determines the edge type for a dependency relationship.
//
// Cargo.lock does not record what kind a dependency is; Cargo.toml does,
// for the dependencies of the package it describes. So the declared kind
// applies to an edge from that package and to no other: the same crate
// required by another package is a dependency of that package's own, and
// when this reader has no manifest to qualify it, dependsOn.
func (dt *DependencyTree) determineEdgeType(parent, dep *LockPackage) sbom.Edge_Type {
	types := dt.declaredTypes(parent)
	if types == nil {
		return sbom.Edge_dependsOn
	}

	//nolint:exhaustive
	if depType, isDirect := types[dep.Name]; isDirect {
		switch depType {
		case DepTypeDev:
			return sbom.Edge_devDependency
		case DepTypeBuild:
			return sbom.Edge_buildDependency
		default:
			return sbom.Edge_dependsOn
		}
	}

	// For transitive dependencies, use dependsOn
	return sbom.Edge_dependsOn
}

// isManifestPackage says whether a locked package is the one Cargo.toml
// describes: a local package, of the manifest's name when it states one.
func (dt *DependencyTree) isManifestPackage(pkg *LockPackage) bool {
	if pkg.Source != "" {
		return false
	}
	name := dt.cargoToml.Package.Name
	return name == "" || name == pkg.Name
}

// createNode creates a protobom Node for a Cargo package.
func (dt *DependencyTree) createNode(pkg *LockPackage) *sbom.Node {
	return NewPackageNode(pkg.Name, pkg.Version, pkg.Checksum)
}

// NewPackageNode builds the node for a crate at a version, the way every
// Rust reader renders one: a pkg:cargo purl, the crates.io download URL and
// the library purpose, plus the crate's SHA-256 when known. Readers of
// other Cargo data, such as the dependency list embedded in a binary, use
// it so their packages look the same as the source decomposer's.
func NewPackageNode(name, version, checksum string) *sbom.Node {
	node := &sbom.Node{
		Id:          uuid.NewString(),
		Type:        sbom.Node_PACKAGE,
		Name:        name,
		Version:     version,
		FileName:    name,
		UrlDownload: fmt.Sprintf("https://crates.io/api/v1/crates/%s/%s/download", name, version),
		Identifiers: map[int32]string{
			int32(sbom.SoftwareIdentifierType_PURL): fmt.Sprintf("pkg:cargo/%s@%s", name, version),
		},
		PrimaryPurpose: []sbom.Purpose{
			sbom.Purpose_LIBRARY,
		},
	}
	if checksum != "" {
		node.Hashes = map[int32]string{
			int32(sbom.HashAlgorithm_SHA256): checksum,
		}
	}
	return node
}

// GetDependencyCount returns the total number of dependencies.
func (dt *DependencyTree) GetDependencyCount() int {
	return len(dt.cargoLock.Packages)
}

// GetDirectDependencyCount returns the number of direct dependencies.
func (dt *DependencyTree) GetDirectDependencyCount() int {
	return len(dt.directDeps)
}

// ListDependencies returns a sorted list of all dependencies for debugging/testing.
func (dt *DependencyTree) ListDependencies() []string {
	deps := make([]string, 0, len(dt.cargoLock.Packages))
	for _, pkg := range dt.cargoLock.Packages {
		deps = append(deps, fmt.Sprintf("%s@%s", pkg.Name, pkg.Version))
	}
	sort.Strings(deps)
	return deps
}

// Enrich fetches metadata from crates.io for all cached dependency nodes
// and populates license, description, homepage, repository, documentation,
// and other fields on the protobom nodes.
func (dt *DependencyTree) Enrich(client *CratesIOClient) {
	// Collect non-root package keys (root packages have no source in Cargo.lock)
	roots := make(map[PackageKey]struct{})
	for _, pkg := range dt.cargoLock.FindRootPackages() {
		roots[PackageKey{Name: pkg.Name, Version: pkg.Version}] = struct{}{}
	}

	nodes := make(map[PackageKey]*sbom.Node, len(dt.nodeCache))
	for key, node := range dt.nodeCache {
		if _, isRoot := roots[key]; !isRoot {
			nodes[key] = node
		}
	}
	EnrichNodes(client, nodes)
}

// EnrichNodes fetches metadata from crates.io for the given crate nodes in
// parallel and populates license, description, homepage, repository,
// documentation, crate size and MSRV on them. Nodes for crates that are
// not on crates.io should be left out: the lookup would only fail.
func EnrichNodes(client *CratesIOClient, nodes map[PackageKey]*sbom.Node) {
	keys := make([]PackageKey, 0, len(nodes))
	for key := range nodes {
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return
	}

	// Fetch all crate metadata in parallel
	metadata := client.FetchAll(keys)

	// Apply metadata to nodes
	for key, meta := range metadata {
		node, ok := nodes[key]
		if !ok {
			continue
		}

		// License (normalized)
		if meta.License != "" {
			node.Licenses = []string{license.Normalize(meta.License, "")}
		}

		// Supplier: whoever published the version to the registry, which
		// is who the crate was had from. A crate's owners, the accounts
		// that may publish it, would take a request more for each crate
		// and say who could have, not who did.
		if supplier := meta.PublishedBy.supplier(); supplier != nil {
			node.Suppliers = []*sbom.Person{supplier}
		}

		// Description
		if meta.Description != "" {
			node.Description = meta.Description
		}

		// Homepage
		if meta.Homepage != "" {
			node.UrlHome = meta.Homepage
		}

		// Repository (as VCS external reference)
		if meta.Repository != "" {
			node.ExternalReferences = append(node.ExternalReferences, &sbom.ExternalReference{
				Url:  meta.Repository,
				Type: sbom.ExternalReference_VCS,
			})
		}

		// Documentation (as DOCUMENTATION external reference)
		if meta.Documentation != "" {
			node.ExternalReferences = append(node.ExternalReferences, &sbom.ExternalReference{
				Url:  meta.Documentation,
				Type: sbom.ExternalReference_DOCUMENTATION,
			})
		}

		// Crate size
		if meta.CrateSize > 0 {
			node.Properties = append(node.Properties, &sbom.Property{
				Name: "crates.io:crate_size",
				Data: strconv.Itoa(meta.CrateSize),
			})
		}

		// Rust version (MSRV)
		if meta.RustVersion != "" {
			node.Properties = append(node.Properties, &sbom.Property{
				Name: "crates.io:rust_version",
				Data: meta.RustVersion,
			})
		}
	}
}
