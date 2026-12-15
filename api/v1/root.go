// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package v1

import "github.com/protobom/protobom/pkg/sbom"

// PropertyCodebaseRoot marks, among the several roots of a codebase, the
// one that is the codebase's own package: the one the manifest at the top
// of the codebase's directory describes. The others are the members of
// its workspace, which live in directories below.
//
// A decomposer sets it only when it returns more than one root, and only
// when one of them is that package: a workspace whose manifest describes
// no package of its own has none. A codebase with a single root needs no
// mark.
const PropertyCodebaseRoot = "x-carabiner-unpack-codebase-root"

// MarkCodebaseRoot marks a root as its codebase's own package.
func MarkCodebaseRoot(n *sbom.Node) {
	if n == nil || IsCodebaseRoot(n) {
		return
	}
	n.Properties = append(n.Properties, &sbom.Property{Name: PropertyCodebaseRoot, Data: "true"})
}

// IsCodebaseRoot reports whether a root is marked as its codebase's own
// package.
func IsCodebaseRoot(n *sbom.Node) bool {
	for _, p := range n.GetProperties() {
		if p.GetName() == PropertyCodebaseRoot {
			return true
		}
	}
	return false
}

// PropertyCodebase names the codebase a root was read from, by its id
// ("golang:services/api", "npm:."). Every root of a codebase carries it,
// so a document says which codebase it describes, and in a document of
// several each root says which one it came from. A repository node that
// stands for the codebases at its top carries it once for each.
const PropertyCodebase = "x-carabiner-unpack-codebase"

// SetCodebase records on a root the id of the codebase it was read from.
// A root that already names that codebase is left as it is.
func SetCodebase(n *sbom.Node, id string) {
	if n == nil || id == "" {
		return
	}
	for _, p := range n.GetProperties() {
		if p.GetName() == PropertyCodebase && p.GetData() == id {
			return
		}
	}
	n.Properties = append(n.Properties, &sbom.Property{Name: PropertyCodebase, Data: id})
}
