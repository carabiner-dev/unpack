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
