// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package executable

import (
	"strings"

	"github.com/protobom/protobom/pkg/sbom"
)

// LocateCommit gives the reference to the commit a binary was built from
// the locator of that commit: git+<repository>@<commit>, the form the
// repository node of a source SBOM carries. The graph builder records the
// commit as a reference with its hash and no URL, which is all a commit
// says of itself; a reference without a locator is one the SPDX formats
// cannot write, so the SBOM of a binary, and of an image holding it, said
// nothing of the revision it came from.
//
// The repository is the one already known for the program (a reference
// with a URL, as enrichment writes it) or, when there is none, the one
// the caller gives: what the decomposer can tell on its own, empty when
// it cannot. That reference is folded into the commit's: the commit says
// both. A program whose repository is not known keeps the bare hash.
func LocateCommit(root *sbom.Node, repository string) {
	var commit *sbom.ExternalReference
	known := ""
	kept := make([]*sbom.ExternalReference, 0, len(root.GetExternalReferences()))
	for _, ref := range root.GetExternalReferences() {
		if ref.GetType() != sbom.ExternalReference_VCS {
			kept = append(kept, ref)
			continue
		}
		switch {
		case ref.GetUrl() == "" && commit == nil && ref.GetHashes()[int32(sbom.HashAlgorithm_SHA1)] != "":
			commit = ref
			kept = append(kept, ref)
		case ref.GetUrl() != "" && len(ref.GetHashes()) == 0 && known == "":
			// The repository alone: folded into the commit's.
			known = strings.TrimPrefix(ref.GetUrl(), "git+")
		default:
			kept = append(kept, ref)
		}
	}
	if commit == nil {
		return
	}
	if known != "" {
		repository = known
	}
	if repository == "" {
		return
	}
	commit.Url = "git+" + repository + "@" + commit.GetHashes()[int32(sbom.HashAlgorithm_SHA1)]
	root.ExternalReferences = kept
}
