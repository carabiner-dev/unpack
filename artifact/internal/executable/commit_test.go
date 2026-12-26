// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package executable

import (
	"testing"

	"github.com/protobom/protobom/pkg/sbom"
	"github.com/stretchr/testify/assert"
)

func TestLocateCommit(t *testing.T) {
	t.Parallel()
	const commit = "00ba269e9abb594e148f584d703c3ef08478c3ec"
	sha1 := int32(sbom.HashAlgorithm_SHA1)
	commitRef := func() *sbom.ExternalReference {
		return &sbom.ExternalReference{Type: sbom.ExternalReference_VCS, Hashes: map[int32]string{sha1: commit}}
	}
	website := &sbom.ExternalReference{Type: sbom.ExternalReference_WEBSITE, Url: "https://example.com"}
	for name, tc := range map[string]struct {
		repository string
		refs       []*sbom.ExternalReference
		want       []string // the URL of each reference left, in order
	}{
		"a repository the decomposer could tell": {
			repository: "https://github.com/acme/app", refs: []*sbom.ExternalReference{commitRef()},
			want: []string{"git+https://github.com/acme/app@" + commit},
		},
		"other references are kept, in order": {
			repository: "https://github.com/acme/app", refs: []*sbom.ExternalReference{website, commitRef()},
			want: []string{"https://example.com", "git+https://github.com/acme/app@" + commit},
		},
		"the repository enrichment found wins, and is folded in": {
			repository: "https://github.com/acme/guess",
			refs: []*sbom.ExternalReference{
				{Type: sbom.ExternalReference_VCS, Url: "https://gitlab.com/group/sub/app"}, commitRef(),
			},
			want: []string{"git+https://gitlab.com/group/sub/app@" + commit},
		},
		"a program whose repository is not known keeps the hash": {
			refs: []*sbom.ExternalReference{commitRef()},
			want: []string{""},
		},
		"no commit leaves the repository as it was": {
			repository: "https://github.com/acme/app",
			refs:       []*sbom.ExternalReference{{Type: sbom.ExternalReference_VCS, Url: "https://github.com/acme/app"}},
			want:       []string{"https://github.com/acme/app"},
		},
	} {
		root := &sbom.Node{ExternalReferences: tc.refs}
		LocateCommit(root, tc.repository)
		got := make([]string, 0, len(root.GetExternalReferences()))
		for _, ref := range root.GetExternalReferences() {
			got = append(got, ref.GetUrl())
		}
		assert.Equal(t, tc.want, got, name)
	}
}
