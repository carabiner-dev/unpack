// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/protobom/protobom/pkg/reader"
	protosbom "github.com/protobom/protobom/pkg/sbom"
	"github.com/stretchr/testify/require"

	"github.com/carabiner-dev/unpack/enrich"
)

type bufferCloser struct{ *bytes.Buffer }

func (bufferCloser) Close() error { return nil }

// The tables of what each format loses say what the writers do: every
// field and reference type a configuration can set is written in each
// format and read back, and what did not come back is what the table has.
// A table that drifts from the writers (a protobom that learns a type)
// fails here.
func TestFormatLosses(t *testing.T) {
	t.Parallel()
	names := slices.DeleteFunc(enrich.ReferenceTypeNames(), func(name string) bool { return name == "other" })

	for _, name := range []string{formatSPDX, formatSPDX3, formatCDX} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			format, ok := (&formatOptions{Format: name}).ProtobomFormat()
			require.True(t, ok)

			root := &protosbom.Node{
				Id: "root", Name: "widgets", Version: "1.0.0", Type: protosbom.Node_PACKAGE,
				UrlHome: "https://home.example.com", UrlDownload: "https://download.example.com",
				Summary: "the-summary", Description: "the-description", Comment: "the-comment",
				Copyright: "the-copyright", LicenseComments: "the-license-comments", SourceInfo: "the-source-info",
				Attribution: []string{"the-attribution"},
				Suppliers:   []*protosbom.Person{{Name: "the-supplier", IsOrg: true}},
				Originators: []*protosbom.Person{{Name: "the-originator", IsOrg: true}},
			}
			urls := map[string]string{}
			for _, refName := range names {
				value, known := protosbom.ExternalReference_ExternalReferenceType_value[strings.ToUpper(strings.ReplaceAll(refName, "-", "_"))]
				require.True(t, known, refName)
				urls[refName] = fmt.Sprintf("https://%s.example.com/", refName)
				root.ExternalReferences = append(root.ExternalReferences, &protosbom.ExternalReference{
					Type: enrich.ReferenceType(value), Url: urls[refName], Comment: "about " + refName,
				})
			}

			buf := &bytes.Buffer{}
			require.NoError(t, nodeListToSbom(
				bufferCloser{buf}, format,
				&protosbom.NodeList{Nodes: []*protosbom.Node{root}, RootElements: []string{"root"}},
				withComment("the-document-comment"),
				withAuthors([]*protosbom.Person{{Name: "the-author", IsOrg: true}}),
			))
			raw := buf.String()
			doc, err := reader.New().ParseStream(io.NewSectionReader(bytes.NewReader(buf.Bytes()), 0, int64(buf.Len())))
			require.NoError(t, err)
			require.Len(t, doc.GetNodeList().GetRootNodes(), 1)
			back := doc.GetNodeList().GetRootNodes()[0]

			// The fields: what the document does not hold is lost.
			checked := map[string]string{
				"homepage": "https://home.example.com", "download_location": "https://download.example.com",
				"summary": "the-summary", "description": "the-description", "comment": "the-comment",
				"copyright": "the-copyright", "license_comments": "the-license-comments",
				"source_info": "the-source-info", "attribution": "the-attribution",
				"supplier": "the-supplier", "originator": "the-originator",
				"document.comment": "the-document-comment", "document.authors": "the-author",
			}
			var lostFields []string
			for field, text := range checked {
				if !strings.Contains(raw, text) {
					lostFields = append(lostFields, field)
				}
			}
			slices.Sort(lostFields)
			require.Equal(t, formatLosses[name].fields, lostFields)
			// Every field there is has been looked at.
			for _, field := range enrich.LockableFields() {
				if field != "references" {
					require.Contains(t, checked, field)
				}
			}

			// The references: all are written, with their comments, and
			// the ones that do not come back as their type are lost.
			for _, refName := range names {
				var found *protosbom.ExternalReference
				for _, ref := range back.GetExternalReferences() {
					if ref.GetUrl() == urls[refName] {
						found = ref
					}
				}
				require.NotNil(t, found, refName)
				require.Equal(t, "about "+refName, found.GetComment())
				lost := enrich.ReferenceTypeName(found.GetType()) != refName
				if lost {
					require.Equal(t, protosbom.ExternalReference_OTHER, found.GetType(), refName)
				}
				require.Equal(t, lost, formatLosses[name].losesType(refName), refName)
			}
		})
	}
}

func TestFormatLossWarnings(t *testing.T) {
	t.Parallel()
	const other = ": written as references of type other, which a reader looking for the type does not find"
	conf, err := enrich.Parse([]byte(`
document:
  comment: A comment
component:
  homepage: https://example.com
  summary: A summary
  references:
    issue-tracker: https://example.com/issues
    security-policy: https://example.com/security
    chat: null
codebases:
  "npm:*":
    license_comments: Comments
    references:
      security-contact: mailto:security@example.com
`))
	require.NoError(t, err)

	fields, types := conf.Configured()
	require.Equal(t, []string{"document.comment", "homepage", "license_comments", "summary"}, fields)
	require.Len(t, types, 3)

	require.Equal(t, []string{
		"spdx has no reference type for issue-tracker, security-contact, security-policy" + other,
	}, formatLossWarnings(formatSPDX, conf))
	require.Equal(t, []string{
		"spdx3 has nowhere to write license_comments: not written",
		"spdx3 has no reference type for security-contact" + other,
	}, formatLossWarnings(formatSPDX3, conf))
	for _, name := range []string{formatCDX, formatCDXS} {
		require.Equal(t, []string{
			name + " has nowhere to write document.comment, license_comments, summary: not written",
			name + " has no reference type for security-policy" + other,
		}, formatLossWarnings(name, conf))
	}

	// A format that keeps everything is named, and says nothing itself.
	conf, err = enrich.Parse([]byte("component:\n  summary: A summary\n  references:\n    issue-tracker: https://example.com/issues\n"))
	require.NoError(t, err)
	require.Empty(t, formatLossWarnings(formatSPDX3, conf))
	require.Equal(t, []string{
		"spdx has no reference type for issue-tracker" + other,
		"--format spdx3 keeps all of the configuration",
	}, formatLossWarnings(formatSPDX, conf))

	conf, err = enrich.Parse([]byte("component:\n  references:\n    issue-tracker: https://example.com/issues\n"))
	require.NoError(t, err)
	require.Equal(t, "--format spdx3 and --format cyclonedx keep all of the configuration", formatLossWarnings(formatSPDX, conf)[1])

	require.Empty(t, formatLossWarnings(formatSPDX, nil))
	require.Empty(t, formatLossWarnings(formatTree, conf))
}
