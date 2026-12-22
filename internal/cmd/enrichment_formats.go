// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"fmt"
	"slices"
	"strings"

	"github.com/carabiner-dev/unpack/enrich"
)

// formatLoss is what a format does not keep of an enrichment configuration:
// the fields it has nowhere to write, and the reference types it has no
// name for. A reference of such a type is still written, with its URL and
// comment, as one of type "other": whatever reads the document for an issue
// tracker or a security policy does not find it.
//
// The tables state what the writers do, and a test holds them to it
// (TestFormatLosses): it writes every field and reference type in each
// format, reads the document back and compares.
type formatLoss struct {
	fields []string

	// Of the reference types, either the ones kept or the ones lost,
	// whichever is the shorter to state.
	keptTypes []string
	lostTypes []string
}

// losesType reports whether the format has no name for a reference type.
func (fl *formatLoss) losesType(name string) bool {
	if fl.keptTypes != nil {
		return !slices.Contains(fl.keptTypes, name)
	}
	return slices.Contains(fl.lostTypes, name)
}

// The formats in the order they are suggested in.
var enrichedFormats = []string{formatSPDX3, formatCDX, formatSPDX}

var formatLosses = map[string]*formatLoss{
	// SPDX 2.3 has every field, and of the reference types only those of
	// package managers and security advisories.
	formatSPDX: {
		keptTypes: []string{
			"bower", "maven-central", "npm", "nuget", "other",
			"security-advisory", "security-fix", "security-other",
		},
	},
	formatSPDX3: {
		fields: []string{"license_comments"},
		lostTypes: []string{
			"attestation", "bom", "codified-infrastructure", "configuration",
			"distribution-intake", "evidence", "formulation", "log",
			"maturity-report", "model-card", "poam", "quality-metrics",
			"security-contact", "security-swid", "vulnerability-assertion",
		},
	},
	formatCDX: {
		fields: []string{
			"attribution", "comment", "document.comment", "license_comments",
			"source_info", "summary",
		},
		lostTypes: []string{
			"binary", "bower", "eol-notice", "export-control-assessment",
			"funding", "maven-central", "metrics", "npm", "nuget",
			"privacy-assessment", "product-metadata", "purchase-order",
			"quality-assessment-report", "release-history",
			"secure-software-attestation", "security-fix", "security-other",
			"security-policy", "security-swid",
			"vulnerability-disclosure-report",
		},
	},
}

// formatName is the name of the table a format's losses are in.
func formatName(format string) string {
	if format == formatCDXS {
		return formatCDX
	}
	return format
}

// lostIn returns what a format does not keep of the fields and reference
// types given.
func lostIn(format string, fields []string, types []enrich.ReferenceType) (lostFields, lostTypes []string) {
	loss, ok := formatLosses[formatName(format)]
	if !ok {
		return nil, nil
	}
	for _, field := range fields {
		if slices.Contains(loss.fields, field) {
			lostFields = append(lostFields, field)
		}
	}
	for _, refType := range types {
		if name := enrich.ReferenceTypeName(refType); loss.losesType(name) {
			lostTypes = append(lostTypes, name)
		}
	}
	return lostFields, lostTypes
}

// formatLossWarnings says what of a configuration the format being written
// does not keep, and which format keeps all of it, when one does.
func formatLossWarnings(format string, conf *enrich.Config) []string {
	fields, types := conf.Configured()
	lostFields, lostTypes := lostIn(format, fields, types)
	if len(lostFields) == 0 && len(lostTypes) == 0 {
		return nil
	}

	var warnings []string
	if len(lostFields) > 0 {
		warnings = append(warnings, fmt.Sprintf("%s has nowhere to write %s: not written",
			format, strings.Join(lostFields, ", ")))
	}
	if len(lostTypes) > 0 {
		warnings = append(warnings, fmt.Sprintf(
			"%s has no reference type for %s: written as references of type other, which a reader looking for the type does not find",
			format, strings.Join(lostTypes, ", ")))
	}

	var keeping []string
	for _, other := range enrichedFormats {
		f, t := lostIn(other, fields, types)
		if len(f) == 0 && len(t) == 0 {
			keeping = append(keeping, "--format "+other)
		}
	}
	if len(keeping) > 0 {
		warnings = append(warnings, strings.Join(keeping, " and ")+" keep all of the configuration")
		if len(keeping) == 1 {
			warnings[len(warnings)-1] = keeping[0] + " keeps all of the configuration"
		}
	}
	return warnings
}
