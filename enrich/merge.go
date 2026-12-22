// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"fmt"
	"maps"
	"slices"
)

// componentField is a text field of a component, by the name a
// configuration writes it with.
type componentField struct {
	name string
	get  func(*Component) **string
}

// componentFields are the text fields of a component.
var componentFields = []componentField{
	{fieldHomepage, func(c *Component) **string { return &c.Homepage }},
	{fieldDownloadLocation, func(c *Component) **string { return &c.DownloadLocation }},
	{fieldSummary, func(c *Component) **string { return &c.Summary }},
	{fieldDescription, func(c *Component) **string { return &c.Description }},
	{fieldComment, func(c *Component) **string { return &c.Comment }},
	{fieldCopyright, func(c *Component) **string { return &c.Copyright }},
	{fieldLicenseComments, func(c *Component) **string { return &c.LicenseComments }},
	{fieldSourceInfo, func(c *Component) **string { return &c.SourceInfo }},
	{fieldSupplier, func(c *Component) **string { return &c.Supplier }},
	{fieldOriginator, func(c *Component) **string { return &c.Originator }},
}

// The text fields of a component, as a configuration names them.
const (
	fieldHomepage         = "homepage"
	fieldDownloadLocation = "download_location"
	fieldSummary          = "summary"
	fieldDescription      = "description"
	fieldComment          = "comment"
	fieldCopyright        = "copyright"
	fieldLicenseComments  = "license_comments"
	fieldSourceInfo       = "source_info"
	fieldSupplier         = "supplier"
	fieldOriginator       = "originator"
)

// The fields that are not a single text.
const (
	fieldAttribution     = "attribution"
	fieldReferences      = "references"
	fieldDocumentComment = "document.comment"
	fieldDocumentAuthors = "document.authors"
)

// Overlay returns the values of the component with those of another
// written over them: a field the other configures replaces the
// component's, whole (a list is not added to), and the rest are kept.
// References are replaced by type; a type the other has with no references
// stays that way, so what dropped it is still seen by the next overlay.
// Either may be nil, and neither is changed.
func (c *Component) Overlay(over *Component) *Component {
	out := &Component{}
	for _, layer := range []*Component{c, over} {
		if layer == nil {
			continue
		}
		for _, field := range componentFields {
			if value := *field.get(layer); value != nil {
				*field.get(out) = value
			}
		}
		if layer.Attribution != nil {
			out.Attribution = slices.Clone(layer.Attribution)
		}
		for refType, set := range layer.References {
			if out.References == nil {
				out.References = References{}
			}
			out.References[refType] = set
		}
	}
	return out
}

// Merge returns the configuration of a repository over the one of its
// organization: the repository's values replace the organization's field by
// field, in the document, the component and each codebase key the two
// share, and the keys only one has are kept.
//
// The fields the organization locked are its own to set: the repository's
// values for them are left out, wherever they are (a lock on a component's
// field covers the component and every codebase), and each is reported in
// the warnings. A locked field the organization does not set stays unset.
//
// Either configuration may be nil, and neither is changed. The result keeps
// the organization's locks.
func Merge(org, repo *Config) (merged *Config, warnings []string) {
	if org == nil {
		org = &Config{}
	}
	if repo == nil {
		repo = &Config{}
	}
	if repo.Locked != nil {
		warnings = append(warnings, "locked: only an organization's configuration locks fields, ignored")
	}
	locked := org.Locked

	out := &Config{Locked: org.Locked}

	// The document.
	if org.Document != nil || repo.Document != nil {
		out.Document = &Document{}
		for i, doc := range []*Document{org.Document, repo.Document} {
			if doc == nil {
				continue
			}
			own := i == 0
			if doc.Comment != nil {
				if own || !locked.Has(fieldDocumentComment) {
					out.Document.Comment = doc.Comment
				} else {
					warnings = append(warnings, lockedWarning("document", "comment"))
				}
			}
			if doc.Authors != nil {
				if own || !locked.Has(fieldDocumentAuthors) {
					out.Document.Authors = slices.Clone(doc.Authors)
				} else {
					warnings = append(warnings, lockedWarning("document", "authors"))
				}
			}
		}
	}

	// The component.
	if org.Component != nil || repo.Component != nil {
		allowed, dropped := locked.strip(repo.Component)
		for _, field := range dropped {
			warnings = append(warnings, lockedWarning("component", field))
		}
		out.Component = org.Component.Overlay(allowed)
	}

	// The codebases, key by key.
	keys := slices.Sorted(maps.Keys(repo.Codebases))
	if len(org.Codebases)+len(keys) > 0 {
		out.Codebases = Codebases{}
	}
	for key, component := range org.Codebases {
		out.Codebases[key] = component.Overlay(nil)
	}
	for _, key := range keys {
		allowed, dropped := locked.strip(repo.Codebases[key])
		for _, field := range dropped {
			warnings = append(warnings, lockedWarning(fmt.Sprintf("codebase %q", key), field))
		}
		out.Codebases[key] = out.Codebases[key].Overlay(allowed)
	}
	return out, warnings
}

// lockedWarning says a value was left out because its field is locked.
func lockedWarning(where, field string) string {
	return fmt.Sprintf("%s: %s is locked by the organization's configuration, ignored", where, field)
}

// strip returns the component without the fields that are locked, and the
// names of those it had. The component is not changed.
func (l *Locked) strip(c *Component) (stripped *Component, dropped []string) {
	if c == nil || l == nil {
		return c, nil
	}
	out := c.Overlay(nil)
	for _, field := range componentFields {
		if *field.get(out) != nil && l.Has(field.name) {
			*field.get(out) = nil
			dropped = append(dropped, field.name)
		}
	}
	if out.Attribution != nil && l.Has(fieldAttribution) {
		out.Attribution = nil
		dropped = append(dropped, fieldAttribution)
	}
	if out.References != nil {
		out.References = maps.Clone(out.References)
		types := slices.Sorted(maps.Keys(out.References))
		for _, refType := range types {
			if l.HasReference(refType) {
				delete(out.References, refType)
				dropped = append(dropped, fieldReferences+"."+ReferenceTypeName(refType))
			}
		}
		if len(out.References) == 0 {
			out.References = nil
		}
	}
	return out, dropped
}
