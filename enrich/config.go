// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"

	"gopkg.in/yaml.v3"
)

// Config is an enrichment configuration.
type Config struct {
	// Document holds the values of the SBOM document itself.
	Document *Document `yaml:"document,omitempty"`

	// Component describes the project: the values of the top level
	// component, and those every codebase's top level component starts
	// from when it is one of an SBOM of its own.
	Component *Component `yaml:"component,omitempty"`

	// Codebases holds the values of the top level components of the
	// codebases, keyed by codebase identifier ("npm:dashboard") or by a
	// pattern matching several ("golang:*").
	Codebases Codebases `yaml:"codebases,omitempty"`

	// Locked is the fields an organization's configuration keeps to
	// itself, which a repository's cannot set. It means nothing in the
	// configuration of a repository.
	Locked *Locked `yaml:"locked,omitempty"`
}

// Document is the values of an SBOM document.
type Document struct {
	// Comment is the document's comment.
	Comment *string `yaml:"comment,omitempty"`

	// Authors are the document's authors, each as "Organization: name
	// (email)" or "Person: name (email)".
	Authors []string `yaml:"authors,omitempty"`
}

// Component is the values of a top level component. A field that is nil
// is not configured: the component keeps what it has.
type Component struct {
	Homepage         *string `yaml:"homepage,omitempty"`
	DownloadLocation *string `yaml:"download_location,omitempty"`
	Summary          *string `yaml:"summary,omitempty"`
	Description      *string `yaml:"description,omitempty"`
	Comment          *string `yaml:"comment,omitempty"`
	Copyright        *string `yaml:"copyright,omitempty"`
	LicenseComments  *string `yaml:"license_comments,omitempty"`
	SourceInfo       *string `yaml:"source_info,omitempty"`

	// Attribution are the component's attribution texts.
	Attribution []string `yaml:"attribution,omitempty"`

	// Supplier and Originator are entities, as "Organization: name
	// (email)" or "Person: name (email)".
	Supplier   *string `yaml:"supplier,omitempty"`
	Originator *string `yaml:"originator,omitempty"`

	// References are the component's external references, by type.
	References References `yaml:"references,omitempty"`
}

// Parse reads a configuration. It is strict: a key the configuration does
// not have, a reference type that does not exist, a codebase key that is
// neither an identifier nor a pattern and a variable that is not defined
// are all errors. Empty data is an empty configuration.
func Parse(data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	conf := &Config{}
	if err := dec.Decode(conf); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parsing enrichment configuration: %w", err)
	}
	if err := dec.Decode(&yaml.Node{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("parsing enrichment configuration: more than one YAML document")
	}
	codebases, err := conf.Codebases.canonicalize()
	if err != nil {
		return nil, fmt.Errorf("enrichment configuration: %w", err)
	}
	conf.Codebases = codebases
	if err := conf.checkVariables(); err != nil {
		return nil, fmt.Errorf("enrichment configuration: %w", err)
	}
	return conf, nil
}

// Configured returns what the configuration sets, anywhere in it: the
// fields, by the names a configuration writes them with (those of the
// document as "document.comment" and "document.authors"), and the types of
// the references. Both are sorted.
func (c *Config) Configured() (fields []string, references []ReferenceType) {
	if c == nil {
		return nil, nil
	}
	fieldSet, typeSet := map[string]bool{}, map[ReferenceType]bool{}
	if c.Document != nil {
		fieldSet[fieldDocumentComment] = c.Document.Comment != nil
		fieldSet[fieldDocumentAuthors] = len(c.Document.Authors) > 0
	}
	components := []*Component{c.Component}
	for _, component := range c.Codebases {
		components = append(components, component)
	}
	for _, component := range components {
		if component == nil {
			continue
		}
		for _, field := range componentFields {
			if *field.get(component) != nil {
				fieldSet[field.name] = true
			}
		}
		if len(component.Attribution) > 0 {
			fieldSet[fieldAttribution] = true
		}
		for refType, set := range component.References {
			if set != nil && len(set.Entries) > 0 {
				typeSet[refType] = true
			}
		}
	}
	for field, set := range fieldSet {
		if set {
			fields = append(fields, field)
		}
	}
	slices.Sort(fields)
	return fields, slices.Sorted(maps.Keys(typeSet))
}
