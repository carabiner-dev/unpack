// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// lockAll is how a configuration locks every field.
const lockAll = "all"

// Locked is the fields an organization's configuration keeps to itself: the
// configuration of a repository cannot set them (Merge).
//
// In YAML it is the word "all" or a list of fields: a field of a component
// ("supplier", "attribution"), which is locked in the component and in
// every codebase; "references" for every reference type or
// "references.<type>" for one; "document.comment" and "document.authors".
//
// A lock keeps a repository's file from setting a field. It is not a
// control over what an SBOM says: whoever runs unpack can run it without
// the organization's configuration.
type Locked struct {
	// All locks every field.
	All bool

	// Fields are the locked fields, as a configuration names them, with
	// reference types in their canonical spelling.
	Fields []string
}

// Has says if a field is locked.
func (l *Locked) Has(field string) bool {
	return l != nil && (l.All || slices.Contains(l.Fields, field))
}

// HasReference says if the references of a type are locked.
func (l *Locked) HasReference(refType ReferenceType) bool {
	return l.Has(fieldReferences) || l.Has(fieldReferences+"."+ReferenceTypeName(refType))
}

// UnmarshalYAML reads the locks, checking the fields they name.
func (l *Locked) UnmarshalYAML(node *yaml.Node) error {
	node = resolveAlias(node)
	if node.Kind == yaml.ScalarNode {
		if node.Value != lockAll {
			return fmt.Errorf("line %d: locked is %q or a list of fields", node.Line, lockAll)
		}
		*l = Locked{All: true}
		return nil
	}
	if node.Kind != yaml.SequenceNode {
		return fmt.Errorf("line %d: locked is %q or a list of fields", node.Line, lockAll)
	}

	locked := Locked{}
	for _, item := range node.Content {
		item = resolveAlias(item)
		if item.Kind != yaml.ScalarNode || isNull(item) {
			return fmt.Errorf("line %d: a locked field is a name", item.Line)
		}
		field, err := canonicalLockedField(item.Value)
		if err != nil {
			return fmt.Errorf("line %d: %w", item.Line, err)
		}
		if !slices.Contains(locked.Fields, field) {
			locked.Fields = append(locked.Fields, field)
		}
	}
	*l = locked
	return nil
}

// MarshalYAML writes the locks as they are read.
func (l *Locked) MarshalYAML() (any, error) {
	if l.All {
		return lockAll, nil
	}
	return l.Fields, nil
}

// canonicalLockedField checks the name of a field to lock.
func canonicalLockedField(name string) (string, error) {
	if refType, found := strings.CutPrefix(name, fieldReferences+"."); found {
		parsed, err := parseReferenceType(refType)
		if err != nil {
			return "", fmt.Errorf("cannot lock %q: %w", name, err)
		}
		return fieldReferences + "." + ReferenceTypeName(parsed), nil
	}
	if slices.Contains(LockableFields(), name) {
		return name, nil
	}
	return "", fmt.Errorf("cannot lock %q: not a field (one of %s, %s.<type>)",
		name, strings.Join(LockableFields(), ", "), fieldReferences)
}

// LockableFields lists the fields a configuration can lock by name, beside
// the references of one type ("references.<type>").
func LockableFields() []string {
	fields := make([]string, 0, len(componentFields)+4)
	for _, field := range componentFields {
		fields = append(fields, field.name)
	}
	return append(fields, fieldAttribution, fieldReferences, fieldDocumentComment, fieldDocumentAuthors)
}
