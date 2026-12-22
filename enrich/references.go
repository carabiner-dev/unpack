// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"fmt"
	"slices"
	"strings"

	protosbom "github.com/protobom/protobom/pkg/sbom"
	"gopkg.in/yaml.v3"
)

// ReferenceType is the type of an external reference.
type ReferenceType = protosbom.ExternalReference_ExternalReferenceType

// References are the external references configured for a component, by
// type. A type has any number of references, and the ones configured for a
// type are a whole: configuring a type again (a repository over its
// organization) replaces them all.
//
// In YAML a type is written in lower case with dashes ("issue-tracker") and
// its value is a URL, a mapping (url, comment) or a list of either. A type
// set to null has no references, which is how a configuration drops the
// ones it would inherit.
type References map[ReferenceType]*ReferenceSet

// ReferenceSet is the references configured for a type.
type ReferenceSet struct {
	// Entries are the references. None means the type is dropped.
	Entries []Reference
}

// Reference is an external reference.
type Reference struct {
	URL     string
	Comment string
}

// UnmarshalYAML reads the references, checking their types.
func (r *References) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: references must be a mapping of types", node.Line)
	}
	refs := References{}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		refType, err := parseReferenceType(key.Value)
		if err != nil {
			return fmt.Errorf("line %d: %w", key.Line, err)
		}
		if _, ok := refs[refType]; ok {
			return fmt.Errorf("line %d: reference type %q is set twice", key.Line, ReferenceTypeName(refType))
		}
		set, err := parseReferenceSet(value)
		if err != nil {
			return fmt.Errorf("references of type %q: %w", ReferenceTypeName(refType), err)
		}
		refs[refType] = set
	}
	*r = refs
	return nil
}

// MarshalYAML writes the references as they are read.
func (r References) MarshalYAML() (any, error) {
	out := map[string]any{}
	for refType, set := range r {
		if set == nil || len(set.Entries) == 0 {
			out[ReferenceTypeName(refType)] = nil
			continue
		}
		entries := make([]map[string]string, 0, len(set.Entries))
		for _, ref := range set.Entries {
			entry := map[string]string{"url": ref.URL}
			if ref.Comment != "" {
				entry["comment"] = ref.Comment
			}
			entries = append(entries, entry)
		}
		out[ReferenceTypeName(refType)] = entries
	}
	return out, nil
}

// parseReferenceSet reads the value of a type: null, a URL, a mapping or a
// list of URLs and mappings.
func parseReferenceSet(node *yaml.Node) (*ReferenceSet, error) {
	set := &ReferenceSet{}
	node = resolveAlias(node)
	switch {
	case isNull(node):
		return set, nil
	case node.Kind == yaml.SequenceNode:
		for _, item := range node.Content {
			ref, err := parseReference(item)
			if err != nil {
				return nil, err
			}
			set.Entries = append(set.Entries, *ref)
		}
		if len(set.Entries) == 0 {
			return nil, fmt.Errorf("line %d: the list is empty (use null to drop the type)", node.Line)
		}
	default:
		ref, err := parseReference(node)
		if err != nil {
			return nil, err
		}
		set.Entries = append(set.Entries, *ref)
	}
	return set, nil
}

// parseReference reads one reference: a URL or a mapping of url and
// comment.
func parseReference(node *yaml.Node) (*Reference, error) {
	ref := &Reference{}
	node = resolveAlias(node)
	switch node.Kind {
	case yaml.ScalarNode:
		if isNull(node) {
			return nil, fmt.Errorf("line %d: a reference in a list cannot be null", node.Line)
		}
		ref.URL = node.Value
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			key, value := node.Content[i], resolveAlias(node.Content[i+1])
			if value.Kind != yaml.ScalarNode || isNull(value) {
				return nil, fmt.Errorf("line %d: %q must be a string", value.Line, key.Value)
			}
			switch key.Value {
			case "url":
				ref.URL = value.Value
			case "comment":
				ref.Comment = value.Value
			default:
				return nil, fmt.Errorf("line %d: unknown key %q in a reference (url, comment)", key.Line, key.Value)
			}
		}
	case yaml.DocumentNode, yaml.SequenceNode, yaml.AliasNode:
		return nil, fmt.Errorf("line %d: a reference is a URL or a mapping of url and comment", node.Line)
	}
	if strings.TrimSpace(ref.URL) == "" {
		return nil, fmt.Errorf("line %d: the reference has no url", node.Line)
	}
	return ref, nil
}

// resolveAlias is the node an alias stands for, or the node itself.
func resolveAlias(node *yaml.Node) *yaml.Node {
	for node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	return node
}

// isNull says if a node is YAML's null.
func isNull(node *yaml.Node) bool {
	return node.Kind == yaml.ScalarNode && node.Tag == "!!null"
}

// parseReferenceType resolves the name of a type as a configuration writes
// it: any case, dashes or underscores. Two types cannot be configured:
// unknown, which is no type, and vcs, which says where the source of a
// component is and is unpack's to write (policies read the first one).
func parseReferenceType(name string) (ReferenceType, error) {
	key := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(name), "-", "_"))
	value, ok := protosbom.ExternalReference_ExternalReferenceType_value[key]
	refType := ReferenceType(value)
	switch {
	case !ok || refType == protosbom.ExternalReference_UNKNOWN:
		return 0, fmt.Errorf("unknown reference type %q (one of %s)", name, strings.Join(ReferenceTypeNames(), ", "))
	case refType == protosbom.ExternalReference_VCS:
		return 0, fmt.Errorf("reference type %q cannot be configured: unpack writes it from the repository", name)
	}
	return refType, nil
}

// ReferenceTypeName is the name of a type as a configuration writes it.
func ReferenceTypeName(refType ReferenceType) string {
	return strings.ToLower(strings.ReplaceAll(refType.String(), "_", "-"))
}

// ReferenceTypeNames lists the types a configuration can set, sorted.
func ReferenceTypeNames() []string {
	names := make([]string, 0, len(protosbom.ExternalReference_ExternalReferenceType_name))
	for value := range protosbom.ExternalReference_ExternalReferenceType_name {
		refType := ReferenceType(value)
		if refType == protosbom.ExternalReference_UNKNOWN || refType == protosbom.ExternalReference_VCS {
			continue
		}
		names = append(names, ReferenceTypeName(refType))
	}
	slices.Sort(names)
	return names
}
