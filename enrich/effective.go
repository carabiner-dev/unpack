// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"bytes"
	"fmt"

	"gopkg.in/yaml.v3"
)

// The origins of a value of an effective configuration, as Effective
// writes them.
const (
	OriginOrganization       = "organization"
	OriginOrganizationLocked = "organization, locked"
	OriginRepository         = "repository"
	OriginRepositoryOver     = "repository, replaces the organization's"
)

// Effective returns the configuration that was loaded as YAML: the
// repository's merged over its organization's, which is itself a
// configuration that can be read back. When both were read, each value
// has a comment saying where it came from: the organization, the
// repository, the repository in place of what the organization set, or the
// organization with the field locked. It is nil when there is no
// configuration.
func (l *Loaded) Effective() ([]byte, error) {
	if l == nil || l.Config == nil {
		return nil, nil
	}
	var merged yaml.Node
	if err := merged.Encode(l.Config); err != nil {
		return nil, fmt.Errorf("writing the effective configuration: %w", err)
	}

	if l.RepositoryConfig != nil && l.OrganizationConfig != nil {
		var repo, org yaml.Node
		if err := repo.Encode(l.RepositoryConfig); err != nil {
			return nil, fmt.Errorf("writing the effective configuration: %w", err)
		}
		if err := org.Encode(l.OrganizationConfig); err != nil {
			return nil, fmt.Errorf("writing the effective configuration: %w", err)
		}
		origins := &originWriter{repo: &repo, org: &org, locked: l.OrganizationConfig.Locked}
		origins.annotate(&merged, nil)
	}

	var out bytes.Buffer
	encoder := yaml.NewEncoder(&out)
	encoder.SetIndent(2)
	if err := encoder.Encode(&merged); err != nil {
		return nil, fmt.Errorf("writing the effective configuration: %w", err)
	}
	if err := encoder.Close(); err != nil {
		return nil, fmt.Errorf("writing the effective configuration: %w", err)
	}
	return out.Bytes(), nil
}

// originWriter writes on the values of a merged configuration where each
// came from.
type originWriter struct {
	repo, org *yaml.Node
	locked    *Locked
}

// annotate walks a mapping of the merged configuration. A value that is a
// mapping is a section, which is walked; any other is a value that was
// taken whole from one of the two configurations.
func (w *originWriter) annotate(node *yaml.Node, path []string) {
	if node.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		at := append(append([]string{}, path...), key.Value)
		if value.Kind == yaml.MappingNode {
			w.annotate(value, at)
			continue
		}
		// The comment goes on the line of the key: after the value when
		// it is on that line, after the key when it is below.
		if value.Kind == yaml.ScalarNode {
			value.LineComment = w.origin(at)
		} else {
			key.LineComment = w.origin(at)
		}
	}
}

// origin says where the value at a path of the merged configuration came
// from.
func (w *originWriter) origin(path []string) string {
	inRepo, inOrg := lookup(w.repo, path) != nil, lookup(w.org, path) != nil
	switch {
	case path[0] == "locked":
		return OriginOrganization
	case inOrg && w.isLocked(path):
		return OriginOrganizationLocked
	case inRepo && inOrg:
		return OriginRepositoryOver
	case inRepo:
		return OriginRepository
	default:
		return OriginOrganization
	}
}

// isLocked says if the organization locked the field at a path: a field
// of the document, a reference type, or a field of the component or of a
// codebase, which are locked together.
func (w *originWriter) isLocked(path []string) bool {
	field := path[len(path)-1]
	switch {
	case path[0] == "document":
		return w.locked.Has("document." + field)
	case len(path) >= 2 && path[len(path)-2] == fieldReferences:
		refType, err := parseReferenceType(field)
		return err == nil && w.locked.HasReference(refType)
	default:
		return w.locked.Has(field)
	}
}

// lookup returns the value at a path of keys of a mapping, or nil.
func lookup(node *yaml.Node, path []string) *yaml.Node {
	for _, key := range path {
		if node == nil || node.Kind != yaml.MappingNode {
			return nil
		}
		var next *yaml.Node
		for i := 0; i+1 < len(node.Content); i += 2 {
			if node.Content[i].Value == key {
				next = node.Content[i+1]
				break
			}
		}
		node = next
	}
	return node
}
