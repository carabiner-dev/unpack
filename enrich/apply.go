// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	yamplate "github.com/carabiner-dev/yamplate"
	protosbom "github.com/protobom/protobom/pkg/sbom"

	api "github.com/carabiner-dev/unpack/api/v1"
	"github.com/carabiner-dev/unpack/dependencies"
)

// Target is what a configuration is applied to, beside the components: what
// is known of the run, that the components do not say.
type Target struct {
	// Variables are the values of the variables of the repository and its
	// revision (VarHost to VarTag). One that is missing is empty. Those of
	// a component are set for each from the component itself.
	Variables map[string]string

	// Path is the directory that was read, relative to the root of the
	// repository, with forward slashes; empty for the root. The codebases
	// of the components are identified from that directory and those of a
	// configuration from the root: this is what tells one from the other.
	Path string

	// ParseEntity reads an entity ("Organization: name (email)"). It is
	// needed when the configuration names a supplier or an originator.
	ParseEntity func(string) (*protosbom.Person, error)
}

// Apply writes the configured values on the top level components of a
// node list, replacing the ones they have. References are added to the
// ones a component has.
//
// The top level components are the roots of the list, which get the
// values of Component, and the roots of the codebases in it (the nodes
// carrying a codebase identifier, whether roots of the list or contained
// in a repository's), which get on top the values configured for their
// codebase: those of the patterns matching it, then its own. Of the
// several roots of a workspace the one that is the codebase's own package
// gets them, or all of them when none is.
//
// A value referencing a variable that is empty for a component (the tag of
// an untagged commit) is not written, and is reported in the warnings.
func (c *Config) Apply(nl *protosbom.NodeList, target *Target) (warnings []string, err error) {
	if c == nil || nl == nil {
		return nil, nil
	}
	if target == nil {
		target = &Target{}
	}
	owners := codebaseOwners(nl, target.Path)

	for _, node := range nl.GetNodes() {
		var codebases []string
		for _, id := range slices.Sorted(maps.Keys(owners)) {
			if slices.Contains(owners[id], node) {
				codebases = append(codebases, id)
			}
		}
		isRoot := slices.Contains(nl.GetRootElements(), node.GetId())

		var values *Component
		if isRoot && c.Component != nil {
			values = c.Component.Overlay(nil)
		}
		for _, id := range codebases {
			for _, configured := range c.Codebases.Match(id) {
				values = values.Overlay(configured)
			}
		}
		if values == nil {
			continue
		}

		w := &nodeWriter{node: node, target: target, vars: nodeVariables(node, codebases, target)}
		w.write(values)
		warnings = append(warnings, w.warnings...)
		if w.err != nil {
			return warnings, w.err
		}
	}
	return warnings, nil
}

// DocumentValues returns the values configured for the document with their
// variables replaced: its comment, empty for none, and its authors. A
// value referencing an empty variable is left out, and reported.
func (c *Config) DocumentValues(target *Target) (comment string, authors, warnings []string, err error) {
	if c == nil || c.Document == nil {
		return "", nil, nil, nil
	}
	if target == nil {
		target = &Target{}
	}
	w := &nodeWriter{target: target, vars: repositoryValues(target)}
	if c.Document.Comment != nil {
		comment, _ = w.expand(fieldComment, *c.Document.Comment)
	}
	for _, author := range c.Document.Authors {
		if value, ok := w.expand("authors", author); ok {
			authors = append(authors, value)
		}
	}
	return comment, authors, w.warnings, w.err
}

// codebaseOwners returns, for each codebase in the list, by its identifier
// from the root of the repository, the nodes that get its values: the one
// marked as the codebase's own package, or every node of the codebase when
// none is.
func codebaseOwners(nl *protosbom.NodeList, dir string) map[string][]*protosbom.Node {
	owners := map[string][]*protosbom.Node{}
	marked := map[string]bool{}
	for _, node := range nl.GetNodes() {
		for _, property := range node.GetProperties() {
			if property.GetName() != api.PropertyCodebase {
				continue
			}
			id := repositoryCodebaseID(property.GetData(), dir)
			switch isOwn := api.IsCodebaseRoot(node); {
			case isOwn && !marked[id]:
				owners[id], marked[id] = []*protosbom.Node{node}, true
			case isOwn || !marked[id]:
				owners[id] = append(owners[id], node)
			}
		}
	}
	return owners
}

// repositoryCodebaseID is the identifier of a codebase from the root of
// the repository, given the one it has from the directory that was read.
func repositoryCodebaseID(id, dir string) string {
	language, p, err := dependencies.ParseCodebaseID(id)
	if err != nil {
		return id
	}
	fromRoot, err := dependencies.GenerateCodebaseID(language, path.Join(dir, p))
	if err != nil {
		return id
	}
	return fromRoot
}

// repositoryValues are the values of the variables of the repository, with
// every variable there is defined: one with no value is empty.
func repositoryValues(target *Target) map[string]string {
	vars := map[string]string{}
	for _, name := range Variables() {
		vars[name] = ""
	}
	for _, name := range repositoryVariables {
		vars[name] = target.Variables[name]
	}
	return vars
}

// nodeVariables are the values of the variables for a component: those of
// the repository and its own. The variables of a codebase are those of the
// one codebase the component is the top of; a component that is the top of
// none, or of several (a repository with more than one codebase at its
// root), has none.
func nodeVariables(node *protosbom.Node, codebases []string, target *Target) map[string]string {
	vars := repositoryValues(target)
	vars[VarComponentName] = node.GetName()
	vars[VarComponentVersion] = node.GetVersion()
	vars[VarComponentPurl] = node.GetIdentifiers()[int32(protosbom.SoftwareIdentifierType_PURL)]
	if len(codebases) == 1 {
		vars[VarCodebase] = codebases[0]
		if language, p, err := dependencies.ParseCodebaseID(codebases[0]); err == nil {
			vars[VarCodebaseLanguage], vars[VarCodebasePath] = language, p
		}
	}
	return vars
}

// nodeWriter writes values on a component, collecting what it reports.
type nodeWriter struct {
	node     *protosbom.Node
	target   *Target
	vars     map[string]string
	warnings []string
	err      error
}

// where names what is being written on, for a warning or an error.
func (w *nodeWriter) where() string {
	if w.node == nil {
		return "document"
	}
	return fmt.Sprintf("component %q", w.node.GetName())
}

// expand replaces the variables of a value. A value referencing an empty
// variable is not to be written: it is reported, and ok is false.
func (w *nodeWriter) expand(field, value string) (expanded string, ok bool) {
	res := yamplate.Expand(value, w.vars)
	if len(res.Unknown) > 0 {
		w.err = errors.Join(w.err, fmt.Errorf("%s: %s: %w", w.where(), field, res.Err()))
		return "", false
	}
	if len(res.Empty) > 0 {
		w.warnings = append(w.warnings, fmt.Sprintf("%s: %s not set, %s has no value here",
			w.where(), field, strings.Join(res.Empty, ", ")))
		return "", false
	}
	return res.Value, true
}

// entity reads a configured entity.
func (w *nodeWriter) entity(field, value string) *protosbom.Person {
	expanded, ok := w.expand(field, value)
	if !ok {
		return nil
	}
	if w.target.ParseEntity == nil {
		w.err = errors.Join(w.err, fmt.Errorf("%s: %s: nothing to read an entity with", w.where(), field))
		return nil
	}
	person, err := w.target.ParseEntity(expanded)
	if err != nil {
		w.err = errors.Join(w.err, fmt.Errorf("%s: %s: %w", w.where(), field, err))
		return nil
	}
	return person
}

// write writes the values on the component.
func (w *nodeWriter) write(values *Component) {
	node := w.node
	for _, text := range []struct {
		name  string
		value *string
		field *string
	}{
		{fieldHomepage, values.Homepage, &node.UrlHome},
		{fieldDownloadLocation, values.DownloadLocation, &node.UrlDownload},
		{fieldSummary, values.Summary, &node.Summary},
		{fieldDescription, values.Description, &node.Description},
		{fieldComment, values.Comment, &node.Comment},
		{fieldCopyright, values.Copyright, &node.Copyright},
		{fieldLicenseComments, values.LicenseComments, &node.LicenseComments},
		{fieldSourceInfo, values.SourceInfo, &node.SourceInfo},
	} {
		if text.value == nil {
			continue
		}
		if expanded, ok := w.expand(text.name, *text.value); ok {
			*text.field = expanded
		}
	}

	if values.Attribution != nil {
		attribution := make([]string, 0, len(values.Attribution))
		for _, value := range values.Attribution {
			if expanded, ok := w.expand(fieldAttribution, value); ok {
				attribution = append(attribution, expanded)
			}
		}
		node.Attribution = attribution
	}
	if values.Supplier != nil {
		if person := w.entity(fieldSupplier, *values.Supplier); person != nil {
			node.Suppliers = []*protosbom.Person{person}
		}
	}
	if values.Originator != nil {
		if person := w.entity(fieldOriginator, *values.Originator); person != nil {
			node.Originators = []*protosbom.Person{person}
		}
	}

	for _, refType := range slices.Sorted(maps.Keys(values.References)) {
		set := values.References[refType]
		if set == nil {
			continue
		}
		for _, ref := range set.Entries {
			w.reference(refType, ref)
		}
	}
}

// reference adds a reference to the component, unless it has one of the
// type to the same place already.
func (w *nodeWriter) reference(refType ReferenceType, ref Reference) {
	field := fieldReferences + "." + ReferenceTypeName(refType)
	url, ok := w.expand(field, ref.URL)
	if !ok {
		return
	}
	for _, existing := range w.node.GetExternalReferences() {
		if existing.GetType() == refType && existing.GetUrl() == url {
			return
		}
	}
	added := &protosbom.ExternalReference{Type: refType, Url: url}
	if ref.Comment != "" {
		// A comment that cannot be written does not keep the reference
		// from being added.
		added.Comment, _ = w.expand(field+" comment", ref.Comment)
	}
	w.node.ExternalReferences = append(w.node.ExternalReferences, added)
}
