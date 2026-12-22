// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/carabiner-dev/unpack/dependencies"
)

// wildcards are the characters that make a codebase key a pattern: "*"
// stands for any run of characters, "?" for one.
const wildcards = "*?"

// Codebases holds the values configured for codebases, keyed by codebase
// identifier or by a pattern.
//
// An identifier is written as unpack lists it, relative to the root of the
// repository ("npm:dashboard", "golang:."), and is kept in its canonical
// form. A pattern is an identifier with wildcards: "*" stands for any run
// of characters, slashes included, and "?" for a single one, so "golang:*"
// is every Go codebase and "*:services/*" every codebase under services.
type Codebases map[string]*Component

// canonicalize checks the keys and returns the codebases under their
// canonical ones. An entry with no values (null) is kept, empty.
func (c Codebases) canonicalize() (Codebases, error) {
	if c == nil {
		return nil, nil
	}
	keys := make([]string, 0, len(c))
	for key := range c {
		keys = append(keys, key)
	}
	slices.Sort(keys)

	codebases := Codebases{}
	for _, written := range keys {
		key, err := canonicalCodebaseKey(written)
		if err != nil {
			return nil, err
		}
		if _, ok := codebases[key]; ok {
			return nil, fmt.Errorf("codebase %q is configured twice (also written %q)", key, written)
		}
		component := c[written]
		if component == nil {
			component = &Component{}
		}
		codebases[key] = component
	}
	return codebases, nil
}

// canonicalCodebaseKey checks a codebase key. An identifier is returned in
// its canonical form, a pattern as written.
func canonicalCodebaseKey(key string) (string, error) {
	if !IsPattern(key) {
		language, path, err := dependencies.ParseCodebaseID(key)
		if err != nil {
			return "", fmt.Errorf("invalid codebase %q: %w", key, err)
		}
		return language + ":" + path, nil
	}

	language, path, found := strings.Cut(key, ":")
	switch {
	case !found:
		return "", fmt.Errorf("invalid codebase pattern %q: no colon between language and path", key)
	case language == "" || path == "":
		return "", fmt.Errorf("invalid codebase pattern %q: it needs a language and a path, each may be \"*\"", key)
	case strings.ContainsAny(key, `\`) || strings.TrimSpace(key) != key:
		return "", fmt.Errorf("invalid codebase pattern %q: backslashes and surrounding spaces are not allowed", key)
	}
	return key, nil
}

// IsPattern says if a codebase key is a pattern and not an identifier.
func IsPattern(key string) bool {
	return strings.ContainsAny(key, wildcards)
}

// Match returns the values configured for a codebase, in the order they
// apply: each one is written over those before it. The patterns matching
// the identifier come first, from the least specific to the most (by the
// characters they spell out, then by name), and the identifier's own entry
// last.
func (c Codebases) Match(id string) []*Component {
	type match struct {
		key       string
		literals  int
		component *Component
	}
	var matches []match
	for key, component := range c {
		if component == nil || !IsPattern(key) || !matchPattern(key, id) {
			continue
		}
		literals := len(key) - strings.Count(key, "*") - strings.Count(key, "?")
		matches = append(matches, match{key, literals, component})
	}
	slices.SortFunc(matches, func(a, b match) int {
		return cmp.Or(cmp.Compare(a.literals, b.literals), cmp.Compare(a.key, b.key))
	})

	components := make([]*Component, 0, len(matches)+1)
	for _, m := range matches {
		components = append(components, m.component)
	}
	if component, ok := c[id]; ok && component != nil && !IsPattern(id) {
		components = append(components, component)
	}
	return components
}

// matchPattern says if a codebase identifier matches a pattern.
func matchPattern(pattern, id string) bool {
	var expr strings.Builder
	expr.WriteString("^")
	for _, r := range pattern {
		switch r {
		case '*':
			expr.WriteString(".*")
		case '?':
			expr.WriteString(".")
		default:
			expr.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	expr.WriteString("$")
	matched, err := regexp.MatchString(expr.String(), id)
	return err == nil && matched
}
