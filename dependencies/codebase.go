// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package dependencies

import (
	"errors"
	"fmt"
	"path"
	"strings"
)

// Codebase is the DecomposableSubject consumed by the dependencies unpacker. It
// points at a filesystem path that may contain one or more codebases; the
// unpacker scans it and runs the matching decomposers.
type Codebase struct {
	Path string
}

// DecomposableType identifies this subject as a codebase, routing it to the
// dependencies unpacker through the registry.
func (c *Codebase) DecomposableType() string { return "codebase" }

// CodebaseInfo contains information about a discovered codebase.
type CodebaseInfo struct {
	ID       string // canonical, e.g. "golang:services/api" ("golang:." at the root)
	Language string // e.g., "golang", "rust"
	Path     string // canonical path relative to the input directory ("." for the root)
	AbsPath  string // Absolute filesystem path
}

// CodebaseRootPath is the canonical path of a codebase at the root of the
// scanned directory.
const CodebaseRootPath = "."

// maxLanguageLength is how long a language's name may be.
const maxLanguageLength = 63

// ErrInvalidCodebaseID marks a codebase identifier, language or path that
// cannot be made canonical.
var ErrInvalidCodebaseID = errors.New("invalid codebase identifier")

// A codebase is named "<language>:<path>". The functions here define the
// canonical form of that name, so the same codebase gets the same id
// however its path was spelled. The form is unpack's: whatever keeps a
// record of codebases by their id follows it.

// ValidateLanguage checks a language's name: 1 to 63 characters of
// [a-z0-9_.-], starting and ending with a letter or digit.
func ValidateLanguage(language string) error {
	if language == "" || len(language) > maxLanguageLength ||
		!isLowerAlphanumeric(language[0]) || !isLowerAlphanumeric(language[len(language)-1]) {
		return fmt.Errorf("%w: language %q must be 1 to %d characters of [a-z0-9_.-], starting and ending with a letter or digit", ErrInvalidCodebaseID, language, maxLanguageLength)
	}
	for i := range len(language) {
		if c := language[i]; !isLowerAlphanumeric(c) && c != '_' && c != '.' && c != '-' {
			return fmt.Errorf("%w: language %q must be 1 to %d characters of [a-z0-9_.-], starting and ending with a letter or digit", ErrInvalidCodebaseID, language, maxLanguageLength)
		}
	}
	return nil
}

func isLowerAlphanumeric(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// GenerateCodebaseID creates a codebase ID from language and relative path
// in its canonical form: forward slashes, no leading "./", no trailing
// slash, "." for the root.
func GenerateCodebaseID(language, relativePath string) (string, error) {
	if err := ValidateLanguage(language); err != nil {
		return "", err
	}
	canonical, err := CanonicalCodebasePath(relativePath)
	if err != nil {
		return "", err
	}
	return language + ":" + canonical, nil
}

// ParseCodebaseID parses a codebase ID into its language and canonical path,
// accepting the forms unpack used to write ("golang:./backend") as well as
// the canonical one.
func ParseCodebaseID(id string) (language, canonicalPath string, err error) {
	language, p, ok := strings.Cut(id, ":")
	if !ok {
		return "", "", fmt.Errorf("%w: %q has no colon between language and path", ErrInvalidCodebaseID, id)
	}
	if err := ValidateLanguage(language); err != nil {
		return "", "", err
	}
	canonicalPath, err = CanonicalCodebasePath(p)
	if err != nil {
		return "", "", err
	}
	return language, canonicalPath, nil
}

// CanonicalCodebasePath returns the canonical form of a path relative to
// the scanned directory: forward slashes, no leading "./", no trailing
// slash, no empty or "." segments, and "." for the root. A path that is
// absolute, uses backslashes or climbs out of the directory is refused.
func CanonicalCodebasePath(relativePath string) (string, error) {
	if relativePath == "" {
		return "", fmt.Errorf("%w: empty path", ErrInvalidCodebaseID)
	}
	if strings.ContainsRune(relativePath, '\\') {
		return "", fmt.Errorf("%w: path %q uses backslashes", ErrInvalidCodebaseID, relativePath)
	}
	if strings.HasPrefix(relativePath, "/") {
		return "", fmt.Errorf("%w: path %q is absolute; it must be relative to the scanned directory", ErrInvalidCodebaseID, relativePath)
	}
	clean := path.Clean(relativePath)
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("%w: path %q leaves the scanned directory", ErrInvalidCodebaseID, relativePath)
	}
	return clean, nil
}
