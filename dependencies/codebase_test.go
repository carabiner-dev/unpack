// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package dependencies

import (
	"errors"
	"testing"
)

// The id is canonical: the same codebase gets the same id however the path
// was spelled.
func TestCodebaseIDIsCanonical(t *testing.T) {
	for _, in := range []string{"./backend", "backend", "backend/", "./backend/."} {
		id, err := GenerateCodebaseID("golang", in)
		if err != nil {
			t.Fatalf("GenerateCodebaseID(golang, %q): %v", in, err)
		}
		if id != "golang:backend" {
			t.Errorf("GenerateCodebaseID(golang, %q) = %q, want golang:backend", in, id)
		}
	}
	if id, err := GenerateCodebaseID("npm", "."); err != nil || id != "npm:." {
		t.Errorf("root id = %q, %v; want npm:.", id, err)
	}
	for _, bad := range []struct{ lang, path string }{{"Go", "x"}, {"golang", ""}, {"golang", "/abs"}, {"golang", "../out"}} {
		if _, err := GenerateCodebaseID(bad.lang, bad.path); err == nil {
			t.Errorf("GenerateCodebaseID(%q, %q) must fail", bad.lang, bad.path)
		}
	}
}

func TestParseCodebaseIDAcceptsOldAndCanonicalForms(t *testing.T) {
	for _, in := range []string{"golang:./services/api", "golang:services/api", "golang:services/api/"} {
		lang, p, err := ParseCodebaseID(in)
		if err != nil {
			t.Fatalf("ParseCodebaseID(%q): %v", in, err)
		}
		if lang != "golang" || p != "services/api" {
			t.Errorf("ParseCodebaseID(%q) = %q, %q; want golang, services/api", in, lang, p)
		}
	}
	for _, bad := range []string{"", "golang", ":x", "golang:", "golang:/x"} {
		if _, _, err := ParseCodebaseID(bad); err == nil {
			t.Errorf("ParseCodebaseID(%q) must fail", bad)
		}
	}
}

// The canonical form, case by case. These tables are the definition others
// follow: a change here changes the id of codebases already recorded.
func TestCanonicalCodebasePath(t *testing.T) {
	for in, want := range map[string]string{
		".":               CodebaseRootPath,
		"./":              CodebaseRootPath,
		"backend":         "backend",
		"./backend":       "backend",
		"backend/":        "backend",
		"./services/api":  "services/api",
		"services//api":   "services/api",
		"services/./api":  "services/api",
		"a/../b":          "b",
		"services/api/..": "services",
	} {
		if got, err := CanonicalCodebasePath(in); err != nil || got != want {
			t.Errorf("CanonicalCodebasePath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "/backend", "..", "../x", "a/../../x", `services\api`} {
		if _, err := CanonicalCodebasePath(in); !errors.Is(err, ErrInvalidCodebaseID) {
			t.Errorf("%q must be refused, got %v", in, err)
		}
	}
}

func TestValidateLanguage(t *testing.T) {
	for _, l := range []string{"golang", "python", "npm", "c", "dotnet-8", "node_js", "v1.2"} {
		if err := ValidateLanguage(l); err != nil {
			t.Errorf("%q must be valid: %v", l, err)
		}
	}
	for _, l := range []string{"", "Go", "c++", "-go", "go-", "go lang", "go/lang"} {
		if err := ValidateLanguage(l); !errors.Is(err, ErrInvalidCodebaseID) {
			t.Errorf("%q must be invalid, got %v", l, err)
		}
	}
	for _, id := range []string{"", "golang", ":backend", "Go:backend", "golang:", "golang:/backend", "golang:../x"} {
		if _, _, err := ParseCodebaseID(id); !errors.Is(err, ErrInvalidCodebaseID) {
			t.Errorf("id %q must be refused, got %v", id, err)
		}
	}
}
