// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

const (
	// RepositoryFile is the name of a repository's configuration, at its
	// root.
	RepositoryFile = ".unpack.yaml"

	// OrganizationRepository is the repository that holds the
	// configuration of an organization, and OrganizationFile the name of
	// the file, at its root.
	OrganizationRepository = ".github"
	OrganizationFile       = "unpack.yaml"
)

// LoadOptions say where the configurations of a run are.
type LoadOptions struct {
	// Dir is the root of the repository, where its configuration is
	// looked for (RepositoryFile). Empty when there is no repository.
	Dir string

	// Config is where to read the repository's configuration from, in
	// place of the file in Dir: any location Read takes. It has to be
	// there.
	Config string

	// OrgConfig is where to read the organization's configuration from,
	// in place of the one looked for by default. It has to be there.
	OrgConfig string

	// NoOrg reads no configuration of the organization.
	NoOrg bool

	// Host and Owner say where the repository lives ("github.com",
	// "carabiner-dev"): the organization's configuration is looked for in
	// the OrganizationRepository of the owner on that host. With either
	// empty, none is looked for.
	Host, Owner string

	// RepositorySource and OrganizationSource are where the two
	// configurations are by default when that is not the file in Dir and
	// the organization's repository: for a repository that is not on
	// disk, the ways to read its file and its organization's. With one
	// set, Dir, or Host and Owner, are not looked at. A location given
	// (Config, OrgConfig) is still read in its place.
	RepositorySource, OrganizationSource *Source

	// Offline keeps the load off the network: the organization's
	// configuration is not looked for, no Source is read, and a location
	// given that needs the network is an error.
	Offline bool

	// read reads a location, Read unless a test replaces it.
	read func(context.Context, string) ([]byte, error)
}

// Source is a configuration that is read some other way than Read does,
// such as through the API of a forge.
type Source struct {
	// Location names where the configuration is, for the user to read.
	Location string

	// Read returns the data of the configuration. One that is not there
	// is ErrNotFound, and then there is none.
	Read func(context.Context) ([]byte, error)
}

// Loaded is the configuration of a run and where it was read from.
type Loaded struct {
	// Config is the repository's configuration merged over its
	// organization's. It is nil when neither was found.
	Config *Config

	// Repository and Organization are the locations the two were read
	// from, empty for the one that was not found.
	Repository, Organization string

	// RepositoryConfig and OrganizationConfig are the two as they were
	// read, before they were merged: what Effective tells the origin of
	// each value from. Each is nil when it was not found.
	RepositoryConfig, OrganizationConfig *Config

	// Warnings are what the user should know that is no error: the
	// values left out because the organization locked them, and why no
	// configuration of the organization was looked for or found.
	Warnings []string
}

// OrganizationLocation is where the configuration of the organization a
// repository lives under is looked for: the file OrganizationFile in the
// repository OrganizationRepository of its owner, at its default branch.
// Under nested groups, the owner is the outermost. It is empty when the
// host or the owner are not known.
func OrganizationLocation(host, owner string) string {
	owner, _, _ = strings.Cut(strings.Trim(owner, "/"), "/")
	if host == "" || owner == "" {
		return ""
	}
	return fmt.Sprintf("%shttps://%s/%s/%s#%s", locatorPrefix, host, owner, OrganizationRepository, OrganizationFile)
}

// Load reads the configuration of a repository and that of its
// organization and merges them.
//
// A configuration looked for where it is by default (the file in the
// repository, the organization's repository) may not be there, and then
// there is none. One whose location was given has to be there. Any other
// failure to read one is an error, as is one that does not parse: an SBOM
// must not silently miss what was configured for it.
func Load(ctx context.Context, opts *LoadOptions) (*Loaded, error) {
	read := opts.read
	if read == nil {
		read = Read
	}
	loaded := &Loaded{}

	repo, location, err := loadRepository(ctx, opts, read)
	if err != nil {
		return nil, err
	}
	loaded.Repository = location

	org, location, note, err := loadOrganization(ctx, opts, read)
	if err != nil {
		return nil, err
	}
	loaded.Organization = location
	if note != "" {
		loaded.Warnings = append(loaded.Warnings, note)
	}

	if repo == nil && org == nil {
		return loaded, nil
	}
	merged, warnings := Merge(org, repo)
	loaded.Config, loaded.RepositoryConfig, loaded.OrganizationConfig = merged, repo, org
	loaded.Warnings = append(loaded.Warnings, warnings...)
	return loaded, nil
}

// loadRepository reads the repository's configuration, answering none when
// the default file is not there.
func loadRepository(ctx context.Context, opts *LoadOptions, read func(context.Context, string) ([]byte, error)) (*Config, string, error) {
	location, given := opts.Config, true
	if location == "" && opts.RepositorySource != nil {
		if opts.Offline {
			return nil, "", nil
		}
		source := opts.RepositorySource
		location, given = source.Location, false
		read = func(ctx context.Context, _ string) ([]byte, error) { return source.Read(ctx) }
	} else if location == "" {
		if opts.Dir == "" {
			return nil, "", nil
		}
		location, given = filepath.Join(opts.Dir, RepositoryFile), false
	}
	if given && opts.Offline && isRemote(location) {
		return nil, "", fmt.Errorf("reading the enrichment configuration at %s needs the network, which is disabled", location)
	}

	data, err := read(ctx, location)
	if err != nil {
		if !given && errors.Is(err, ErrNotFound) {
			return nil, "", nil
		}
		return nil, "", err
	}
	conf, err := Parse(data)
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w", location, err)
	}
	return conf, location, nil
}

// loadOrganization reads the organization's configuration, answering none,
// and a note saying why when it is worth one, when it is not looked for or
// the default one is not there.
func loadOrganization(ctx context.Context, opts *LoadOptions, read func(context.Context, string) ([]byte, error)) (conf *Config, location, note string, err error) {
	if opts.NoOrg {
		return nil, "", "", nil
	}
	location, given := opts.OrgConfig, true
	remote := isRemote(location)
	if location == "" && opts.OrganizationSource != nil {
		source := opts.OrganizationSource
		location, given, remote = source.Location, false, true
		read = func(ctx context.Context, _ string) ([]byte, error) { return source.Read(ctx) }
	} else if location == "" {
		location, given = OrganizationLocation(opts.Host, opts.Owner), false
		if location == "" {
			return nil, "", "", nil
		}
		remote = isRemote(location)
	}
	if opts.Offline && remote {
		if given {
			return nil, "", "", fmt.Errorf("reading the organization's enrichment configuration at %s needs the network, which is disabled", location)
		}
		return nil, "", "the organization's enrichment configuration was not looked for: networking is disabled", nil
	}

	data, err := read(ctx, location)
	if err != nil {
		switch {
		case given:
			return nil, "", "", fmt.Errorf("the organization's enrichment configuration: %w", err)
		case errors.Is(err, ErrNotFound):
			return nil, "", "", nil
		case noRepository(err):
			// The organization has no such repository, or it is not one
			// this run may read: the two look the same.
			note = fmt.Sprintf("no organization enrichment configuration: %s/%s has no %s repository, or it cannot be read without credentials",
				opts.Host, opts.Owner, OrganizationRepository)
			return nil, "", note, nil
		default:
			return nil, "", "", fmt.Errorf("the organization's enrichment configuration: %w", err)
		}
	}
	conf, err = Parse(data)
	if err != nil {
		return nil, "", "", fmt.Errorf("the organization's enrichment configuration %s: %w", location, err)
	}
	return conf, location, "", nil
}
