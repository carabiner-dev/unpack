// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/protobom/protobom/pkg/formats"
	protosbom "github.com/protobom/protobom/pkg/sbom"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	api "github.com/carabiner-dev/unpack/api/v1"
	"github.com/carabiner-dev/unpack/enrich"
	"github.com/carabiner-dev/unpack/internal/git"
)

func TestEnrichmentVariables(t *testing.T) {
	t.Parallel()
	revision := &git.Revision{
		Commit: "0123456789abcdef0123456789abcdef01234567",
		Time:   time.Date(2026, 12, 21, 23, 30, 0, 0, time.FixedZone("west", -6*3600)),
		Tags:   []string{"latest", "v1.2.3"},
	}
	require.Equal(t, map[string]string{
		enrich.VarHost: "github.com", enrich.VarOwner: "carabiner-dev", enrich.VarRepository: "unpack",
		enrich.VarRepositoryPath: "carabiner-dev/unpack", enrich.VarRepositoryURL: "https://github.com/carabiner-dev/unpack",
		enrich.VarCommit: revision.Commit, enrich.VarCommitShort: "0123456",
		// The date is the commit's in UTC.
		enrich.VarCommitDate: "2026-12-22", enrich.VarCommitYear: "2026",
		enrich.VarVersion: "v1.2.3", enrich.VarTag: "v1.2.3",
	}, enrichmentVariables("https://github.com/carabiner-dev/unpack", "v1.2.3", revision))

	// Nested groups are the owner, whole.
	vars := enrichmentVariables("https://GitLab.com/group/sub/project.git", "v1.0.1-2+2bce182a", &git.Revision{Commit: "abc"})
	require.Equal(t, "gitlab.com", vars[enrich.VarHost])
	require.Equal(t, "group/sub", vars[enrich.VarOwner])
	require.Equal(t, "project", vars[enrich.VarRepository])
	require.Equal(t, "group/sub/project", vars[enrich.VarRepositoryPath])
	require.Equal(t, "https://GitLab.com/group/sub/project", vars[enrich.VarRepositoryURL])
	require.Equal(t, "abc", vars[enrich.VarCommitShort])
	// An untagged commit has a version and no tag.
	require.Equal(t, "v1.0.1-2+2bce182a", vars[enrich.VarVersion])
	require.NotContains(t, vars, enrich.VarTag)
	require.NotContains(t, vars, enrich.VarCommitDate)

	// A tag that is not the version: the last of the commit's.
	vars = enrichmentVariables("", "v2.0.0", &git.Revision{Commit: "abc", Tags: []string{"nightly", "stable"}})
	require.Equal(t, "stable", vars[enrich.VarTag])
	// No origin: nothing says where the repository lives.
	require.NotContains(t, vars, enrich.VarHost)
	require.NotContains(t, vars, enrich.VarRepositoryURL)

	require.Equal(t, map[string]string{enrich.VarVersion: ""}, enrichmentVariables("", "", nil))
}

func TestEnrichOptionsValidate(t *testing.T) {
	t.Parallel()
	require.NoError(t, (&enrichOptions{}).Validate())
	require.NoError(t, (&enrichOptions{NoConfig: true, NoOrgConfig: true}).Validate())
	require.NoError(t, (&enrichOptions{ConfigPath: "a", OrgConfigPath: "b"}).Validate())
	require.NoError(t, (&enrichOptions{ConfigPath: "a", NoOrgConfig: true}).Validate())
	require.Error(t, (&enrichOptions{NoConfig: true, ConfigPath: "a"}).Validate())
	require.Error(t, (&enrichOptions{NoConfig: true, OrgConfigPath: "a"}).Validate())
	require.Error(t, (&enrichOptions{NoOrgConfig: true, OrgConfigPath: "a"}).Validate())

	// A configuration given to a command that reads none by default has
	// to have somewhere to go.
	require.Error(t, (&enrichOptions{givenOnly: true, ConfigPath: "a"}).ValidateEnrichmentFor(formatTree))
	require.Error(t, (&enrichOptions{givenOnly: true, OrgConfigPath: "a"}).ValidateEnrichmentFor(formatTree))
	require.NoError(t, (&enrichOptions{givenOnly: true, ConfigPath: "a"}).ValidateEnrichmentFor(formatSPDX))
	require.NoError(t, (&enrichOptions{givenOnly: true}).ValidateEnrichmentFor(formatTree))
	require.NoError(t, (&enrichOptions{ConfigPath: "a"}).ValidateEnrichmentFor(formatTree))
}

// enrichedRepository makes a git repository published at an origin, with a
// tagged commit, a configuration at its top and a directory below.
func enrichedRepository(t *testing.T, configuration string) string {
	t.Helper()
	dir := t.TempDir()
	repo, err := gogit.PlainInit(dir, false)
	require.NoError(t, err)
	_, err = repo.CreateRemote(&config.RemoteConfig{Name: "origin", URLs: []string{"git@github.com:example/widgets.git"}})
	require.NoError(t, err)

	require.NoError(t, os.MkdirAll(filepath.Join(dir, "apps", "dashboard"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(dir, enrich.RepositoryFile), []byte(configuration), 0o600))
	tree, err := repo.Worktree()
	require.NoError(t, err)
	_, err = tree.Add(enrich.RepositoryFile)
	require.NoError(t, err)
	hash, err := tree.Commit("first", &gogit.CommitOptions{
		Author: &object.Signature{Name: "Test", Email: "test@example.com", When: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)},
	})
	require.NoError(t, err)
	_, err = repo.CreateTag("v1.2.3", hash, nil)
	require.NoError(t, err)
	return dir
}

const repositoryEnrichment = `
document:
  comment: SBOM of ${OWNER}/${REPOSITORY} ${TAG}
  authors: ["Organization: Configured Author"]
component:
  homepage: https://example.com
  download_location: ${REPOSITORY_URL}/releases/tag/${TAG}
  copyright: Copyright ${COMMIT_YEAR} Example
  supplier: "Organization: Other (other@example.com)"
  references:
    issue-tracker: ${REPOSITORY_URL}/issues
codebases:
  "npm:apps/dashboard":
    summary: ${CODEBASE} of ${REPOSITORY_PATH}
`

const organizationEnrichment = `
component:
  supplier: "Organization: Example Inc (security@example.com)"
  references:
    security-contact: mailto:security@example.com
locked: [supplier]
`

func TestLoadEnrichment(t *testing.T) {
	t.Parallel()
	dir := enrichedRepository(t, repositoryEnrichment)
	org := filepath.Join(t.TempDir(), "org.yaml")
	require.NoError(t, os.WriteFile(org, []byte(organizationEnrichment), 0o600))

	// Read from a directory below the top: the configuration is the
	// repository's, and its codebases are named from the top.
	opts := &enrichOptions{OrgConfigPath: org}
	require.NoError(t, opts.LoadEnrichment(t.Context(), filepath.Join(dir, "apps"), formatSPDX3, true))
	require.NotNil(t, opts.loaded)
	require.Equal(t, "apps", opts.target.Path)
	require.Equal(t, "example", opts.target.Variables[enrich.VarOwner])
	require.Equal(t, "v1.2.3", opts.target.Variables[enrich.VarTag])

	dashboard := &protosbom.Node{Id: "dash", Name: "dashboard", Version: "1.0.0"}
	api.SetCodebase(dashboard, "npm:dashboard")
	nl := &protosbom.NodeList{Nodes: []*protosbom.Node{dashboard}, RootElements: []string{"dash"}}
	require.NoError(t, opts.Enrich(nl))

	require.Equal(t, "https://example.com", dashboard.GetUrlHome())
	require.Equal(t, "https://github.com/example/widgets/releases/tag/v1.2.3", dashboard.GetUrlDownload())
	require.Equal(t, "Copyright 2026 Example", dashboard.GetCopyright())
	require.Equal(t, "npm:apps/dashboard of example/widgets", dashboard.GetSummary())
	// The organization locked the supplier: it is its own.
	require.Len(t, dashboard.GetSuppliers(), 1)
	require.Equal(t, "Example Inc", dashboard.GetSuppliers()[0].GetName())
	require.Equal(t, "security@example.com", dashboard.GetSuppliers()[0].GetEmail())
	require.True(t, dashboard.GetSuppliers()[0].GetIsOrg())
	require.Len(t, dashboard.GetExternalReferences(), 2)

	// The document's values, and the authors unless some were given.
	docOpts, err := opts.EnrichDocument(nil)
	require.NoError(t, err)
	doc := &protosbom.Document{Metadata: &protosbom.Metadata{}}
	for _, opt := range docOpts {
		opt(doc)
	}
	require.Equal(t, "SBOM of example/widgets v1.2.3", doc.GetMetadata().GetComment())
	require.Len(t, doc.GetMetadata().GetAuthors(), 1)
	require.Equal(t, "Configured Author", doc.GetMetadata().GetAuthors()[0].GetName())

	docOpts, err = opts.EnrichDocument([]*protosbom.Person{{Name: "Given"}})
	require.NoError(t, err)
	doc = &protosbom.Document{Metadata: &protosbom.Metadata{}}
	for _, opt := range docOpts {
		opt(doc)
	}
	require.Empty(t, doc.GetMetadata().GetAuthors())
	require.NotEmpty(t, doc.GetMetadata().GetComment())
}

func TestLoadEnrichmentTurnedOff(t *testing.T) {
	t.Parallel()
	dir := enrichedRepository(t, repositoryEnrichment)
	node := func() *protosbom.NodeList {
		return &protosbom.NodeList{Nodes: []*protosbom.Node{{Id: "root", Name: "widgets"}}, RootElements: []string{"root"}}
	}

	// --no-config reads nothing, and nothing is written.
	opts := &enrichOptions{NoConfig: true}
	require.NoError(t, opts.LoadEnrichment(t.Context(), dir, formatSPDX3, true))
	require.Nil(t, opts.loaded)
	nl := node()
	require.NoError(t, opts.Enrich(nl))
	require.Empty(t, nl.GetNodes()[0].GetUrlHome())
	docOpts, err := opts.EnrichDocument(nil)
	require.NoError(t, err)
	require.Empty(t, docOpts)

	// By default the repository's is read; offline, the organization's
	// is not looked for.
	opts = &enrichOptions{}
	require.NoError(t, opts.LoadEnrichment(t.Context(), dir, formatSPDX3, true))
	nl = node()
	require.NoError(t, opts.Enrich(nl))
	require.Equal(t, "https://example.com", nl.GetNodes()[0].GetUrlHome())
	require.Equal(t, "Other", nl.GetNodes()[0].GetSuppliers()[0].GetName())

	// A directory in no repository, with no configuration.
	opts = &enrichOptions{NoOrgConfig: true}
	require.NoError(t, opts.LoadEnrichment(t.Context(), t.TempDir(), formatSPDX3, false))
	require.Nil(t, opts.loaded)

	// A directory in no repository is looked in itself, and has no
	// repository variables: what references them is not written.
	bare := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bare, enrich.RepositoryFile),
		[]byte("component:\n  homepage: https://example.com\n  comment: ${OWNER}\n"), 0o600))
	require.NoError(t, opts.LoadEnrichment(t.Context(), bare, formatSPDX3, false))
	nl = node()
	require.NoError(t, opts.Enrich(nl))
	require.Equal(t, "https://example.com", nl.GetNodes()[0].GetUrlHome())
	require.Empty(t, nl.GetNodes()[0].GetComment())

	// A configuration that does not parse, or names an entity badly.
	require.NoError(t, os.WriteFile(filepath.Join(bare, enrich.RepositoryFile), []byte("component:\n  name: x\n"), 0o600))
	require.ErrorContains(t, opts.LoadEnrichment(t.Context(), bare, formatSPDX3, false), "field name not found")
	require.NoError(t, os.WriteFile(filepath.Join(bare, enrich.RepositoryFile), []byte("component:\n  supplier: Example\n"), 0o600))
	require.NoError(t, opts.LoadEnrichment(t.Context(), bare, formatSPDX3, false))
	require.ErrorContains(t, opts.Enrich(node()), "supplier")
	require.NoError(t, os.WriteFile(filepath.Join(bare, enrich.RepositoryFile), []byte("document:\n  authors: [Example]\n"), 0o600))
	require.NoError(t, opts.LoadEnrichment(t.Context(), bare, formatSPDX3, false))
	_, err = opts.EnrichDocument(nil)
	require.ErrorContains(t, err, "authors")

	// A configuration given has to be there.
	opts = &enrichOptions{ConfigPath: filepath.Join(bare, "nope.yaml"), NoOrgConfig: true}
	require.ErrorIs(t, opts.LoadEnrichment(t.Context(), bare, formatSPDX3, false), enrich.ErrNotFound)
}

// The comment a document is given is kept in SPDX 2, with the generation
// context after it.
func TestCommentContextKeepsTheComment(t *testing.T) {
	t.Parallel()
	source := api.ContextSource
	doc := func(comment string) *protosbom.Document {
		return &protosbom.Document{Metadata: &protosbom.Metadata{
			Comment:       comment,
			DocumentTypes: []*protosbom.DocumentType{{Type: &source}},
		}}
	}

	d := doc("Configured.")
	commentContext(d, formats.SPDX23JSON)
	require.Equal(t, "Configured. "+contextComments[source], d.GetMetadata().GetComment())

	// Twice is once.
	commentContext(d, formats.SPDX23JSON)
	require.Equal(t, "Configured. "+contextComments[source], d.GetMetadata().GetComment())

	d = doc("")
	commentContext(d, formats.SPDX23JSON)
	require.Equal(t, contextComments[source], d.GetMetadata().GetComment())

	// The formats that state the context otherwise keep the comment as is.
	for _, format := range []formats.Format{formats.SPDX3JSON, formats.CDX17JSON} {
		d = doc("Configured.")
		commentContext(d, format)
		require.Equal(t, "Configured.", d.GetMetadata().GetComment())
	}
}

// A reference given on the command line that a component already has is
// not added again.
func TestExtRefApplyOnce(t *testing.T) {
	t.Parallel()
	opts := &extRefOptions{ExtRefs: []string{"issue-tracker:https://example.com/issues", "website:https://example.com"}}
	require.NoError(t, opts.Validate())
	root := &protosbom.Node{Id: "root", ExternalReferences: []*protosbom.ExternalReference{
		{Type: protosbom.ExternalReference_ISSUE_TRACKER, Url: "https://example.com/issues", Comment: "configured"},
	}}
	nl := &protosbom.NodeList{Nodes: []*protosbom.Node{root}, RootElements: []string{"root"}}
	opts.Apply(nl)
	opts.Apply(nl)
	require.Len(t, root.GetExternalReferences(), 2)
	require.Equal(t, "configured", root.GetExternalReferences()[0].GetComment())
	require.Equal(t, protosbom.ExternalReference_WEBSITE, root.GetExternalReferences()[1].GetType())
}

// A command whose input is no repository reads only a configuration that
// is given: the directory it runs in is not looked in, and says where the
// repository variables come from.
func TestLoadEnrichmentGivenOnly(t *testing.T) {
	t.Parallel()
	dir := enrichedRepository(t, repositoryEnrichment)
	root := func() *protosbom.NodeList {
		n := &protosbom.Node{Id: "root", Name: "widgets"}
		api.SetCodebase(n, "npm:apps/dashboard")
		return &protosbom.NodeList{Nodes: []*protosbom.Node{n}, RootElements: []string{"root"}}
	}

	// The repository's own file is not read.
	opts := &enrichOptions{givenOnly: true}
	require.NoError(t, opts.LoadEnrichment(t.Context(), dir, formatSPDX3, false))
	require.Nil(t, opts.loaded)
	nl := root()
	require.NoError(t, opts.Enrich(nl))
	require.Empty(t, nl.GetNodes()[0].GetUrlHome())

	// One given is, with the variables of the repository the command
	// runs in, also from a directory below its top. The codebases of the
	// output are not below that directory.
	given := filepath.Join(t.TempDir(), "given.yaml")
	require.NoError(t, os.WriteFile(given, []byte(repositoryEnrichment), 0o600))
	opts = &enrichOptions{givenOnly: true, ConfigPath: given}
	require.NoError(t, opts.LoadEnrichment(t.Context(), filepath.Join(dir, "apps"), formatSPDX3, false))
	require.Empty(t, opts.target.Path)
	nl = root()
	require.NoError(t, opts.Enrich(nl))
	require.Equal(t, "https://github.com/example/widgets/releases/tag/v1.2.3", nl.GetNodes()[0].GetUrlDownload())
	require.Equal(t, "npm:apps/dashboard of example/widgets", nl.GetNodes()[0].GetSummary())

	// The organization's is only the one given: the owner's is not
	// looked for, which would need the network.
	org := filepath.Join(t.TempDir(), "org.yaml")
	require.NoError(t, os.WriteFile(org, []byte(organizationEnrichment), 0o600))
	opts = &enrichOptions{givenOnly: true, OrgConfigPath: org}
	require.NoError(t, opts.LoadEnrichment(t.Context(), dir, formatSPDX3, false))
	nl = root()
	require.NoError(t, opts.Enrich(nl))
	require.Equal(t, "Example Inc", nl.GetNodes()[0].GetSuppliers()[0].GetName())
	require.Empty(t, nl.GetNodes()[0].GetUrlHome())

	// Outside a repository there are no repository variables.
	opts = &enrichOptions{givenOnly: true, ConfigPath: given}
	require.NoError(t, opts.LoadEnrichment(t.Context(), t.TempDir(), formatSPDX3, false))
	nl = root()
	require.NoError(t, opts.Enrich(nl))
	require.Equal(t, "https://example.com", nl.GetNodes()[0].GetUrlHome())
	require.Empty(t, nl.GetNodes()[0].GetUrlDownload())

	// One given has to be there.
	opts = &enrichOptions{givenOnly: true, ConfigPath: filepath.Join(dir, "nope.yaml")}
	require.ErrorIs(t, opts.LoadEnrichment(t.Context(), dir, formatSPDX3, false), enrich.ErrNotFound)
}

// The commands with no repository have the flags that name a
// configuration, and not the ones that turn it off.
func TestEnrichmentFlags(t *testing.T) {
	t.Parallel()
	root := &cobra.Command{Use: "unpack"}
	addExtract(root)
	addImage(root)
	addArtifact(root)
	addSBOM(root)
	for _, sub := range root.Commands() {
		flags := sub.PersistentFlags()
		require.NotNil(t, flags.Lookup(flagConfig), sub.Name())
		require.NotNil(t, flags.Lookup(flagOrgConfig), sub.Name())
		require.Equal(t, sub.Name() == "extract", flags.Lookup(flagNoConfig) != nil, sub.Name())
		require.Equal(t, sub.Name() == "extract", flags.Lookup(flagNoOrgConfig) != nil, sub.Name())
	}
	require.Len(t, root.Commands(), 4)
}
