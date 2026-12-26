// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/policylabs/attestation"
	"github.com/policylabs/collector"
	"github.com/protobom/protobom/pkg/formats"
	"github.com/protobom/protobom/pkg/sbom"
	"github.com/stretchr/testify/require"

	"github.com/carabiner-dev/unpack/dependencies"
)

// testStore is a repository type that keeps what it is given, by the
// location its URI names.
type testStore struct {
	location string
	shelf    *testShelf
}

type testShelf struct {
	mu     sync.Mutex
	stored map[string][]attestation.Envelope
}

func (s *testStore) Store(_ context.Context, _ attestation.StoreOptions, envs []attestation.Envelope) error {
	if s.location == "broken" {
		return errors.New("the store is broken")
	}
	s.shelf.mu.Lock()
	defer s.shelf.mu.Unlock()
	s.shelf.stored[s.location] = append(s.shelf.stored[s.location], envs...)
	return nil
}

// registerTestStore registers the type "teststore" and returns its shelf.
func registerTestStore(t *testing.T) *testShelf {
	t.Helper()
	shelf := &testShelf{stored: map[string][]attestation.Envelope{}}
	collector.UnregisterCollectorType("teststore")
	require.NoError(t, collector.RegisterCollectorType("teststore", func(init string) (attestation.Repository, error) {
		return &testStore{location: init, shelf: shelf}, nil
	}))
	t.Cleanup(func() { collector.UnregisterCollectorType("teststore") })
	return shelf
}

func pushFixture() (*sbom.NodeList, *attestedSource) {
	const commit = "c12a9a40585525af57fcf4077ac29f41c99ca0c1"
	nl := sbom.NewNodeList()
	nl.AddRootNode(codebaseRoot("pkg:golang/example.com/widget@v1.0.0", "v1.0.0", commit, "golang:."))
	return nl, &attestedSource{Repository: dependencies.Repository{URL: "https://github.com/example/widget", Commit: commit}, Unified: true}
}

func TestFormatOptionsPush(t *testing.T) {
	t.Parallel()
	opts := formatOptions{Format: formatSPDX3, Push: []string{"oci:ghcr.io/example/app:v1"}}
	require.NoError(t, opts.Validate())
	require.True(t, opts.Attest, "what is pushed is an attestation")
	require.False(t, opts.Sign, "signing stays the caller's to ask for")

	opts = formatOptions{Format: formatSPDX3, Push: []string{"ghcr.io/example/app"}}
	require.ErrorContains(t, opts.Validate(), "is not a repository")

	opts = formatOptions{Format: formatSPDX3, Push: []string{"carrier-pigeon:coop"}}
	require.ErrorContains(t, opts.Validate(), "repository type unknown")

	opts = formatOptions{Format: formatSPDX3, Push: []string{"https://example.com/attestations.jsonl"}}
	require.ErrorContains(t, opts.Validate(), "cannot be written to")

	opts = formatOptions{Format: formatTree, Push: []string{"oci:ghcr.io/example/app:v1"}}
	require.Error(t, opts.Validate(), "a tree is nothing to push")
}

// What is rendered with --push is written as without it and stored in
// every repository named.
func TestRenderPushes(t *testing.T) {
	shelf := registerTestStore(t)
	nl, source := pushFixture()
	ctx := context.Background()

	plain := &bcloser{}
	require.NoError(t, (&formatOptions{Attest: true}).render(ctx, nil, plain, formats.SPDX23JSON, nl, source))
	require.Empty(t, shelf.stored, "nothing is pushed unless asked")

	out := &bcloser{}
	opts := &formatOptions{Attest: true, Push: []string{"teststore:one", "teststore:two"}}
	require.NoError(t, opts.render(ctx, nil, out, formats.SPDX23JSON, nl, source))
	require.NotEmpty(t, out.Buffer.Bytes(), "the output is still written")
	for _, location := range []string{"one", "two"} {
		require.Len(t, shelf.stored[location], 1, location)
		subjects := shelf.stored[location][0].GetStatement().GetSubjects()
		require.Len(t, subjects, 1)
		require.Equal(t, "c12a9a40585525af57fcf4077ac29f41c99ca0c1", subjects[0].GetDigest()["sha1"])
	}
}

// A repository that fails, cannot store or is of no known type is an
// error, and the others still get the attestation.
func TestRenderPushFailures(t *testing.T) {
	shelf := registerTestStore(t)
	nl, source := pushFixture()
	for uri, want := range map[string]string{
		"teststore:broken":                       "the store is broken",
		"carrier-pigeon:coop":                    "repository type unknown",
		"https://example.com/attestations.jsonl": "cannot be written to",
	} {
		opts := &formatOptions{Attest: true, Push: []string{uri, "teststore:kept"}}
		err := opts.render(context.Background(), nil, &bcloser{}, formats.SPDX23JSON, nl, source)
		require.ErrorContains(t, err, want, uri)
	}
	require.Len(t, shelf.stored["kept"], 3)
}
