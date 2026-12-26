// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/policylabs/attestation"
	"github.com/policylabs/collector"
	"github.com/policylabs/collector/envelope"
	"github.com/policylabs/signer"
	"github.com/protobom/protobom/pkg/formats"
	"github.com/protobom/protobom/pkg/sbom"
)

// render writes a node list as the format options ask: an SBOM, an
// attestation of it or, signed, a sigstore bundle. With --push, what was
// written is also stored in each repository named.
//
// The signer is the one to sign with; nil makes one when signing.
func (fo *formatOptions) render(
	ctx context.Context, s *signer.Signer, wr io.WriteCloser, format formats.Format,
	nl *sbom.NodeList, source *attestedSource, document ...documentOption,
) error {
	out := wr
	var kept *bcloser
	if len(fo.Push) > 0 {
		kept = &bcloser{}
		out = kept
	}

	var err error
	switch {
	case fo.Sign:
		if s == nil {
			s = signer.NewSigner()
		}
		err = nodeListToSignedAttestation(s, out, format, nl, source, document...)
	case fo.Attest:
		err = nodeListToAttestation(out, format, nl, source, document...)
	default:
		err = nodeListToSbom(out, format, nl, document...)
	}
	if err != nil {
		return fmt.Errorf("rendering SBOM: %w", err)
	}
	if kept == nil {
		return nil
	}

	// The output is written as without --push, then pushed.
	if _, err := wr.Write(kept.Buffer.Bytes()); err != nil {
		return fmt.Errorf("writing output: %w", err)
	}
	return pushAttestation(ctx, fo.Push, kept.Buffer.Bytes())
}

// storerFromURI builds the repository a collector URI names (the type of
// the repository, a colon, where it is: oci:registry/repository,
// github:org/repo) and checks it is one that stores.
func storerFromURI(uri string) (attestation.Repository, error) {
	if err := collector.LoadDefaultRepositoryTypes(); err != nil {
		return nil, fmt.Errorf("loading repository types: %w", err)
	}
	moniker, _, has := strings.Cut(uri, ":")
	if !has || moniker == "" {
		return nil, fmt.Errorf("%q is not a repository: name it as type:location (oci:registry/repository, github:org/repo)", uri)
	}
	repo, err := collector.RepositoryFromString(uri)
	if err != nil {
		return nil, fmt.Errorf("opening repository %q: %w", uri, err)
	}
	if _, ok := repo.(attestation.Storer); !ok {
		return nil, fmt.Errorf("%s repositories cannot be written to", moniker)
	}
	return repo, nil
}

// pushAttestation stores an attestation, as it was written, in each of
// the repositories the collector URIs name. One that fails does not keep
// the others from getting it.
func pushAttestation(ctx context.Context, uris []string, data []byte) error {
	envs, err := envelope.Parsers.Parse(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("reading the attestation to push: %w", err)
	}
	if len(envs) == 0 {
		return errors.New("no attestation to push")
	}

	errs := []error{}
	for _, uri := range uris {
		repo, err := storerFromURI(uri)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		agent, err := collector.New(collector.WithRepository(repo))
		if err != nil {
			errs = append(errs, fmt.Errorf("creating collector agent: %w", err))
			continue
		}
		if err := agent.Store(ctx, envs); err != nil {
			errs = append(errs, fmt.Errorf("pushing to %s: %w", uri, err))
		}
	}
	return errors.Join(errs...)
}
