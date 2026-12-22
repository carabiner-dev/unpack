// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/carabiner-dev/command/output"
	"github.com/carabiner-dev/protograph"
	"github.com/policylabs/signer"
	"github.com/spf13/cobra"

	api "github.com/carabiner-dev/unpack/api/v1"
	"github.com/carabiner-dev/unpack/image"
)

// imageOptions assembles the reusable option sets shared with extract plus
// the image-specific bits.
type imageOptions struct {
	formatOptions
	filesOptions
	artifactOptions
	stitchOptions
	extRefOptions
	entityOptions
	enrichOptions
	Output output.Options

	// Reference is the OCI reference of the image to unpack, taken from
	// the positional argument.
	Reference string

	// Networking is the network access level for the artifact decomposers.
	Networking string
}

// Validate checks the options of all the embedded sets.
func (io_ *imageOptions) Validate() error {
	errs := []error{}
	if io_.Reference == "" {
		errs = append(errs, errors.New("no image reference specified"))
	}
	errs = append(errs,
		validateNetworking(io_.Networking),
		io_.formatOptions.Validate(),
		io_.filesOptions.Validate(),
		io_.artifactOptions.Validate(),
		io_.stitchOptions.Validate(),
		io_.ValidateFor(io_.Format),
		io_.ValidateEntitiesFor(io_.Format),
		io_.ValidateEnrichmentFor(io_.Format),
		io_.Output.Validate(),
	)
	return errors.Join(errs...)
}

// AddFlags adds the flags of all the embedded option sets to the command.
func (io_ *imageOptions) AddFlags(cmd *cobra.Command) {
	io_.formatOptions.AddFlags(cmd)
	io_.filesOptions.AddFlags(cmd)
	io_.artifactOptions.AddFlags(cmd)
	io_.stitchOptions.AddFlags(cmd)
	io_.extRefOptions.AddFlags(cmd)
	io_.entityOptions.AddFlags(cmd)
	io_.AddGivenFlags(cmd)
	io_.Output.AddFlags(cmd)
	cmd.PersistentFlags().StringVar(
		&io_.Networking, "networking", networkEssential,
		"network access level for artifact decomposers: essential (default), full, or disabled",
	)
}

func addImage(parent *cobra.Command) {
	opts := &imageOptions{}

	imageCmd := &cobra.Command{
		Short: "extract the dependency tree of a container image",
		Long: fmt.Sprintf(`%s image: container image dependency extractor

Unpack image takes the OCI reference of a container image, downloads it,
squashes its layers into the filesystem a running container would see, and
extracts the operating system packages installed in it (apk, dpkg and rpm
databases, including distroless images). It also scans the filesystem for
artifacts that carry their own dependency data, such as Go executables, and
adds each one with the packages built into it. The scan leaves out the
files the package manager installed, which belong to the installed packages,
and looks at everything else, wherever it is. In an image whose package
manager does not have the file list of every package, or that has none, it
also leaves out the distribution's own directories (/usr/bin, /usr/lib,
/etc, ...) and looks where applications are installed: /app, /opt, /usr/local,
/home, the root. A program the scan comes across that it cannot read
anything from (one written in C, say) is added as a file with its hashes,
so that software no package accounts for is at least listed. Use
--no-artifacts to skip the scan, --skip-artifact to
leave out one kind of artifact, --skip-path to leave out more paths,
--no-unclaimed to leave out the programs it cannot read, and
--scan-system-dirs to scan everything.

For a single-arch image the result is the image at the top with its packages
and artifacts as descendants. For a multi-arch image, the index sits at the
top with one node per platform image, each carrying its own contents.

By default, dependencies are displayed as an ASCII tree in the terminal but
the data can be exported as an SPDX or CycloneDX SBOM, wrapped in an in-toto
attestation, or signed into a sigstore bundle.

Usage patterns:
  %[1]s image alpine:3.21                  Show the package tree of an image
  %[1]s image -f spdx alpine:3.21          Output an SPDX SBOM
  %[1]s image --files -f spdx alpine:3.21  Include the package file lists
  %[1]s image --no-artifacts ko.local/app  Skip the scan for Go binaries
  %[1]s image --attest alpine:3.21         Wrap the SBOM in an attestation
  %[1]s image --sign -o a.json alpine:3.21 Sign it into a sigstore bundle

`, appname),
		Use:               "image [flags] REFERENCE",
		SilenceUsage:      false,
		PersistentPreRunE: initLogging,
		Args:              cobra.ExactArgs(1),
		PreRunE: func(cmd *cobra.Command, args []string) error {
			opts.Reference = args[0]
			opts.DefaultToSPDX(cmd)
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := opts.Validate(); err != nil {
				return err
			}
			if _, isSbom := opts.ProtobomFormat(); isSbom {
				if err := opts.LoadEnrichment(cmd.Context(), ".", opts.Format, opts.Networking == networkDisabled); err != nil {
					return err
				}
			}

			unpacker := image.NewUnpacker()
			unpacker.Options.IncludeFiles = opts.Files
			unpacker.Options.SkipArtifacts = opts.NoArtifacts
			unpacker.Options.ArtifactDecomposers = opts.Decomposers()
			unpacker.Options.ArtifactSkip = opts.SkipPaths
			unpacker.Options.ScanSystemDirs = opts.ScanSystemDirs
			unpacker.Options.SkipUnclaimed = opts.NoUnclaimed
			unpacker.Options.Networking = networkLevel(opts.Networking)

			extractions, err := unpacker.Extractions(cmd.Context(), &image.Reference{Ref: opts.Reference})
			if err != nil {
				return fmt.Errorf("extracting image: %w", err)
			}
			lists := api.NodeLists(extractions)
			if len(lists) == 0 || lists[0] == nil {
				return errors.New("no dependency data found in image")
			}
			nodelist := lists[0]
			if err := opts.Stitch(nodelist); err != nil {
				return fmt.Errorf("stitching supplemental SBOMs: %w", err)
			}
			opts.ReportUnused()
			// The configured values first, so what the command line
			// gives stands over them.
			if err := opts.Enrich(nodelist); err != nil {
				return err
			}
			opts.Apply(nodelist)
			opts.ApplySupplier(nodelist)

			format, isSbom := opts.ProtobomFormat()
			if !isSbom {
				pg := protograph.New()
				return pg.GraphNodeList(nodelist)
			}

			w, err := opts.Output.GetWriter()
			if err != nil {
				return err
			}
			wr := asWriteCloser(w)
			defer wr.Close() //nolint:errcheck // best-effort close; render errors surface below

			document, err := opts.DocumentOptions(opts.DocumentAuthors(), api.MergedContexts(extractions))
			if err != nil {
				return err
			}
			switch {
			case opts.Sign:
				err = nodeListToSignedAttestation(signer.NewSigner(), wr, format, nodelist, nil, document...)
			case opts.Attest:
				err = nodeListToAttestation(wr, format, nodelist, nil, document...)
			default:
				err = nodeListToSbom(wr, format, nodelist, document...)
			}
			if err != nil {
				return fmt.Errorf("rendering SBOM: %w", err)
			}
			return nil
		},
	}

	opts.AddFlags(imageCmd)
	parent.AddCommand(imageCmd)
}

// asWriteCloser adapts a writer to the WriteCloser the renderers expect,
// without closing writers we don't own (stdout).
func asWriteCloser(w io.Writer) io.WriteCloser {
	if w == io.Writer(os.Stdout) {
		return nopWriteCloser{w}
	}
	if wc, ok := w.(io.WriteCloser); ok {
		return wc
	}
	return nopWriteCloser{w}
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }
