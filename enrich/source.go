// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package enrich

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/carabiner-dev/vcslocator"
	"github.com/go-git/go-git/v5/plumbing/transport"
)

const (
	// maxConfigSize is the most a configuration may measure, in bytes.
	maxConfigSize = 1 << 20

	// maxCloneSize is the most, in bytes of git objects, that is fetched
	// from a repository to read a configuration in it.
	maxCloneSize = 64 << 20

	// fetchTimeout bounds the reading of a configuration over the network.
	fetchTimeout = 30 * time.Second

	locatorPrefix     = "git+"
	fileLocatorPrefix = "git+file://"
)

// ErrNotFound is the error of reading a configuration that is not there: a
// file that does not exist, a URL answering 404, a path a repository does
// not have.
var ErrNotFound = errors.New("enrichment configuration not found")

// ErrTooLarge is the error of reading a configuration over a megabyte.
var ErrTooLarge = fmt.Errorf("enrichment configuration is larger than %d bytes", maxConfigSize)

// Read returns the data of the configuration at a location, which is one
// of:
//
//   - a VCS locator, when it starts with "git+": a file in a repository,
//     at a revision or at its default branch
//     ("git+https://github.com/org/repo@v1#path/unpack.yaml");
//   - a URL, when it starts with "http://" or "https://";
//   - the path of a local file, otherwise.
//
// A location that holds no configuration is ErrNotFound.
func Read(ctx context.Context, location string) ([]byte, error) {
	switch {
	case location == "":
		return nil, errors.New("no location to read the enrichment configuration from")
	case strings.HasPrefix(location, locatorPrefix):
		return readLocator(ctx, location)
	case isURL(location):
		return readURL(ctx, location)
	default:
		return readFile(location)
	}
}

// isURL says if a location is a web address.
func isURL(location string) bool {
	return strings.HasPrefix(location, "https://") || strings.HasPrefix(location, "http://")
}

// isRemote says if reading a location takes the network.
func isRemote(location string) bool {
	return isURL(location) || (strings.HasPrefix(location, locatorPrefix) && !strings.HasPrefix(location, fileLocatorPrefix))
}

func readFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, path)
		}
		return nil, fmt.Errorf("reading enrichment configuration: %w", err)
	}
	defer f.Close() //nolint:errcheck // read only

	data, err := readLimited(f)
	if err != nil {
		return nil, fmt.Errorf("reading enrichment configuration %s: %w", path, err)
	}
	return data, nil
}

func readURL(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("reading enrichment configuration %s: %w", url, err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching enrichment configuration: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // read only

	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, fmt.Errorf("%w: %s", ErrNotFound, url)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("fetching enrichment configuration %s: %s", url, resp.Status)
	}
	data, err := readLimited(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("fetching enrichment configuration %s: %w", url, err)
	}
	return data, nil
}

func readLocator(ctx context.Context, locator string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()

	var data bytes.Buffer
	err := vcslocator.CopyFile(
		locator, &limitedWriter{w: &data, left: maxConfigSize},
		vcslocator.WithContext(ctx), vcslocator.WithMaxSize(maxCloneSize),
	)
	switch {
	case err == nil:
		return data.Bytes(), nil
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("%w: %s", ErrNotFound, locator)
	default:
		return nil, fmt.Errorf("fetching enrichment configuration %s: %w", locator, err)
	}
}

// noRepository says if an error of reading a locator is of a repository
// that is not there. A forge answers the same for one that does not exist
// and for one the caller may not read, asking for credentials in both
// cases: they cannot be told apart.
func noRepository(err error) bool {
	return errors.Is(err, transport.ErrRepositoryNotFound) ||
		errors.Is(err, transport.ErrAuthenticationRequired) ||
		errors.Is(err, transport.ErrAuthorizationFailed)
}

// readLimited reads all of r, which is ErrTooLarge past the limit.
func readLimited(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxConfigSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxConfigSize {
		return nil, ErrTooLarge
	}
	return data, nil
}

// limitedWriter writes up to a number of bytes, and fails with ErrTooLarge
// past them.
type limitedWriter struct {
	w    io.Writer
	left int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if len(p) > l.left {
		return 0, ErrTooLarge
	}
	l.left -= len(p)
	return l.w.Write(p)
}
