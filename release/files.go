// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// MaxFileSize is the most a file read from a repository may measure, in
// bytes. The forges' APIs hand a file over whole, inside a JSON document:
// they are for reading a configuration, not for downloading.
const MaxFileSize = 1 << 20

// ErrFileNotFound is the error of reading a file that a forge does not
// have: the repository has no such file at the revision, has no such
// revision or does not exist. A forge answers the same for a repository
// that does not exist and for one the caller may not read, so a private
// repository read without a token is not found either.
var ErrFileNotFound = errors.New("file not found in the repository")

// ErrFileTooLarge is the error of reading a file over MaxFileSize.
var ErrFileTooLarge = fmt.Errorf("file is larger than %d bytes", MaxFileSize)

// FileReader is a Backend that also reads files from the repositories of
// its forge, through the forge's API: one request for one file, with the
// credentials the backend reads releases with, and no clone.
type FileReader interface {
	// ReadFile returns the contents of the file at a path of the
	// repository the reference names, at a revision (a tag, a branch or a
	// commit), or at the head of its default branch when the revision is
	// empty. The tag of the reference is not looked at. A file that is not
	// there is ErrFileNotFound.
	ReadFile(ctx context.Context, ref *Reference, revision, filePath string) ([]byte, error)
}

// ReadFile reads a file of a repository through the backend registered for
// the forge of the reference (see FileReader).
func (d *Decomposer) ReadFile(ctx context.Context, ref *Reference, revision, filePath string) ([]byte, error) {
	if ref == nil {
		return nil, errors.New("no repository to read the file from")
	}
	backend, ok := d.backends[ref.Forge]
	if !ok {
		return nil, fmt.Errorf("no backend registered for forge %q", ref.Forge)
	}
	reader, ok := backend.(FileReader)
	if !ok {
		return nil, fmt.Errorf("the backend of forge %q does not read files", ref.Forge)
	}
	if strings.Trim(filePath, "/") == "" {
		return nil, errors.New("no path of a file to read")
	}
	return reader.ReadFile(ctx, ref, revision, filePath)
}

// ReadFile reads a file of a repository with the builtin backends (see
// FileReader).
func ReadFile(ctx context.Context, ref *Reference, revision, filePath string) ([]byte, error) {
	return NewDecomposer().ReadFile(ctx, ref, revision, filePath)
}

// forgeFile models a file as the contents APIs of GitHub and GitLab return
// one: its data encoded in the JSON document.
type forgeFile struct {
	Type     string `json:"type"`
	Encoding string `json:"encoding"`
	Content  string `json:"content"`
	Size     int    `json:"size"`
}

// data returns the contents of the file.
func (f *forgeFile) data() ([]byte, error) {
	if f.Size > MaxFileSize {
		return nil, ErrFileTooLarge
	}
	// GitHub answers "file" for a file and something else for a
	// submodule or a link; GitLab states no type.
	if f.Type != "" && f.Type != "file" {
		return nil, fmt.Errorf("not a file but a %s", f.Type)
	}
	if f.Encoding != "base64" {
		return nil, fmt.Errorf("unexpected encoding %q of the file contents", f.Encoding)
	}
	// GitHub breaks the encoded data in lines.
	data, err := base64.StdEncoding.DecodeString(strings.NewReplacer("\n", "", "\r", "").Replace(f.Content))
	if err != nil {
		return nil, fmt.Errorf("decoding the file contents: %w", err)
	}
	if len(data) > MaxFileSize {
		return nil, ErrFileTooLarge
	}
	return data, nil
}

// escapePath escapes each segment of a path in a repository, keeping the
// slashes between them.
func escapePath(filePath string) string {
	segments := strings.Split(strings.Trim(filePath, "/"), "/")
	for i, segment := range segments {
		segments[i] = url.PathEscape(segment)
	}
	return strings.Join(segments, "/")
}

var _ FileReader = (*GitHubBackend)(nil)

// ReadFile reads a file of a repository through the contents API of GitHub.
func (b *GitHubBackend) ReadFile(ctx context.Context, ref *Reference, revision, filePath string) ([]byte, error) {
	client, err := b.apiClient(ref)
	if err != nil {
		return nil, err
	}
	file := &forgeFile{}
	if err := ghAPIGet(ctx, client, ghContentsPath(ref.Repo, revision, filePath), file); err != nil {
		if errors.Is(err, errGitHubNotFound) {
			return nil, fmt.Errorf("%w: %s in %s", ErrFileNotFound, filePath, ref.RepoURL())
		}
		return nil, fmt.Errorf("reading %s from %s: %w", filePath, ref.RepoURL(), err)
	}
	data, err := file.data()
	if err != nil {
		return nil, fmt.Errorf("reading %s from %s: %w", filePath, ref.RepoURL(), err)
	}
	return data, nil
}

// ghContentsPath returns the API path of a file of a repository at a
// revision, or at its default branch when the revision is empty.
func ghContentsPath(repo, revision, filePath string) string {
	apiPath := fmt.Sprintf("repos/%s/contents/%s", repo, escapePath(filePath))
	if revision != "" {
		apiPath += "?ref=" + url.QueryEscape(revision)
	}
	return apiPath
}

var _ FileReader = (*GitLabBackend)(nil)

// ReadFile reads a file of a project through the repository files API of
// GitLab.
func (b *GitLabBackend) ReadFile(ctx context.Context, ref *Reference, revision, filePath string) ([]byte, error) {
	file := &forgeFile{}
	if err := b.apiGet(ctx, ref.Host, glFilePath(ref.Repo, revision, filePath), file); err != nil {
		var status *glStatusError
		if errors.As(err, &status) && status.notFound() {
			return nil, fmt.Errorf("%w: %s in %s", ErrFileNotFound, filePath, ref.RepoURL())
		}
		return nil, fmt.Errorf("reading %s from %s: %w", filePath, ref.RepoURL(), err)
	}
	data, err := file.data()
	if err != nil {
		return nil, fmt.Errorf("reading %s from %s: %w", filePath, ref.RepoURL(), err)
	}
	return data, nil
}

// glFilePath returns the API path of a file of a project at a revision, or
// at the head of its default branch when the revision is empty. The API
// takes the whole path of the file as one escaped segment.
func glFilePath(repo, revision, filePath string) string {
	if revision == "" {
		revision = "HEAD"
	}
	return fmt.Sprintf("projects/%s/repository/files/%s?ref=%s",
		url.PathEscape(repo), url.PathEscape(strings.Trim(filePath, "/")), url.QueryEscape(revision))
}
