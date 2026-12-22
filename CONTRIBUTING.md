# Contributing to unpack

Thank you for your interest in unpack. Everyone is welcome to contribute,
and that includes first-time contributors: if you are new to the project,
or to open source, say so in your issue and we will help you find your way.

A few rules keep the project manageable for its maintainers. Please read
them before you send a change.

## File an issue first

Before sending a pull request,
[open an issue](https://github.com/carabiner-dev/unpack/issues) describing
the bug or the change you have in mind, and reference it from the pull
request. An issue lets us agree on the problem and the approach before
anyone writes code, and saves you from working on something that cannot be
merged.

Trivial fixes, such as a typo, do not need an issue.

## Propose new drivers with a design issue

A driver (a decomposer) teaches unpack to read a new package ecosystem or
a new kind of artifact. It is a larger commitment than a fix: it has to be
tested, documented and maintained for as long as unpack supports it.

If you want to add one, open a design issue before writing it. Say which
ecosystem or artifact it covers, which files it reads, where it gets the
dependency data from and what it cannot know. Once the design is agreed
on, [the decomposer HOWTO](docs/decomposers/HOWTO.md) explains how to
write it.

## Keep your open pull requests to two or three

Reviewing takes time, and every pull request deserves a careful read.
Please do not keep more than two or three pull requests open at once: wait
for one to merge or close before opening another.

Small, focused pull requests are reviewed faster than large ones. Make
one logical change in each.

## Say how AI was involved

Every pull request must state the involvement of AI tools in it, as one of:

- **None**: no AI tool was used.
- **Assisted**: you wrote the change, with help from an AI tool, for
  example for completions, review or research.
- **Generated**: an AI tool wrote most of the change.

Add a line to the pull request description:

```
AI involvement: assisted
```

Whatever the answer, you are the author of what you send: you are expected
to have read it, to understand it, to have tested it and to be the one
answering the review.

## No AI trailers in commits

Do not add `Co-Authored-By` or similar trailers naming an AI tool to your
commits, nor "generated with" lines to commit messages or pull request
descriptions. The statement of AI involvement in the pull request is where
that information goes.

## Before you send it

Make sure the change builds, passes the tests and is clean under the
linter, which is what the pull request checks run:

```bash
go build ./...
go test ./...
golangci-lint run
```

Add tests for what you change, and update the documentation under `docs/`
and the README when the behavior a user sees changes.

## Security issues

Do not report a vulnerability in a public issue. See the
[security policy](https://github.com/carabiner-dev/.github/blob/main/SECURITY.md)
for how to report it privately.
