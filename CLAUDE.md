# CLAUDE.md

Guidance for Claude Code working in this repository.

## What this is

Boundary Unlimited is a community-maintained fork of Boundary CE, the open-source edition of Boundary.
Most of the code is upstream Boundary code under BUSL-1.1 or MPL-2.0. Code
written for this fork is MIT. Read `NOTICE.md` before you add or edit a file
header. It lists which packages are fork code.

## Build, test and lint

- Tests need PostgreSQL. Start the test database with `make test-database-up`,
  or point the suite at a database with `TEST_DB_HOST` and `TEST_DB_PORT`.
- Run one package: `go test -run TestName ./internal/pkg/...`.
- Run the whole suite: `make test` (needs the database).
- Format: `make fmt` (`gofumpt` and `buf format`).
- Lint: `make lint`, or `make lint-diff` to lint only changes against `main`.
- Regenerate code with `make api`, `make cli`, `make proto` or `make gen`. Run
  `make tools` first on a new machine.

## Rules for every change

- **Headers.** A file written from scratch for this fork starts with
  `// Copyright Boundary Unlimited contributors 2026` and
  `// SPDX-License-Identifier: MIT`. A file copied or adapted from upstream keeps
  its original header unchanged. Never add `BUSL-1.1` or `Copyright IBM Corp.`
  to a file you wrote.
- **Generated files.** Never edit `*.pb.go`, `*.gen.go` or the generated
  swagger by hand. Change the source (`.proto`, `api/` or `cli` input) and run
  the make target.
- **Migrations.** Add a new numbered directory under
  `internal/db/schema/migrations/oss/postgres`, with the next free number. Never
  edit a migration that has merged. Add the matching sqltest.
- **Changelog.** Add an entry under `## Unreleased (Boundary Unlimited)` in
  `CHANGELOG.md`, appended after the existing entries.
- **Errors.** Use `internal/errors` with an `op` string and an error code.
  Never return key material, tokens, command text or other secret values in an
  error, a log line or an audit event.
- **Fail closed.** If a required input is missing or invalid, refuse the
  request. Do not fall back to a weaker behaviour.
- **Enforcement first.** Do not let an API, CLI, database or config accept a
  setting that nothing enforces yet. A setting that does nothing gives false
  assurance. Land the enforcing code first, or keep the new option rejected
  with a "not yet supported" error until the enforcing code merges.
- **Test fixtures.** Fake credentials are fine in `*_test.go`, `testdata`,
  `testing`, `test`, `tests`, `fixtures`, `sqltest` and `mocks`. They are not
  fine anywhere else.

## Git and pull requests

- Never push to `main`, never force-push and never rewrite history.
- Work on a branch named `claude/issue-<number>-<short-slug>`.
- Commit messages and pull request descriptions end with the attribution line
  the session asks for.
- Do not apply or remove these labels. They belong to the review routines:
  `claude-review-approved`, `claude-review-rejected`,
  `security-claude-approved`, `security-claude-rejected`, `ready-to-merge`.
- Do not merge pull requests.

## Where to look

- `CONTRIBUTING.md`: how to file issues and open pull requests.
- `NOTICE.md`: which code is MIT and which is upstream.
- `docs/rfc/`: design documents for features.
- `docs/release-process.md`: how releases are counted and published.
