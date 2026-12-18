# hadd release process

Releases are small, regular and mostly automatic, with a human approving each one by
merging a release pull request.

## When a release happens

Two counters run since the previous release, and each has its own tracker issue:

* **3 major changes** make a **major release**: the minor number goes up, for example
  `0.22.0` to `0.23.0`. This is counted in the issue `Release tracker: major`.
* **5 minor changes or bug fixes** make a **minor release**: the patch number goes up, for
  example `0.22.0` to `0.22.1`. This is counted in the issue `Release tracker: minor`.

If both thresholds are met, the major release is made. A release always ships everything on
`main` at that moment, because individual changes cannot be picked out, so a minor release
can contain one or two major changes that had not yet reached 3. They are listed under
"Major changes" in the changelog. Every release resets both counters.

Each tracker counts only its own kind: `Release tracker: major` counts only major changes and
`Release tracker: minor` counts only minor changes and bug fixes. A change is in exactly one class, so a
major change never adds to the minor count, and a minor change never adds to the major count.

Pull requests are classified by reading what they actually change, not what they say about
themselves:

| Class | What counts |
|---|---|
| **Major** | A user-visible capability that works end to end on `main`: a new target type that can be created and used, a new auth method, a new CLI command, a security control that is now enforced end to end, a previously rejected setting that is now supported, or the pull request that wires up and enables a feature built in earlier pieces. |
| **Minor** | A user-visible improvement, a bug fix, a hardening change that alters behaviour, a new option or flag, an API addition, performance work, or documentation for behaviour that already shipped. |
| **Not counted** | Design RFCs and documentation about features that have not shipped, internal groundwork that nothing calls yet, CI, test-only and refactoring changes, and release pull requests. |

Groundwork that is not wired up does not count until the pull request that enables it merges.

## Version numbers

Semantic versioning, while the project is below 1.0:

| Release | Trigger | Example |
|---|---|---|
| Major release | 3 major changes | `0.22.0` to `0.23.0` |
| Minor release | 5 minor changes or bug fixes (and fewer than 3 major) | `0.22.0` to `0.22.1` |

The next version is computed from the highest of the latest `v*` release tag,
`version/VERSION` and the newest released section in `CHANGELOG.md`.

## How it works

1. The **release manager routine** reads the pull requests merged since the last release,
   classifies them and keeps the two tracker issues up to date: `Release tracker: major`
   (count out of 3, version it would produce) and `Release tracker: minor` (count out of 5,
   version it would produce).
2. When a threshold is met (the major one first) it opens a pull request `Release vX.Y.Z` from the branch
   `claude/release-vX.Y.Z`. That pull request only changes:
   * `version/VERSION` to `X.Y.Z`, and
   * `CHANGELOG.md`: the `Unreleased (hadd)` section becomes
     `## X.Y.Z (YYYY/MM/DD)`, grouped into major and minor changes, and a fresh empty
     `Unreleased` section is added above it.

   Only one release pull request is open at a time. If a minor release pull request is
   open and the major threshold is then reached, the routine changes that pull request in
   place to the major version instead of opening a second one.
3. The normal code and security reviews and CI run on that pull request.
4. **A human merges it.** That merge is the approval to publish.
5. The `release` workflow (`.github/workflows/release.yml`) runs because `version/VERSION`
   changed on `main`. It checks that the version is valid, that the changelog has a section
   for it and that the release does not exist yet, builds binaries for
   linux/amd64, linux/arm64, darwin/amd64, darwin/arm64 and windows/amd64, writes
   `SHA256SUMS`, and creates the GitHub release and tag `vX.Y.Z` with the changelog section
   as the release notes.

## Manual runs

`release` can be started by hand from the Actions tab. With `dry_run` (the default for manual
runs) it builds and packages everything but does not create a release, which is the safe way
to check the pipeline.

## Changing the rules

The thresholds (3 major, 5 minor), the version bumps and the classification above are
enforced by the release manager routine's prompt. Change them there and update this
document. If the two disagree, the routine's prompt is what runs.
