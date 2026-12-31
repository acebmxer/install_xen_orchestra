# Contributing

Thanks for helping improve the Xen Orchestra installation script!

## Ground rule: follow upstream documentation

This installer must not drift from the official Xen Orchestra
[installation documentation](https://docs.xen-orchestra.com/install-from-sources).
When you change install, build, or configuration behavior, cite the relevant
upstream docs in your pull request. Only deviate where upstream gives no
guidance — and say so explicitly.

## Development setup

The project is a single Bash script (`install-xen-orchestra.sh`) plus helper
files. To work on it you need:

- `bash`
- [ShellCheck](https://www.shellcheck.net/) 0.12.0 and
  [shfmt](https://github.com/mvdan/sh) 3.15.0, the versions CI uses
- [bats-core](https://github.com/bats-core/bats-core) for the unit tests
- `rsync` — used by `scripts/plugin-push.sh` / `scripts/plugin-pull.sh`
- `git-subtree` — used by the unit tests that exercise them, to build their
  fake xo-plugins remote
- Docker (optional) for the multi-distro integration tests

Don't have ShellCheck, shfmt or bats installed natively? Run them via Docker instead
of installing anything on the host:

```bash
docker run --rm -v "$PWD:/mnt:ro" -w /mnt mvdan/shfmt:v3.15.0 -f . \
  | xargs docker run --rm -v "$PWD:/mnt:ro" -w /mnt koalaman/shellcheck:v0.12.0

docker run --rm -v "$PWD:/mnt:ro" -w /mnt mvdan/shfmt:v3.15.0 -d .

docker run --rm -v "$PWD:/work" -w /work bats/bats:latest tests/unit/
```

## Before opening a pull request

Run the same checks CI runs:

1. **Lint** every script and test, and check their layout (`shfmt -w .` fixes it):
   ```bash
   shfmt -f . | xargs shellcheck
   shfmt -d .
   ```
2. **Syntax-check** the scripts:
   ```bash
   bash -n install-xen-orchestra.sh
   for f in scripts/*.sh; do bash -n "$f"; done
   ```
3. **Run the unit tests:**
   ```bash
   bats tests/unit/
   ```
4. **(Optional) Run an integration image**, e.g. Debian 12:
   ```bash
   docker build -f tests/integration/Dockerfile.debian12 -t xo-test-debian12 .
   docker run --rm xo-test-debian12
   ```

CI runs steps 1, 3, and 4 (across Debian 12, Ubuntu 24.04, and Rocky Linux 9)
on every push and pull request.

## Coding conventions

- Keep `set -euo pipefail` semantics intact. Declare and assign separately when
  a command substitution's exit status matters (avoids ShellCheck SC2155):
  ```bash
  local foo
  foo=$(some_command)
  ```
- Prefer the existing `log_info` / `log_success` / `log_warning` / `log_error`
  helpers over raw `echo`.
- Wrap privileged actions in the existing `run_cmd` helper so `--dry-run` keeps
  working.
- If you must suppress a ShellCheck finding, use a narrowly-scoped
  `# shellcheck disable=SCxxxx` with a comment explaining why. Genuinely global
  suppressions live in [.shellcheckrc](.shellcheckrc).

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`,
`fix:`, `refactor:`, `docs:`, `test:`, `chore:`, etc. Add notable user-facing
changes to [CHANGELOG.md](CHANGELOG.md) under the `[Unreleased]` heading.

## Opening a pull request

Pull requests go to the `dev` branch; `main` only receives `dev` when a
release is cut. Bug reports and feature requests use the
[issue templates](https://github.com/acebmxer/install_xen_orchestra/issues/new/choose),
and everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

GitHub pre-fills new PRs from
[.github/pull_request_template.md](.github/pull_request_template.md) —
fill it in rather than replacing it.

## Releases

Nobody makes a release or a tag by hand.

- **Stable.** Move `[Unreleased]` into a section with the new version and the date
  on `dev`, then merge `dev` into `main`. GitHub makes a **draft** release
  `v<version>` with that section as its notes. Read it and publish it; publishing
  creates the tag. Without a dated section for the version, or when it is already
  tagged, no draft is made.

[.github/RELEASE_TEMPLATE.md](.github/RELEASE_TEMPLATE.md) shows what to add to the
draft by hand: a headline for the main change, and what (if anything) upgrading
requires.
