<!--
Fill in the sections below. Delete any that genuinely don't apply, but
default to filling them in rather than deleting them.
-->

## What this changes

<!-- One or two sentences. What does a user get, or what breaks less? -->

## Why

<!-- The problem behind the change. Link an issue if there is one (Fixes #N). -->

## Upstream compatibility

<!--
Ground rule from CONTRIBUTING.md: this installer must not drift from the
official Xen Orchestra installation docs
(https://docs.xen-orchestra.com/install-from-sources). If this PR changes
install, build, or configuration behavior, cite the relevant upstream docs
here. If it deviates from upstream, say so explicitly and why.
-->

## Checklist

Tick only what you actually did. An optimistic tick is a false claim about
the state of the repository; leave the rest unticked with a note saying why.

- [ ] This PR targets the `dev` branch, not `main`
- [ ] ShellCheck and `shfmt -d` pass on every script (see `CONTRIBUTING.md`)
- [ ] `bash -n install-xen-orchestra.sh` passes
- [ ] `bats tests/unit/` passes
- [ ] A test covers the fix (bug fixes)
- [ ] Ran an integration image, if this touches install/build behavior
- [ ] Added a `CHANGELOG.md` entry under `[Unreleased]`, if this is a
      user-facing change (see `CHANGELOG.md`'s own guidance on what counts)
- [ ] Updated any docs this change makes wrong (README, `docs/`, in-script
      help text, plugin READMEs)

## Testing

<!-- What you actually ran, and what you did not. If a path was only reasoned
     about rather than exercised, say so here. -->
