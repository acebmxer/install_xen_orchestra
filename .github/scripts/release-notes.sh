#!/usr/bin/env bash
# Prints one section of CHANGELOG.md as release notes.
#
#   release-notes.sh 1.2.3        the section "## [1.2.3]"
#   release-notes.sh Unreleased   what the next version has so far (for a beta)
#
# GitHub shows every line break in release notes, so the lines of a paragraph or
# list item are joined. Stops with an error when there is no such section or, for a
# version, nothing in it.
set -euo pipefail

name=${1:?usage: release-notes.sh <version|Unreleased> [changelog]}
file=${2:-CHANGELOG.md}

if ! awk -v want="## [$name]" 'index($0, want) == 1 { found = 1 } END { exit !found }' "$file"; then
    echo "No section [$name] in $file" >&2
    exit 1
fi

notes=$(awk -v want="## [$name]" '
  function flush() { if (held != "") print held; held = "" }
  index($0, want) == 1 { inside = 1; next }
  /^## / && !fence { inside = 0 }
  !inside { next }
  { sub(/\r$/, "") }
  # Code blocks stay as they are.
  /^[ \t]*(```|~~~)/ { flush(); print; fence = !fence; next }
  fence { print; next }
  # The addresses of links at the end of the file.
  /^\[[^]]+\]: / { next }
  /^[ \t]*$/ { flush(); print ""; next }
  # These always start a line of their own.
  /^#/ || /^[ \t]*\|/ || /^[ \t]*>/ || /^[ \t]*(---|\*\*\*)[ \t]*$/ { flush(); print; next }
  /^[ \t]*([-*+]|[0-9]+[.)])[ \t]/ { flush(); held = $0; next }
  held == "" { held = $0; next }
  { sub(/^[ \t]+/, ""); held = held " " $0 }
  END { flush() }
' "$file" | cat -s)

# $(...) dropped the empty lines at the end; this drops the ones at the start.
notes=$(printf '%s\n' "$notes" | sed '/./,$!d')
if [ -z "$notes" ] && [ "$name" != "Unreleased" ]; then
    echo "The section [$name] in $file is empty" >&2
    exit 1
fi

# A link to a file in the repo (docs/guide.md) leads nowhere from a release page.
if [ -n "${GITHUB_REPOSITORY:-}" ]; then
    files="https://github.com/$GITHUB_REPOSITORY/blob/${GITHUB_SHA:-main}"
    notes=$(printf '%s\n' "$notes" | sed -E "s|\]\((\./)?([A-Za-z0-9_.][^):]*)\)|](${files}/\2)|g")
fi
printf '%s\n' "$notes"
