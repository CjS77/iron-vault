#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Checks that the landing page and the README name the current release, so a version bump cannot leave a stale
# download link behind.
#
# Usage: scripts/check-site-version.sh
#
# The version is the workspace version in Cargo.toml. On the landing page every `vX.Y.Z[-pre]` and every versioned .deb
# file name must be the current one. Every release download link in site/index.html and README.md must be the current
# .deb, and each file must have at least one. The links are pinned rather than GitHub's /releases/latest/download/,
# because that skips pre-releases and the asset name carries the version anyway. The asset name is the package version
# (scripts/build-deb.sh) as GitHub stores it: the `~` that replaces the first `-` becomes a `.`
# (0.7.0-alpha => iron-vault_0.7.0.alpha-1_amd64.deb).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
site="$root/site/index.html"
readme="$root/README.md"

# The first `version = "…"` after [workspace.package].
version=$(sed -n '/^\[workspace\.package\]/,/^\[/{s/^version = "\(.*\)"$/\1/p}' "$root/Cargo.toml" | head -n1)
[ -n "$version" ] || { echo "error: no version under [workspace.package] in Cargo.toml" >&2; exit 1; }
deb_file="iron-vault_${version/-/.}-1_amd64.deb"
deb_url="https://github.com/CjS77/iron-vault/releases/download/v$version/$deb_file"

status=0
stale() { echo "error: $1 names $2; expected $3" >&2; status=1; }

check_links() { # file
    local links
    links=$(grep -oE 'https://github\.com/CjS77/iron-vault/releases/download/[^")> ]+' "$1" || true)
    [ -n "$links" ] || { echo "error: $1 has no release download link" >&2; status=1; return; }
    while read -r link; do [ "$link" = "$deb_url" ] || stale "$1" "$link" "$deb_url"; done <<< "$links"
}

check_versions() { # file
    local tags
    tags=$(grep -oE '\bv[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]*[0-9A-Za-z])?' "$1" || true)
    while read -r tag; do [ -z "$tag" ] || [ "$tag" = "v$version" ] || stale "$1" "$tag" "v$version"; done <<< "$tags"
    tags=$(grep -oE 'iron-vault_[0-9][^/"<> ]*_amd64\.deb' "$1" || true)
    while read -r tag; do [ -z "$tag" ] || [ "$tag" = "$deb_file" ] || stale "$1" "$tag" "$deb_file"; done <<< "$tags"
}

check_links "$site"
check_links "$readme"
check_versions "$site"

[ "$status" -eq 0 ] && echo "site and README name v$version"
exit "$status"
