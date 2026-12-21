#!/usr/bin/env bash
# Creates the GitHub release fork-v<FORK_VERSION> at $SHA unless it exists.
# Called by .github/workflows/fork-release.yml; needs GH_TOKEN, REPO and SHA.
set -euo pipefail

: "${REPO:?}" "${SHA:?}"

version_file="${FORK_VERSION_FILE:-strix/fork_version.py}"
version="$(sed -nE 's/^FORK_VERSION = "([0-9]+\.[0-9]+\.[0-9]+)"\r?$/\1/p' "${version_file}")"
if [[ -z "${version}" ]]; then
  echo "::error::no FORK_VERSION line found in ${version_file}"
  exit 1
fi
tag="fork-v${version}"

if gh release view "${tag}" --repo "${REPO}" >/dev/null 2>&1; then
  echo "${tag} already released, nothing to do"
  exit 0
fi

previous="$(gh release list --repo "${REPO}" --limit 1000 --exclude-drafts --json tagName \
  --jq '.[].tagName | select(startswith("fork-v"))' | sort -V | tail -n1)"

if [[ -n "${previous}" ]]; then
  newest="$(printf '%s\n%s\n' "${previous#fork-v}" "${version}" | sort -V | tail -n1)"
  if [[ "${newest}" != "${version}" ]]; then
    echo "::error::${tag} is older than the latest release ${previous}"
    exit 1
  fi
  gh release create "${tag}" --repo "${REPO}" --target "${SHA}" \
    --title "amberowl ${version}" --generate-notes --notes-start-tag "${previous}" --latest
else
  gh release create "${tag}" --repo "${REPO}" --target "${SHA}" \
    --title "amberowl ${version}" --latest \
    --notes "First tagged release of amberowl, a fork of Strix. Earlier changes are listed in the repository's merged pull requests."
fi
echo "released ${tag} at ${SHA}"
