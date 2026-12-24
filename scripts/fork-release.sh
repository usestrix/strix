#!/usr/bin/env bash
# Creates the GitHub release amberowl-v<VERSION> at $SHA unless it exists.
# Called by .github/workflows/fork-release.yml; needs GH_TOKEN, REPO and SHA.
set -euo pipefail

: "${REPO:?}" "${SHA:?}"

version_file="${VERSION_FILE:-strix/amberowl_version.py}"
version="$(sed -nE 's/^VERSION = "([0-9]+\.[0-9]+\.[0-9]+)"\r?$/\1/p' "${version_file}")"
if [[ -z "${version}" ]]; then
  echo "::error::no VERSION line found in ${version_file}"
  exit 1
fi
tag="amberowl-v${version}"

if gh release view "${tag}" --repo "${REPO}" >/dev/null 2>&1; then
  echo "${tag} already released, nothing to do"
  exit 0
fi

# Up to 1.49.0 the tags were fork-v*, so the versions are compared without the prefix.
previous="$(gh release list --repo "${REPO}" --limit 1000 --exclude-drafts --json tagName \
  --jq '.[].tagName | select(test("^(fork|amberowl)-v"))' | sort -t- -k2V | tail -n1)"

if [[ -n "${previous}" ]]; then
  newest="$(printf '%s\n%s\n' "${previous#*-v}" "${version}" | sort -V | tail -n1)"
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
