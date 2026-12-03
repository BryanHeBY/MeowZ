#!/usr/bin/env bash
# Only tag the current main tip after full CI for that exact commit.
set -euo pipefail

sha=${1:?usage: tag-release.sh TESTED_SHA}
repo=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}
if [[ ! $sha =~ ^[0-9a-f]{40}$ ]]; then
  echo "Invalid tested commit: $sha" >&2
  exit 1
fi

git fetch --no-tags origin refs/heads/main:refs/remotes/origin/main
if [[ $sha != "$(git rev-parse refs/remotes/origin/main)" ]]; then
  echo "main has advanced since $sha; leaving tagging to its own Test run."
  exit 0
fi

version=$(git show "$sha:Cargo.toml" |
  sed -nE '/^\[workspace\.package\]/,/^\[/ s/^version[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p')
stable='(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)'
if [[ ! $version =~ ^$stable$ ]]; then
  echo "Invalid stable workspace version at $sha: $version" >&2
  exit 1
fi
tag="v$version"

tags=$(git ls-remote --refs --tags origin 'v*.*.*')
latest=$(awk -v pattern="^refs/tags/v$stable\$" '$2 ~ pattern { sub("^refs/tags/", "", $2); print $2 }' \
  <<<"$tags" | LC_ALL=C sort -V | tail -n1)
if [[ -n $latest && $(printf '%s\n%s\n' "$latest" "$tag" | LC_ALL=C sort -V | tail -n1) != "$tag" ]]; then
  echo "$tag is older than $latest; nothing to tag."
  exit 0
fi

tagger='41898282+github-actions[bot]@users.noreply.github.com'
subject="Automated release $tag"
existing=false
if [[ $tag == "$latest" ]]; then
  git fetch --no-tags origin "refs/tags/$tag:refs/tags/$tag"
  # Only resume a tag created by this workflow for this commit. Manual tags
  # already trigger Release on push, and a later commit can share a version.
  if [[ $(git rev-parse "refs/tags/$tag^{commit}") != "$sha" ||
        $(git for-each-ref --format='%(taggeremail) %(contents:subject)' "refs/tags/$tag") != "<$tagger> $subject" ]]; then
    echo "$tag already exists; nothing to tag."
    exit 0
  fi
  existing=true
fi

bash "$(dirname "$0")/find-successful-ci.sh" "$sha"
changelog=$(mktemp)
trap 'rm -f -- "$changelog"' EXIT
git show "$sha:CHANGELOG.md" >"$changelog"
bash "$(dirname "$0")/changelog-section.sh" "$version" "$changelog" >/dev/null

if [[ $existing == false ]]; then
  git -c user.name='github-actions[bot]' -c user.email="$tagger" tag -a "$tag" "$sha" -m "$subject"
  git push origin "refs/tags/$tag"
else
  # A rerun can recover when the tag was pushed but dispatch failed.
  runs=$(gh api --method GET "repos/$repo/actions/workflows/release.yml/runs" \
    -f head_sha="$sha" -F per_page=100)
  if jq -e --arg tag "$tag" 'any(.workflow_runs[]; .head_branch == $tag)' >/dev/null <<<"$runs"; then
    echo "Release already started for $tag."
    exit 0
  fi
fi

# GITHUB_TOKEN suppresses the normal tag push trigger. Dispatch explicitly
# on the tag so the Release and crates.io jobs still see refs/tags/vX.Y.Z.
gh workflow run release.yml --repo "$repo" --ref "$tag" -f "tag=$tag" -F publish_crates=true
