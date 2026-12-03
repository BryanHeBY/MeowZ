#!/usr/bin/env bash
# Select immutable source and distinguish an artifact preview from publication.
set -euo pipefail

fail() {
  printf 'Release verification failed: %s\n' "$1" >&2
  exit 1
}

source_sha=$(git rev-parse HEAD)
tag=${RELEASE_TAG:-}
publish=${PUBLISH_CRATES:-false}
case "$GITHUB_EVENT_NAME" in
  push)
    tag=${GITHUB_REF#refs/tags/}
    publish=true
    ;;
  workflow_dispatch) ;;
  *) fail "unsupported event $GITHUB_EVENT_NAME" ;;
esac

if [[ -n $tag ]]; then
  [[ $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] \
    || fail "expected a vX.Y.Z tag, got $tag"
  tagged_sha=$(git rev-parse --verify "refs/tags/$tag^{commit}") \
    || fail "tag $tag does not exist"
  if [[ $publish == true ]]; then
    if [[ $GITHUB_REF != "refs/tags/$tag" || $source_sha != "$tagged_sha" ]]; then
      fail "publication must run from the selected tag $tag"
    fi
    git merge-base --is-ancestor "$tagged_sha" refs/remotes/origin/main \
      || fail "tag $tag is outside main history"
  fi
  source_sha=$tagged_sha
elif [[ $publish == true ]]; then
  fail 'select an existing tag and enter its name to publish'
fi

version=$(git show "$source_sha:Cargo.toml" | awk '
  /^\[/ { workspace = ($0 == "[workspace.package]") }
  workspace && /^version[[:space:]]*=/ {
    count = split($0, parts, "\"")
    if (count == 3) print parts[2]
  }
')
[[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] \
  || fail 'could not read the stable workspace version from Cargo.toml'

label="preview-${source_sha:0:7}"
if [[ -n $tag ]]; then
  [[ $tag == "v$version" ]] || fail "$tag does not match workspace version $version"
  label=$tag
  if [[ $publish == true ]]; then
    release_scripts=$(dirname "$0")
    changelog=$(mktemp)
    trap 'rm -f -- "$changelog"' EXIT
    git show "$source_sha:CHANGELOG.md" >"$changelog"
    bash "$release_scripts/changelog-section.sh" "$version" "$changelog" >/dev/null
    ci_url=$(bash "$release_scripts/find-successful-ci.sh" "$source_sha")
    echo "Verified full Test for $source_sha at $ci_url"
    {
      printf '### Verified release source\n\n'
      printf -- '- Tag `%s` at `%s`\n- [Successful full Test](%s)\n' "$tag" "$source_sha" "$ci_url"
    } >>"$GITHUB_STEP_SUMMARY"
  fi
fi

android=false
if git cat-file -e "$source_sha:crates/meowz-ffi/Cargo.toml" 2>/dev/null; then
  android=true
fi
{
  printf 'source_sha=%s\n' "$source_sha"
  printf 'tag=%s\nlabel=%s\nversion=%s\npublish=%s\n' "$tag" "$label" "$version" "$publish"
  printf 'android=%s\n' "$android"
} >>"$GITHUB_OUTPUT"
