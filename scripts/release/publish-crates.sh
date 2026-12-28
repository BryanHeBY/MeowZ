#!/usr/bin/env bash
# Publish the lockstep workspace in dependency order from a verified release tag.
set -euo pipefail

tag=${1:?usage: publish-crates.sh RELEASE_TAG [--check]}
mode=${2:-}
if [[ -n $mode && $mode != --check ]]; then
  echo "Unknown publication option: $mode" >&2
  exit 1
fi
if [[ ! $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  echo "Expected a vX.Y.Z release tag, got $tag" >&2
  exit 1
fi
cd "$(git rev-parse --show-toplevel)"
tag_sha=$(git rev-parse --verify "refs/tags/$tag^{commit}")
head_sha=$(git rev-parse HEAD)
changes=$(git status --porcelain)
if [[ $head_sha != "$tag_sha" || -n $changes ]]; then
  echo "Check out $tag in a clean worktree before publishing" >&2
  exit 1
fi

version=${tag#v}
workspace_id=$(cargo pkgid --locked -p meowz)
if [[ $tag != "v${workspace_id##*[#@]}" ]]; then
  echo "Release tag $tag does not match $workspace_id" >&2
  exit 1
fi
crates=(
  meowz-common meowz-trie meowz-anytls meowz-lwip meowz-wireguard
  meowz-wgstack meowz-transport meowz-rules meowz-module meowz-quickjs meowz-http meowz-dns meowz-proxy
  meowz-config meowz-tunnel meowz-listener meowz-api meowz
)

index_entry=$(mktemp)
trap 'rm -f -- "$index_entry"' EXIT

# Cargo's sparse index encodes canonical package names of length >= 4 as
# <first two>/<next two>/<name>. All MeowZ crates use this layout.
# Distinguish missing versions from registry failures and yanked versions.
registry_status() {
  local crate=$1 status
  status=$(curl --silent --show-error --retry 3 --connect-timeout 10 --max-time 30 \
    --output "$index_entry" --write-out '%{http_code}' \
    "https://index.crates.io/${crate:0:2}/${crate:2:2}/$crate") || return
  case "$status" in
    200)
      jq -sr --arg version "$version" '
        map(select(.vers == $version)) |
        if length == 0 then "missing" elif .[0].yanked then "yanked" else "published" end
      ' "$index_entry"
      ;;
    404) echo missing ;;
    *) echo "crates.io index request for $crate returned HTTP $status" >&2; return 1 ;;
  esac
}

needs_publish=false
for crate in "${crates[@]}"; do
  echo "::group::$crate $version"
  status=$(registry_status "$crate")
  if [[ $status == published ]]; then
    echo "Skipping existing crates.io release $crate@$version"
    echo '::endgroup::'
    continue
  fi
  if [[ $status == missing ]]; then
    if [[ $mode == --check ]]; then
      needs_publish=true
      echo "Pending crates.io release $crate@$version"
      echo '::endgroup::'
      continue
    fi
    cargo publish --locked --registry crates-io -p "$crate"
    for attempt in {1..60}; do
      status=$(registry_status "$crate")
      [[ $status == missing ]] || break
      if (( attempt < 60 )); then sleep 5; fi
    done
  fi

  if [[ $status != published ]]; then
    echo "crates.io does not have a usable $crate@$version ($status)" >&2
    exit 1
  fi
  echo "Confirmed $crate@$version in the crates.io index"
  echo '::endgroup::'
done

if [[ $mode == --check && -n ${GITHUB_OUTPUT:-} ]]; then
  printf 'needs_publish=%s\n' "$needs_publish" >>"$GITHUB_OUTPUT"
fi
