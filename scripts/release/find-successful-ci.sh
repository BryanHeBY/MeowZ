#!/usr/bin/env bash
# Find a full Test run for the exact source commit used by a release.
set -euo pipefail

sha=${1:?usage: find-successful-ci.sh COMMIT_SHA}
repo=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}

runs=$(gh api --method GET "repos/$repo/actions/workflows/test.yml/runs" \
  -f head_sha="$sha" -f status=completed -F per_page=100)

# A skipped job can coexist with a successful workflow conclusion. Check the
# platform, integration and other release gates in the same attempt.
required='["luci","dashboard","reality-vector-oracle","lint","test","features",
  "msrv","windows","macos","tproxy","openwrt","openwrt-apk","size",
  "android-native / Android Full x86_64"]'
# GitHub can mark the whole run failed when a platform runner was cancelled.
# Inspect that exact attempt before granting an exception.
while IFS=$'\t' read -r id attempt url conclusion; do
  jobs=$(gh api --method GET "repos/$repo/actions/runs/$id/attempts/$attempt/jobs" \
    -F per_page=100)
  if jq -e --argjson required "$required" --arg conclusion "$conclusion" '
    def cancelled_apple:
      .conclusion == "cancelled" and (.name == "macos" or .name == "ios");
    .jobs as $jobs |
    all($required[]; . as $name |
      any($jobs[]; .name == $name and (.conclusion == "success" or cancelled_apple))) and
    all($jobs[] | select(.name == "ios"); .conclusion == "success" or cancelled_apple) and
    ($conclusion == "success" or
      (any($jobs[]; cancelled_apple) and
       all($jobs[]; .conclusion == "success" or .conclusion == "skipped" or cancelled_apple)))
  ' >/dev/null <<<"$jobs"; then
    printf '%s\n' "$url"
    exit 0
  fi
done < <(
  jq -r --arg sha "$sha" '.workflow_runs[] |
    select(.head_sha == $sha and
      (.conclusion == "success" or .conclusion == "failure" or .conclusion == "cancelled") and
      (.head_branch == "main" or .head_branch == "dev") and
      (.event == "push" or .event == "workflow_dispatch")) |
    [.id, .run_attempt, .html_url, .conclusion] | @tsv' <<<"$runs"
)

echo "No full Test run succeeded for $sha. Run Test for this commit on main or dev." >&2
exit 1
