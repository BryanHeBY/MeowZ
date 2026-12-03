# Releasing MeowZ

MeowZ ships as **15 crates** published together to [crates.io](https://crates.io)
at a single workspace version. This is the checklist for cutting a release.

> [!IMPORTANT]
> **crates.io is append-only.** A published version can never be deleted, only
> *yanked*. Each release under the same crate name needs a new version. The
> first MeowZ release uses the new `meowz` and `meowz-*` names on crates.io.

## One-time setup

Configure a `crates-io` GitHub Actions environment under **Settings → Environments**.
Require a maintainer's approval and restrict deployments to release tags. A sole
maintainer needs to be allowed to approve their own deployment. The CI job uses
[Trusted Publishing](https://crates.io/docs/trusted-publishing) to obtain a
short-lived token at runtime.

All publishable crates share a workspace version. `meowz-cli` is included in desktop archives, and `meowz-bench` is a development tool. The [Cargo publish script](../scripts/release/publish-crates.sh) lists the crates in dependency order and checks the crates.io index between uploads.

## Cut a stable release

1. **Prepare from `main`.** Bring the intended changes onto `main`, review `[Unreleased]` in `CHANGELOG.md`, and dispatch **Prepare release** on `main`. Enter the intended version, for example `1.0.0`. The [prepare script](../scripts/release/prepare.sh) updates the workspace, internal crate version pins and `Cargo.lock`, and cuts the changelog section. If the lockfile changes `boring`, check that the ARMv7 musl [toolchain script](../scripts/build-armv7-musl.sh) still applies its patch.
2. **Review the release PR and verify its final SHA.** Open the PR from the run summary and merge it into `main`. The release gate requires a complete successful [`Test`](../.github/workflows/test.yml) run for that exact SHA. Run **Test** manually on `main` when a change falls outside the workflow's path filters.
3. **Wait for the verified tag.** After **Test** succeeds on the current `main` tip, [`Tag release`](../.github/workflows/tag-release.yml) checks the complete run and the prepared changelog section. For a workspace version newer than the existing stable tags, it pushes the annotated tag and explicitly starts **Release** from it. As a manual fallback, a full `dev` run qualifies if `main` received the same commit. Confirm its SHA before tagging:

   ```bash
   git fetch origin main
   git tag -a vX.Y.Z <verified-main-sha> -m vX.Y.Z
   git push origin refs/tags/vX.Y.Z
   ```

   The [Release workflow](../.github/workflows/release.yml) checks the version, `main` ancestry and full Test evidence. All artifacts are built from the resolved commit. The release also attaches `version.txt`, containing the stable workspace version as one line such as `1.0.1`. The [latest version marker](https://github.com/BryanHeBY/MeowZ/releases/latest/download/version.txt) can be read directly by update tools. Platform archives, OpenWrt and LuCI packages are covered by the individual checksums and `SHA256SUMS`.
4. **Review the draft and approve crates.io.** Read the release notes and check the assets on the draft GitHub Release. For the first release, [register the crates locally](#first-publication) before approving. Approve the `crates-io` deployment to run the registry job with the release lockfile. The job confirms that each version is visible in the registry before moving to its dependents.
5. **Make the release public.** Confirm the registry job finished and smoke-test `cargo install --locked meowz`. Publish the draft in GitHub.

The `crate_publish_metadata_test` CI test checks that publishable crates supply
package READMEs, share the workspace version and pin their internal dependencies.

## Desktop downloads

Stable releases from `v1.0.1` include `version.txt` with the workspace version on
a single line without the `v` prefix. Downstream CI can read the
[latest version marker](https://github.com/BryanHeBY/MeowZ/releases/latest/download/version.txt)
and resolve the tag as `v<version>`. For example, `1.0.1` maps to the `v1.0.1`
tag and the following assets:

| Target | Release asset | Executable inside the archive |
|--------|---------------|-------------------------------|
| `x86_64-unknown-linux-gnu` | `meowz-v1.0.1-x86_64-unknown-linux-gnu.tar.gz` | `meowz` |
| `x86_64-pc-windows-msvc` | `meowz-v1.0.1-x86_64-pc-windows-msvc.zip` | `meowz.exe` |

The archive contains a directory named after the asset stem. Clients that use
the GitHub Release API can select the asset by exact tag, Rust target triple
and archive extension, then use its `browser_download_url`. Verify the asset
against its `.sha256` file or `SHA256SUMS` before extracting it.

## Android Full

The Release workflow builds the API 24 native library for arm64-v8a,
armeabi-v7a, x86_64 and x86 using the pinned Rust toolchain and NDK r28c.
It validates ELF architecture, shared library dependencies, C exports and
16 KiB load alignment on both 64-bit targets before staging
`meowz-android-ffi-v<version>-full.zip` and its checksum. The archive's
`manifest.json` records the kernel commit, adapter source, the two native
interface versions and per-ABI hashes.

Before making an Android release public, validate the ZIP through the
downstream JNI shim on an arm64 device and an x86_64 emulator. Cover VPN
start, TUN mode handoff with the controller still reachable, DNS and
TCP/UDP on both paths after a network switch, and ZeroTier route or app
revocation while packets are in flight. See the native host contract.
[Native host guide](../crates/meowz-ffi/README.md)

## First publication

crates.io requires one API-token upload for each new crate name before it can
register a Trusted Publisher. Confirm the crate names are available or already
owned by the project. Wait for the verified `vX.Y.Z` draft and leave the
`crates-io` deployment pending. From a clean checkout of that same tag, use a
short-lived [crates.io API token](https://crates.io/settings/tokens) with
**publish-new** and **publish-update** for the local bootstrap:

```bash
git switch --detach vX.Y.Z
cargo login --registry crates-io
bash scripts/release/publish-crates.sh vX.Y.Z
cargo logout --registry crates-io
```

The script uses `cargo publish --locked` and skips usable versions already
visible in the registry, including manually uploaded new crates. The CI
registry check runs before the `crates-io` approval and OIDC exchange. It
skips the publishing job when every selected version is already available.
If crates.io rate-limits new names, rerun from the same tag after its retry time.

In each crate's **Settings → Trusted Publishing**, register:

| Field | Value |
|-------|-------|
| Repository owner | `BryanHeBY` |
| Repository | `MeowZ` |
| Workflow filename | `release.yml` |
| Environment | `crates-io` |

Approve the pending deployment after all 15 registrations. CI exchanges its
GitHub identity for a temporary token, confirms the versions already uploaded,
and uses the same authentication for later releases. Revoke the bootstrap
token after the local upload.

## Preview or retry

- **Preview packages.** Dispatch **Publish to crates.io** on the candidate ref to build and verify the workspace packages against Cargo's staging registry. This also works before the crate names exist.
- **Preview all downloads.** Dispatch **Release** with **Publish crates** off. Leave **tag** blank to build the selected branch or commit with a `preview-<sha7>` label. Enter an existing tag to build its verified SHA. Download `release-assets` from Actions to inspect the archives and test `sha256sum -c SHA256SUMS`.
- **Resume a release.** Use **Re-run failed jobs** on the original release run. For a fresh run, dispatch **Release** from the existing tag, enter the same tag as the input, and enable **Publish crates**. The environment approval applies again, and the script skips versions already in the registry. A held draft can be inspected while GitHub prepares the remaining packages.

## Alpha prereleases

GitHub currently marks `BryanHeBY/MeowZ` as a fork, so the Alpha workflow's
standalone-repository guard skips its jobs. When enabled, eligible pushes to
`main` and manual dispatch can update the rolling `Prerelease-Alpha` release.
[Alpha workflow](../.github/workflows/alpha.yml)

- **Shared build.** Both `release.yml` and `alpha.yml` call the reusable
  [`build.yml`](../.github/workflows/build.yml) (target matrix, packaging, OpenWrt
  ipks). Change targets/packaging there, once.
- **Assets.** `meowz-alpha-<sha7>-<target>.{tar.gz,zip}` plus `.sha256`, and the
  OpenWrt `.ipk` and `.apk` packages. The asset label includes the short commit
  SHA. Clients can discover it from the `Prerelease-Alpha` asset list. Each run
  moves the tag to the built commit, uploads the new assets, then deletes stale
  ones. The notes record the commit, build time and changes since the last stable
  tag. `version.txt` is a stable-release attachment.
- **Version.** `meowz -v` prints `<version>-alpha+<sha7>`
  (`MEOWZ_VERSION_SUFFIX`, read by `crates/meowz/build.rs`). `.ipk` versions are
  `<workspace version>-alpha.<YYYYMMDDHHMM>.<sha7>-1`: because `main` stays at the last
  released version between releases, this sorts above `<ver>-1` and below the next
  release under opkg's Debian-style ordering.
- **Concurrency.** A newer push cancels an in-flight alpha run; the publish job also
  skips itself if `main` has already moved on.

## Forked dependencies

**crates.io forbids `git` dependencies in a published manifest — even optional,
non-default ones.** A `git =` entry anywhere in `[workspace.dependencies]` makes
every crate that reaches it unpublishable. This bit the `0.20.2` release: a git
pin on the `lwip` fork (added with TUN inbound, #326) aborted the upstream
publish job after nine crates had already uploaded.

So a fork has to be **vendored in-tree** or **published to the registry** before
anything can depend on it:

| Fork | Route | Notes |
|------|-------|-------|
| `anytls-rs` | Vendored as `crates/meowz-anytls` (lib name `meowz_anytls`), published with the workspace | Upstream lacks `Stream::close()`. Opt-in via `meowz-proxy`'s `anytls` feature. |
| `lwip` | Vendored as `crates/meowz-lwip` (lib name `meowz_lwip`), published with the workspace at the shared version | This fork uses a single-owner Rust core and carries fixes for `poll_next`, `poll_flush`, FIN_WAIT_2 and a timer livelock. The default `full` bundle requires it through `listener-tun`. The vendored build uses `old-src/`, `src/api/err.c` and `rust/`. |

If you need a newer fork change, publish it to crates.io first, then bump the
version here — never point `[workspace.dependencies]` at a git rev.
