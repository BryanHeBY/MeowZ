# Releasing MeowZ

MeowZ ships as **15 crates** published together to [crates.io](https://crates.io)
at a single workspace version. This is the checklist for cutting a release.

> [!IMPORTANT]
> **crates.io is append-only.** A published version can never be deleted, only
> *yanked*. Each release under the same crate name needs a new version. The
> first MeowZ release uses the new `meowz` and `meowz-*` names on crates.io.

## One-time setup

Configure a `crates-io` GitHub Actions environment under **Settings → Environments**.
Restrict deployments to release tags matching `v*.*.*` and require maintainer
approval. A sole maintainer needs permission to approve their own deployment.
The CI job uses [Trusted Publishing](https://crates.io/docs/trusted-publishing)
to obtain a short-lived token for this environment.

All publishable crates share a workspace version. `meowz-cli` is included in desktop archives, and `meowz-bench` is a development tool. The [Cargo publish script](../scripts/release/publish-crates.sh) lists the crates in dependency order and checks the crates.io index between uploads.

## Cut a stable release

1. **Prepare the release commit on `dev`.** Review `[Unreleased]` in `CHANGELOG.md`, run [`scripts/release/prepare.sh X.Y.Z`](../scripts/release/prepare.sh), and commit the generated manifests, `Cargo.lock`, and changelog. Alternatively, dispatch [**Prepare release**](../.github/workflows/prepare-release.yml) on `dev` and fast-forward `dev` to the prepared commit from its run summary.
2. **Push `dev` and verify the release SHA.** Wait for the exact commit's [`Test`](../.github/workflows/test.yml) run. If path filters skip it, dispatch **Test** on `dev` while that branch points to the candidate. Use a PR if you want a review. If merging changes the release SHA, verify the final commit on `dev` or `main` before tagging.
3. **Fast-forward `main` and push the release tag.** Use the exact SHA from the successful run. If the branches diverged, integrate `main` into `dev` and verify the resulting commit before pushing it to `main`.

   ```bash
   sha=VERIFIED_SHA
   git push origin "$sha:refs/heads/main"
   git tag -a vX.Y.Z "$sha" -m vX.Y.Z
   git push origin refs/tags/vX.Y.Z
   ```

   The tag push starts the [Release workflow](../.github/workflows/release.yml). It checks the version, changelog, `main` ancestry and full Test evidence before building artifacts from the tagged commit. It attaches `version.txt`, containing the stable workspace version as one line such as `1.0.1`. Update tools can read the [latest version marker](https://github.com/BryanHeBY/MeowZ/releases/latest/download/version.txt) directly. Platform archives, OpenWrt and LuCI packages are covered by individual checksums and `SHA256SUMS`.
4. **Review and publish the draft.** Check the draft's notes and attachments. Approve the `crates-io` deployment if the workflow found missing versions. Wait for the registry job before making the draft public. When changing Cargo packaging, smoke-test `cargo install --locked --version X.Y.Z meowz` against the new version.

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

Daily Test runs strict Clippy on the Android x86_64 Full build with the
pinned NDK. Release builds verify all four ABIs and package the libraries.

The Release workflow builds the API 24 native library for arm64-v8a,
armeabi-v7a, x86_64 and x86 using the pinned Rust toolchain and NDK r28c.
It validates ELF architecture, shared library dependencies, C exports and
16 KiB load alignment on both 64-bit targets before staging
`meowz-android-ffi-v<version>-full.zip` and its checksum. The archive's
`manifest.json` records the kernel commit, adapter source, native interface
versions and per-ABI hashes. The Full `libmeowz_ffi.so` ships the generic C ABI,
the ZeroTier adapter and the scoped DNS host interface. Host applications
choose whether to use the optional interfaces. The archive includes their C
headers.

[Native host guide](../crates/meowz-ffi/README.md)

## First publication

crates.io requires one API-token upload for each new crate name before it can
register a Trusted Publisher. Confirm the crate names are available or already
owned by the project. For a release that adds a new crate, leave the
`crates-io` approval pending until you have bootstrapped it. Use a clean
checkout of the verified tag and a short-lived
[crates.io API token](https://crates.io/settings/tokens) with **publish-new**
and **publish-update** for the local bootstrap:

```bash
git switch --detach vX.Y.Z
cargo login --registry crates-io
bash scripts/release/publish-crates.sh vX.Y.Z
cargo logout --registry crates-io
```

The script uses `cargo publish --locked` and skips usable versions already
visible in the registry, including manually uploaded new crates. To bootstrap
only a new crate once its versioned dependencies are available, use
`cargo publish --locked --registry crates-io -p <new-crate>` from the same tag.
The CI registry check skips the publishing job when every version is available.
If crates.io rate-limits new names, rerun from the same tag after its retry time.

In each crate's **Settings → Trusted Publishing**, register:

| Field | Value |
|-------|-------|
| Repository owner | `BryanHeBY` |
| Repository | `MeowZ` |
| Workflow filename | `release.yml` |
| Environment | `crates-io` |

Approve the deployment after the new crates have been uploaded and registered.
CI uses its GitHub identity for later releases. Revoke the bootstrap token
after the local upload.

## Preview or retry

- **Preview packages.** Dispatch **Publish to crates.io** on the candidate ref to build and verify the workspace packages against Cargo's staging registry. This also works before the crate names exist.
- **Preview all downloads.** On `dev`, dispatch **Release** with **Publish crates** off. Leave **tag** blank to build the selected branch with a `preview-<sha7>` label. Enter an existing tag to build its exact commit. The result is an Actions artifact named `release-assets`. Inspect the archives and run `sha256sum -c SHA256SUMS`.
- **Resume a release.** Use **Re-run failed jobs** on the original release run. For a fresh run, dispatch **Release** from the existing tag, enter the same tag as the input, and enable **Publish crates**. The script skips versions already in the registry. Approve the deployment again if there are still missing versions.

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
