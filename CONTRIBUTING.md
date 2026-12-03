# Contributing to MeowZ

[中文贡献指南](docs/CONTRIBUTING.md)

MeowZ includes proxy clients and listeners, platform integrations, and an
embeddable kernel. Preserve compatibility for settings shared with mihomo.
Document intentional changes to how existing configurations parse or route,
including the reason and migration impact when applicable.

## Development

- Use `dev` for development and as the base for feature branches and PRs.
  Keep commits focused on one feature or fix. Conventional Commit subjects
  help the release script infer a version bump.
- Use a PR when review or coordination helps. Maintainers can fast-forward
  `main` to a verified release commit. See the [release guide](docs/RELEASING.md)
  for the tag and CI checks.
- Record user-visible changes under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md).

## Verification

Use the pinned [Rust toolchain](rust-toolchain.toml). Run formatting and the
checks relevant to the change. A focused Rust check might look like this:

```bash
cargo fmt --all -- --check
cargo clippy --locked -p meowz-dns --all-targets -- -D warnings
cargo test --locked -p meowz-dns --lib
```

The [Test workflow](.github/workflows/test.yml) runs the broader lint, feature,
integration, and platform matrix. The [testing guide](README.md#testing)
covers local integration tests and their dependencies. Add regression
coverage where it can catch a behavior change. Keep private node credentials
out of commits and public reports, and run real-node smoke tests only by
explicit opt-in. See [AGENTS.md](AGENTS.md#manual-real-node-smoke-tests).

Use the [ADRs](docs/adr/) for architectural decisions and current compatibility
and performance contracts. Measure relevant changes to hot paths or memory
layout with the existing [benchmark tools](docs/benchmarks/).

## License

Contributions are licensed under the [MIT license](LICENSE).
