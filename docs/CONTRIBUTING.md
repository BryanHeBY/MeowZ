# MeowZ 贡献指南

[English](../CONTRIBUTING.md)

MeowZ 包含代理客户端、入站监听器、平台集成和嵌入式内核。与 mihomo 共用的
配置项保持兼容。主动改变已有配置的解析或路由行为时，记录原因和迁移影响。

## 开发与提交

- 日常开发使用 `dev`。需要独立分支或发 PR 时，以 `dev` 为基线。
- 按功能提交。推荐使用 `feat(dns): …`、`fix(tun): …` 等标题，发布脚本可据此推断版本号。
- 需要评审或协调时可开 PR。维护者可以把验证过的发布提交快进到 `main`。
  具体流程见[发布指南](RELEASING.md)。
- 用户可见的变化记录在 [CHANGELOG.md](../CHANGELOG.md) 的 `[Unreleased]`。

## 验证

使用仓库固定的 [Rust 工具链](../rust-toolchain.toml)，按改动范围运行格式、
Clippy 和相关测试。例如修改 DNS 时：

```bash
cargo fmt --all -- --check
cargo clippy --locked -p meowz-dns --all-targets -- -D warnings
cargo test --locked -p meowz-dns --lib
```

完整的 lint、feature、集成和平台矩阵由 [Test CI](../.github/workflows/test.yml)
运行。对应的集成测试及外部依赖见 [README](../README.md#testing)。需要防止行为
回归时，补充能覆盖该场景的测试。真实节点测试按需手动运行，提交及公开报告应移除
节点凭据。参考 [AGENTS.md](../AGENTS.md#manual-real-node-smoke-tests)。

涉及架构、兼容性或性能约定时参考 [ADR](adr/)。改变热路径或内存布局时，
用现有[基准测试工具](benchmarks/)测量相关影响。

## 许可证

贡献按 [MIT 许可证](../LICENSE)授权。
