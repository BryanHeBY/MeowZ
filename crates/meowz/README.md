# MeowZ

MeowZ is a Rust proxy kernel and an independent fork of
[meow-rs](https://github.com/meow-rs/meow-rs). It uses mihomo-style configuration
for rule-based routing, DNS, transparent proxying, and proxy groups. The fork
focuses on reliable startup and reloads, compatibility, and easier deployment.

Install the `meowz` executable from crates.io or download an archive for your
platform from [GitHub Releases](https://github.com/BryanHeBY/MeowZ/releases).
Building with Cargo requires a C++ compiler and CMake for BoringSSL.

```sh
cargo install --locked meowz
meowz -t -f config.yaml
meowz -f config.yaml
```

See the [configuration guide](https://bryanheby.github.io/meowz/guide/configuration)
and the [example YAML](https://github.com/BryanHeBY/MeowZ/blob/main/config.example.yaml).
The default feature bundle is `full`. The `minimal` bundle is available for
smaller builds with Shadowsocks, Trojan, DNS, and a mixed HTTP/SOCKS5 listener.

The kernel supports WireGuard. The
[roadmap](https://github.com/BryanHeBY/MeowZ/blob/main/docs/roadmap.md) lists
ZeroTier as a future addition.
