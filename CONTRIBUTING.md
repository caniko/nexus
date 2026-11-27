# Contributing to Nexus

Use a Rust 2024 toolchain or `nix develop`. Run the workspace checks:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
treefmt --fail-on-change
nix flake check
```

Put bundle and wire-format regression cases in `crates/nexus-core/tests/contract.rs`.
Use synthetic data in fixtures. Do not commit private endpoints, credentials,
personal information, or unpublished evidence. Report vulnerabilities as
described in [SECURITY.md](SECURITY.md).

Contributions are licensed under [EUPL-1.2](LICENSE).
