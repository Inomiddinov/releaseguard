# Contributing

Start with one reproducible artifact and a target glibc version. Include the artifact's hash, format, architecture and a small representative diagnostic. Do not attach binaries you cannot redistribute; do not include tokens, private paths or environment dumps. Prefer a harmless synthetic fixture that reproduces the failure.

For changes, run `cargo fmt --all`, `cargo clippy --locked --all-targets -- -D warnings`, and `cargo test --locked`. Keep behavior deterministic, preserve exit codes, and add regression tests. Runtime tests belong on isolated disposable runners and must be explicit opt-in for artifacts built or trusted by the maintainer. A passing static check must not be described as a universal guarantee.
