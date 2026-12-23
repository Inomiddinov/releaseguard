# Roadmap

## v0.1 (initial scope)
- [x] Read-only standard type-2 AppImage / ELF / directory inspection
- [x] GLIBC numeric requirement gate and SHA-256 fingerprint
- [x] JSON / text / Markdown reports, baseline-aware comparison and CI exit status
- [x] Actual Ryoku before/after scan and synthetic regression tests
- [x] Composite GitHub Actions gate and opt-in trusted runtime smoke helper

## Next
- Confirm CI on both Jammy and Noble, collect feedback from maintainers.
- Add GLIBCXX/CXXABI and architecture/required interpreter checks, with real regression fixtures.
- Resolve dependency providers and account for bundled libc/loader layouts rather than treating version observations as actual minimum system requirements.
- Add bounded and independently sandboxed workers for malformed archives; fuzz the parser with resource limits.
- Add release packaging only after the CLI has passed target-system tests; do not promise cross-platform binaries before testing.
