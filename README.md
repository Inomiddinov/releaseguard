# ReleaseGuard

**Catch Linux AppImage compatibility regressions before publishing.**

ReleaseGuard is a small, read-only Rust command-line tool and GitHub Actions gate. It reads a type-2 AppImage's embedded SquashFS, inspects ELF symbol-version **requirements** (not exported symbols or arbitrary strings), and tells maintainers exactly which bundled executables or shared libraries require a newer glibc than their chosen target. It never runs or mounts the input while scanning.

## Why this exists

[Ryoku Control Center v0.1.1](https://github.com/Inomiddinov/ryoku-control-center/releases/tag/v0.1.1) built successfully, but the [AppImage catalog's independent test](https://github.com/AppImage/appimage.github.io/pull/14235) failed on an older Ubuntu system. The runtime needed a newer glibc. Rebuilding on Ubuntu 22.04 produced a candidate that [opened its window offline](https://github.com/Inomiddinov/ryoku-control-center/actions/runs/51317084205). ReleaseGuard turns that real failure into a repeatable static gate for other maintainers.

| Actual package, inspected on 2026-12-23 | ELF files | Highest numeric requirement | Files above GLIBC 2.35 | Static result |
|---|---:|---:|---:|---|
| Original v0.1.1 AppImage | 178 | 2.39 | 55 | BLOCKED |
| Ubuntu 22.04 test candidate (unreleased) | 175 | 2.35 | 0 | PASS |

Exact artifacts and reproducibility notes: [Ryoku case study](docs/ryoku-case-study.md). The candidate's separate GUI test was performed in Ryoku's own test workflow, not by the static scanner. No user/adoption count is claimed.

## Quick start

Requirements: Linux x86-64 or another platform with a supported Rust toolchain and the dependencies below; only Linux x86-64 has been tested so far. Rust stable 1.100.1 was used for development. Install a C compiler, pkg-config and liblzma development headers (on Ubuntu, `build-essential pkg-config liblzma-dev`).

```bash
cargo install --path . --locked
releaseguard scan MyApp.AppImage --max-glibc 2.35
```

A failing verdict names the files and the dependency that sets their highest GLIBC requirement. For instance, the original Ryoku main executable required `GLIBC 2.39 (libc.so.6)`.

```bash
# Machine-readable report; exit 1 means the gate has rejected it.
releaseguard scan MyApp.AppImage --max-glibc 2.35 --format json --output scan.json
# Render an existing report without opening the AppImage again.
releaseguard report scan.json --format markdown --output scan.md
# Compare reports from two builds for the same target; exit reflects the new build.
releaseguard compare before.json after.json --output changes.json
# Inspect a single ELF or an already extracted directory.
releaseguard scan ./squashfs-root --max-glibc 2.35
```

`--output` refuses to overwrite existing files. Use fresh names or remove obsolete reports intentionally. JSON reports contain file-level dependency requirements, a SHA-256 for regular-file inputs, warnings and a computed summary.

### Exit codes

| Code | Meaning |
|---:|---|
| 0 | Static GLIBC gate passed (not proof of runtime compatibility) |
| 1 | At least one numeric GLIBC requirement is above the baseline |
| 2 | Invalid input, incomplete scan, unsupported requirement, bundled libc/loader needing review, or other error |

## GitHub Actions

The bundled composite [`action.yml`](action.yml) builds from the locked Rust dependencies, writes JSON and Markdown, emits a Job Summary and fails the gate if a report is blocked or incomplete. The [CI workflow](.github/workflows/ci.yml) checks lint, tests and the action using a harmless ELF on Jammy and Noble. Artifacts and logs are retained through normal Actions settings.

To try it from a checkout of this repository:

```yaml
- uses: ./
  with:
    artifact: path/to/your.AppImage
    max-glibc: '2.35'
- uses: actions/upload-artifact@v4
  if: always()
  with:
    name: compatibility-report
    path: releaseguard-report/
```

For another repository, reference the ReleaseGuard action using its verified commit SHA once published; avoid an unpinned moving branch in a release pipeline. Install Rust stable and native build prerequisites before invoking the action.

### Optional offline window smoke test

The static scanner is deliberately separate from runtime tests. [`scripts/offline-window-smoke.sh`](scripts/offline-window-smoke.sh) is an opt-in helper for a **trusted artifact you built**, on a disposable Ubuntu runner. The [example workflow](examples/trusted-appimage-smoke.yml) shows how to give it a fresh profile, virtual X display, isolated network namespace, and normal user. Never use it to execute unknown binaries or expose a workstation or secrets. A visible window is a smoke test, not proof that the whole UI or hardware integration works.

## Scope and limits

- Supports standard little-endian type-2 AppImages and ELF files. It uses the outer ELF section-table boundary to locate SquashFS; nonstandard offsets are rejected rather than guessed.
- Scans the runtime and regular embedded files directly with Backhand. Symlinks are not traversed. ELF metadata is parsed using Goblin; only GNU version needs are used. Known `GLIBC_ABI_DT_RELR` is mapped to 2.36 per [glibc NEWS](https://sourceware.org/pipermail/glibc-cvs/2022q2/078146.html); other nonnumeric tags require review.
- GLIBC comparisons are numeric, not lexicographic. A file's reported maximum is its highest observed requirement, not a proof that every dependency resolves. Bundled libc/loader is flagged for manual review; it can change the actual host requirement.
- Does not yet validate GLIBCXX/CXXABI, architecture compatibility, symbol resolution, interpreter paths, system dependencies, AppArmor/FUSE, crypto signatures, UI rendering, or device controls. The SHA-256 identifies an artifact, not its publisher or trustworthiness.
- Conservative fixed limits: 2 GiB image, 256 MiB per ELF, 4 GiB of total ELF bytes, 50,000 entries. Malformed or unsupported archives fail or produce incomplete status. These are not a complete resource sandbox: scan hostile inputs in an isolated environment without secrets.
- Existing projects like [appimagelint](https://github.com/TheAssassin/appimagelint) cover broader best practices. ReleaseGuard focuses on a narrow, machine-readable GLIBC regression gate and separate explicit startup tests. It does not claim to replace them.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Tests build harmless synthetic ELF fixtures and a small synthetic AppImage to distinguish version definitions from actual requirements, check numeric ordering, malformed inputs, symlink handling, comparison and CLI exit codes. Tests use the system C compiler but never run those fixtures. See [contribution guide](CONTRIBUTING.md), [security policy](SECURITY.md), and [roadmap](ROADMAP.md).

License: MIT. See [LICENSE](LICENSE) for terms.
