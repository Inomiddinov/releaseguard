# Case study: Ryoku Control Center

Scan date: 2026-12-23. Target: numeric GLIBC 2.35. The packages have the same name and version but different bytes; the fixed package is a **test-only** artifact, not an upstream release.

| | Original | Rebuilt candidate |
|---|---|---|
| Source | [v0.1.1 release](https://github.com/Inomiddinov/ryoku-control-center/releases/tag/v0.1.1) | [Ubuntu 22.04 test run](https://github.com/Inomiddinov/ryoku-control-center/actions/runs/51317084205), artifact `ryoku-appimage-jammy-test-only` |
| SHA-256 | `fc02f29b80bbe77ce20bd350064f457ed21c2e2a98f91350e4aaffff4356eece` | `c979c7e96b5667bddb826942230b62d1c2404407612e6f131457ba4057f399f7` |
| Entries examined | 557 | 532 |
| ELF files | 178 | 175 |
| Main executable requirement | 2.39 | 2.34 |
| Highest requirement in package | 2.39 | 2.35 |
| Files above 2.35 | 55 | 0 |
| CLI exit | 1 | 0 |

Both scanner reports had no warnings and did not detect a bundled glibc/loader. Both artifact checksums matched the respective upstream checksum manifests. The rebuild uses Ubuntu 22.04 rather than 24.04, and its separate normal-user virtual-display test reported an offline visible window (1220×760). It has not been released or retested by the AppImage catalog. No package binaries are distributed here.

To reproduce, download the two artifacts yourself from their respective upstream links, use different filenames, and verify the SHA-256s above before running:

```bash
releaseguard scan original-v0.1.1.AppImage --max-glibc 2.35 --format json --output original.json
# Expected exit 1, not a scanner crash.
releaseguard scan jammy-test.AppImage --max-glibc 2.35 --format json --output candidate.json
releaseguard compare original.json candidate.json
```

This validates the observed symbol-version compatibility improvement, not general cross-distribution support, full GUI interactions, user count or program acceptance. The exact input is important: a future replacement artifact may differ.
