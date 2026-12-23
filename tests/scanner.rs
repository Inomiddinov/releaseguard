use releaseguard::{
    Finding, Report, Requirement, Verdict, Version, appimage_offset, compare, inspect_elf, scan,
};
use std::{fs, path::Path, process::Command};
use tempfile::tempdir;
fn report(versions: &[(&str, Version)]) -> Report {
    Report {
        schema: 1,
        artifact: "unit".into(),
        kind: "elf".into(),
        sha256: None,
        baseline: Version(2, 35, 0),
        entries: versions.len(),
        elf_files: versions
            .iter()
            .map(|(p, v)| Finding {
                path: (*p).into(),
                machine: 62,
                glibc: vec![Requirement {
                    version: *v,
                    library: "libc.so.6".into(),
                }],
            })
            .collect(),
        warnings: vec![],
        bundled_glibc: false,
    }
}
#[test]
fn version_ordering_and_validation() {
    assert!("2.39".parse::<Version>().unwrap() > "2.9".parse().unwrap());
    assert!("2.2.5".parse::<Version>().unwrap() < "2.3".parse().unwrap());
    assert_eq!("2.35.0".parse::<Version>().unwrap().to_string(), "2.35");
    for input in ["2", "a.1", "2..5", "2.35.1.1", "-2.35", "2.4294967296"] {
        assert!(input.parse::<Version>().is_err(), "{input}");
    }
}
#[test]
fn blocker_and_incomplete_priorities() {
    let mut r = report(&[("a", Version(2, 39, 0))]);
    assert_eq!(r.verdict(), Verdict::Blocked);
    r.warnings.push("truncated".into());
    assert_eq!(r.verdict(), Verdict::Incomplete);
    let mut r = report(&[("a", Version(2, 35, 0))]);
    assert_eq!(r.verdict(), Verdict::Pass);
    r.bundled_glibc = true;
    assert_eq!(r.verdict(), Verdict::Incomplete);
    assert_eq!(report(&[]).verdict(), Verdict::Incomplete);
}
#[test]
fn compare_reports_numeric_and_consistent_target() {
    let a = report(&[("binary", Version(2, 39, 0)), ("old", Version(2, 38, 0))]);
    let mut b = report(&[("binary", Version(2, 34, 0)), ("new", Version(2, 36, 0))]);
    let c = compare(&a, &b).unwrap();
    assert_eq!(c.resolved_blockers, vec!["binary", "old"]);
    assert_eq!(c.introduced_blockers, vec!["new"]);
    assert_eq!(c.old_maximum, Some(Version(2, 39, 0)));
    b.baseline = Version(2, 40, 0);
    assert!(compare(&a, &b).is_err());
}
#[test]
fn validates_type2_offset() {
    let mut h = [0; 64];
    h[..6].copy_from_slice(b"\x7fELF\x02\x01");
    h[8..11].copy_from_slice(b"AI\x02");
    h[40..48].copy_from_slice(&1024u64.to_le_bytes());
    h[58..60].copy_from_slice(&64u16.to_le_bytes());
    h[60..62].copy_from_slice(&2u16.to_le_bytes());
    assert_eq!(appimage_offset(&h, 2000).unwrap(), 1152);
    assert!(appimage_offset(&h, 1153).is_err());
    h[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(appimage_offset(&h, u64::MAX).is_err());
    assert!(appimage_offset(&h[..20], 2000).is_err());
}
#[test]
fn plain_text_and_corrupt_elf_are_not_false_passes() {
    let d = tempdir().unwrap();
    let p = d.path().join("text");
    fs::write(&p, b"GLIBC_9.99").unwrap();
    assert!(scan(&p, Version(2, 35, 0)).is_err());
    assert_eq!(
        scan(d.path(), Version(2, 35, 0)).unwrap().verdict(),
        Verdict::Incomplete
    );
    fs::write(&p, b"\x7fELFbad").unwrap();
    assert_eq!(
        scan(d.path(), Version(2, 35, 0)).unwrap().verdict(),
        Verdict::Incomplete
    );
}
#[cfg(target_os = "linux")]
fn fixture(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    fs::write(dir.join("provider.c"), "int example(void) { return 42; }\n").unwrap();
    fs::write(
        dir.join("version.map"),
        "GLIBC_9.10 { global: example; local: *; };\n",
    )
    .unwrap();
    fs::write(
        dir.join("consumer.c"),
        "extern int example(void); int use(void) { return example(); }\n",
    )
    .unwrap();
    let p = Command::new("cc")
        .current_dir(dir)
        .args([
            "-shared",
            "-nostdlib",
            "-fPIC",
            "-Wl,-soname,libc.so.6",
            "-Wl,--version-script=version.map",
            "provider.c",
            "-o",
            "provider.so",
        ])
        .output()
        .unwrap();
    assert!(p.status.success(), "{:?}", p);
    let p = Command::new("cc")
        .current_dir(dir)
        .args([
            "-shared",
            "-nostdlib",
            "-fPIC",
            "consumer.c",
            "-L.",
            "-l:provider.so",
            "-o",
            "consumer.so",
        ])
        .output()
        .unwrap();
    assert!(p.status.success(), "{:?}", p);
    (dir.join("provider.so"), dir.join("consumer.so"))
}
#[cfg(target_os = "linux")]
#[test]
fn versioned_symbol_needs_not_definitions() {
    let d = tempdir().unwrap();
    let (p, c) = fixture(d.path());
    let provider = inspect_elf(&fs::read(p).unwrap(), "provider").unwrap();
    assert_eq!(
        provider.maximum(),
        None,
        "exported version must not become a requirement"
    );
    let consumer = inspect_elf(&fs::read(c).unwrap(), "consumer").unwrap();
    assert_eq!(consumer.maximum(), Some(Version(9, 10, 0)));
    assert_eq!(consumer.glibc[0].library, "libc.so.6");
}
#[cfg(target_os = "linux")]
#[test]
fn real_cli_gate_exit_codes_and_json() {
    let d = tempdir().unwrap();
    let (_, c) = fixture(d.path());
    let bin = env!("CARGO_BIN_EXE_releaseguard");
    let out = Command::new(bin)
        .arg("scan")
        .arg(&c)
        .args(["--max-glibc", "2.35", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let r: Report = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(r.maximum(), Some(Version(9, 10, 0)));
    let out = Command::new(bin)
        .arg("scan")
        .arg(&c)
        .args(["--max-glibc", "9.10"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let out = Command::new(bin)
        .args(["scan", "/this-file-does-not-exist"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}
#[cfg(unix)]
#[test]
fn symlinks_are_not_followed() {
    let d = tempdir().unwrap();
    let other = tempdir().unwrap();
    fs::write(other.path().join("wrong"), b"\x7fELFbad").unwrap();
    std::os::unix::fs::symlink(other.path(), d.path().join("outside")).unwrap();
    let r = scan(d.path(), Version(2, 35, 0)).unwrap();
    assert!(r.warnings.is_empty());
    assert_eq!(r.elf_files.len(), 0);
    assert!(scan(&d.path().join("outside"), Version(2, 35, 0)).is_err());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn parses_embedded_squashfs_without_executing_image() {
    use backhand::{FilesystemWriter, NodeHeader};
    use std::io::Cursor;
    let d = tempdir().unwrap();
    let (provider, consumer) = fixture(d.path());
    let mut runtime = fs::read(provider).unwrap();
    runtime[8..11].copy_from_slice(b"AI\x02");
    let offset = u64::from_le_bytes(runtime[40..48].try_into().unwrap()) as usize
        + u16::from_le_bytes(runtime[58..60].try_into().unwrap()) as usize
            * u16::from_le_bytes(runtime[60..62].try_into().unwrap()) as usize;
    assert_eq!(offset, runtime.len());
    let mut squash = FilesystemWriter::default();
    squash
        .push_file(
            Cursor::new(fs::read(consumer).unwrap()),
            "/consumer.so",
            NodeHeader::default(),
        )
        .unwrap();
    let mut data = Cursor::new(Vec::new());
    squash.write(&mut data).unwrap();
    runtime.extend(data.into_inner());
    let img = d.path().join("fixture.AppImage");
    fs::write(&img, runtime).unwrap();
    let report = scan(&img, Version(2, 35, 0)).unwrap();
    assert_eq!(report.kind, "appimage-type2");
    assert_eq!(report.verdict(), Verdict::Blocked);
    assert_eq!(report.elf_files.len(), 2);
    assert_eq!(report.blockers()[0].path, "/consumer.so");
}
