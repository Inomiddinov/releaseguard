#![forbid(unsafe_code)]
//! Read-only AppImage/ELF compatibility inspection. This is not a runtime sandbox.
use anyhow::{Context, Result, bail};
use backhand::{FilesystemReader, InnerNode};
use goblin::elf::Elf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    str::FromStr,
};
use walkdir::WalkDir;

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const MAX_FILE: u64 = 256 * 1024 * 1024;
const MAX_IMAGE: u64 = 2 * 1024 * 1024 * 1024;
const MAX_TOTAL: u64 = 4 * 1024 * 1024 * 1024;
const MAX_ENTRIES: usize = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Version(pub u32, pub u32, pub u32);
impl FromStr for Version {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let parts: Vec<_> = s.split('.').collect();
        if !(2..=3).contains(&parts.len())
            || parts
                .iter()
                .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
        {
            bail!("expected major.minor[.patch], got {s:?}");
        }
        Ok(Self(
            parts[0].parse()?,
            parts[1].parse()?,
            parts.get(2).map(|p| p.parse()).transpose()?.unwrap_or(0),
        ))
    }
}
impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.2 == 0 {
            write!(f, "{}.{}", self.0, self.1)
        } else {
            write!(f, "{}.{}.{}", self.0, self.1, self.2)
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Requirement {
    pub version: Version,
    pub library: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub path: String,
    pub machine: u16,
    pub glibc: Vec<Requirement>,
}
impl Finding {
    pub fn maximum(&self) -> Option<Version> {
        self.glibc.iter().map(|x| x.version).max()
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub schema: u32,
    pub artifact: String,
    pub kind: String,
    pub sha256: Option<String>,
    pub baseline: Version,
    pub entries: usize,
    pub elf_files: Vec<Finding>,
    pub warnings: Vec<String>,
    pub bundled_glibc: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Blocked,
    Incomplete,
}
impl Verdict {
    pub fn code(self) -> i32 {
        match self {
            Self::Pass => 0,
            Self::Blocked => 1,
            Self::Incomplete => 2,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS (static GLIBC gate only)",
            Self::Blocked => "BLOCKED (GLIBC requirement exceeds baseline)",
            Self::Incomplete => "INCOMPLETE (review required)",
        }
    }
}
impl Report {
    pub fn maximum(&self) -> Option<Version> {
        self.elf_files.iter().filter_map(Finding::maximum).max()
    }
    pub fn blockers(&self) -> Vec<&Finding> {
        self.elf_files
            .iter()
            .filter(|f| f.maximum().is_some_and(|v| v > self.baseline))
            .collect()
    }
    pub fn verdict(&self) -> Verdict {
        if !self.warnings.is_empty() || self.elf_files.is_empty() || self.bundled_glibc {
            Verdict::Incomplete
        } else if !self.blockers().is_empty() {
            Verdict::Blocked
        } else {
            Verdict::Pass
        }
    }
}

pub fn inspect_elf(bytes: &[u8], path: &str) -> Result<Finding> {
    let elf = Elf::parse(bytes).context("invalid ELF metadata")?;
    let mut requirements = BTreeSet::new();
    // Only version *needs*, never free text or versions exported by the binary.
    if let Some(section) = &elf.verneed {
        for need in section.iter() {
            let library = elf
                .dynstrtab
                .get_at(need.vn_file)
                .context("invalid dependency name")?;
            for version in need.iter() {
                let name = elf
                    .dynstrtab
                    .get_at(version.vna_name)
                    .context("invalid version name")?;
                if let Some(numeric) = name.strip_prefix("GLIBC_") {
                    if numeric.starts_with(|c: char| c.is_ascii_digit()) {
                        requirements.insert(Requirement {
                            version: numeric.parse().context("invalid GLIBC version")?,
                            library: library.to_string(),
                        });
                    } else if numeric == "ABI_DT_RELR" {
                        // glibc 2.36 introduced DT_RELR support (GNU C Library NEWS).
                        requirements.insert(Requirement {
                            version: Version(2, 36, 0),
                            library: library.to_string(),
                        });
                    } else {
                        bail!("nonnumeric GLIBC requirement {name:?} needs manual review");
                    }
                }
            }
        }
    }
    Ok(Finding {
        path: path.to_string(),
        machine: elf.header.e_machine,
        glibc: requirements.into_iter().collect(),
    })
}
fn record(report: &mut Report, bytes: &[u8], path: &str) {
    if !bytes.starts_with(ELF_MAGIC) {
        return;
    }
    match inspect_elf(bytes, path) {
        Ok(f) => report.elf_files.push(f),
        Err(e) => report.warnings.push(format!("{path}: {e:#}")),
    }
}
fn looks_like_libc(path: &str) -> bool {
    Path::new(path).file_name().is_some_and(|s| {
        let s = s.to_string_lossy();
        s == "libc.so.6"
            || s.starts_with("ld-linux-")
            || (s.starts_with("libc-") && s.ends_with(".so"))
    })
}
fn stream_sha(path: &Path) -> Result<String> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut hash = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(format!("{:x}", hash.finalize()))
}
fn read_candidate<R: Read>(
    mut reader: R,
    len: u64,
    path: &str,
    report: &mut Report,
    total: &mut u64,
) -> Result<()> {
    if len < 4 {
        return Ok(());
    }
    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic)?;
    if &magic != ELF_MAGIC {
        return Ok(());
    }
    if len > MAX_FILE || total.checked_add(len).is_none_or(|n| n > MAX_TOTAL) {
        report
            .warnings
            .push(format!("{path}: ELF exceeds scan limits"));
        return Ok(());
    }
    *total += len;
    let mut bytes = Vec::with_capacity(len as usize);
    bytes.extend(magic);
    reader.take(len - 4).read_to_end(&mut bytes)?;
    if bytes.len() != len as usize {
        bail!("truncated ELF data");
    }
    record(report, &bytes, path);
    Ok(())
}
fn check_entry_limits(report: &mut Report) -> bool {
    if report.entries >= MAX_ENTRIES {
        report
            .warnings
            .push("Entry limit reached; scan incomplete".into());
        false
    } else {
        report.entries += 1;
        true
    }
}

/// Standard type-2 AppImage offset is the end of the outer ELF section header table.
/// Refuse nonstandard and malformed images instead of searching arbitrary magic bytes.
pub fn appimage_offset(header: &[u8], file_len: u64) -> Result<u64> {
    if header.len() < 64
        || !header.starts_with(ELF_MAGIC)
        || &header[8..11] != b"AI\x02"
        || header[5] != 1
    {
        bail!("expected little-endian type-2 AppImage");
    }
    let u16_at = |i: usize| u16::from_le_bytes(header[i..i + 2].try_into().unwrap()) as u64;
    let (offset, count, size) = match header[4] {
        1 => (
            u32::from_le_bytes(header[32..36].try_into().unwrap()) as u64,
            u16_at(48),
            u16_at(46),
        ),
        2 => (
            u64::from_le_bytes(header[40..48].try_into().unwrap()),
            u16_at(60),
            u16_at(58),
        ),
        _ => bail!("unknown ELF class"),
    };
    let expected_size = if header[4] == 1 { 40 } else { 64 };
    if count == 0 || size != expected_size || offset < 64 {
        bail!("unsupported ELF section table");
    }
    let end = offset
        .checked_add(count.checked_mul(size).context("section table overflow")?)
        .context("section offset overflow")?;
    if end > MAX_FILE || end.checked_add(96).is_none_or(|n| n > file_len) {
        bail!("invalid or excessive AppImage runtime offset");
    }
    Ok(end)
}
fn scan_image(
    path: &Path,
    file: &mut File,
    len: u64,
    header: &[u8],
    report: &mut Report,
) -> Result<()> {
    let off = appimage_offset(header, len)?;
    file.seek(SeekFrom::Start(off))?;
    let mut magic = [0; 4];
    file.read_exact(&mut magic)?;
    if &magic != b"hsqs" {
        bail!("SquashFS magic missing at ELF table end; unsupported image");
    }
    report.kind = "appimage-type2".into();
    let mut total = 0;
    file.seek(SeekFrom::Start(0))?;
    read_candidate(
        file.take(off),
        off,
        "<AppImage runtime>",
        report,
        &mut total,
    )?;
    let fs = FilesystemReader::from_reader_with_offset(BufReader::new(File::open(path)?), off)
        .context("unable to parse embedded SquashFS")?;
    for n in fs.files() {
        if !check_entry_limits(report) {
            break;
        }
        let name = n.fullpath.to_string_lossy();
        if looks_like_libc(&name) {
            report.bundled_glibc = true;
        }
        if let InnerNode::File(f) = &n.inner
            && let Err(e) = read_candidate(
                fs.file(f).reader(),
                f.file_len() as u64,
                &name,
                report,
                &mut total,
            )
        {
            report.warnings.push(format!("{name}: {e:#}"));
        }
    }
    Ok(())
}
fn scan_directory(path: &Path, report: &mut Report) {
    let mut total = 0;
    for entry in WalkDir::new(path).follow_links(false).sort_by_file_name() {
        if !check_entry_limits(report) {
            break;
        }
        let e = match entry {
            Ok(e) => e,
            Err(e) => {
                report.warnings.push(e.to_string());
                continue;
            }
        };
        let p = e.path();
        let name = p.strip_prefix(path).unwrap_or(p).to_string_lossy();
        if looks_like_libc(&name) {
            report.bundled_glibc = true;
        }
        if !e.file_type().is_file() {
            continue;
        }
        let result = (|| -> Result<()> {
            let file = File::open(p)?;
            let len = file.metadata()?.len();
            read_candidate(BufReader::new(file), len, &name, report, &mut total)
        })();
        if let Err(e) = result {
            report.warnings.push(format!("{name}: {e:#}"));
        }
    }
}
pub fn scan(path: &Path, baseline: Version) -> Result<Report> {
    let mut report = Report {
        schema: 1,
        artifact: path
            .file_name()
            .unwrap_or(path.as_os_str())
            .to_string_lossy()
            .into_owned(),
        kind: "directory".into(),
        sha256: None,
        baseline,
        entries: 0,
        elf_files: Vec::new(),
        warnings: Vec::new(),
        bundled_glibc: false,
    };
    let metadata = fs::symlink_metadata(path)?;
    if metadata.is_dir() {
        scan_directory(path, &mut report);
    } else if metadata.is_file() {
        let len = metadata.len();
        if len > MAX_IMAGE {
            bail!("file exceeds 2 GiB scan limit");
        }
        let mut file = File::open(path)?;
        let mut header = [0; 64];
        let n = len.min(64) as usize;
        file.read_exact(&mut header[..n])?;
        if n < 4 || !header.starts_with(ELF_MAGIC) {
            bail!("not an ELF or type-2 AppImage");
        }
        report.sha256 = Some(stream_sha(path)?);
        if n >= 11 && &header[8..11] == b"AI\x02" {
            scan_image(path, &mut file, len, &header, &mut report)?;
        } else {
            report.kind = "elf".into();
            report.entries = 1;
            file.seek(SeekFrom::Start(0))?;
            read_candidate(
                BufReader::new(file),
                len,
                &report.artifact.clone(),
                &mut report,
                &mut 0,
            )?;
        }
    } else {
        bail!("input must be a regular file or directory; symlinks/devices are not followed");
    }
    report.elf_files.sort_by(|a, b| a.path.cmp(&b.path));
    report.warnings.sort();
    Ok(report)
}
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '�' } else { c })
        .collect()
}
fn markdown(s: &str) -> String {
    clean(s)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('|', "&#124;")
        .replace('`', "&#96;")
        .replace('[', "&#91;")
        .replace(']', "&#93;")
        .replace('\\', "&#92;")
}
fn shown(v: Option<Version>) -> String {
    v.map(|v| v.to_string())
        .unwrap_or_else(|| "none observed".into())
}
pub fn render(report: &Report, md: bool) -> String {
    let f = if md { markdown } else { clean };
    let mut out = format!(
        "{}ReleaseGuard — {}\n\n{}\nBaseline: GLIBC {}\nHighest observed requirement: {}\nELF files: {} | Entries: {} | Above baseline: {}\n",
        if md { "# " } else { "" },
        f(&report.artifact),
        report.verdict().label(),
        report.baseline,
        shown(report.maximum()),
        report.elf_files.len(),
        report.entries,
        report.blockers().len()
    );
    if let Some(hash) = &report.sha256 {
        out.push_str(&format!("SHA-256: {hash}\n"));
    }
    if report.bundled_glibc {
        out.push_str("Bundled libc/loader detected: host compatibility needs manual review.\n");
    }
    if md {
        out.push_str("\n| ELF path | Highest GLIBC | Dependency |\n|---|---|---|\n");
    }
    for file in report.blockers() {
        let max = file.maximum().unwrap();
        let libs = file
            .glibc
            .iter()
            .filter(|r| r.version == max)
            .map(|r| f(&r.library))
            .collect::<Vec<_>>()
            .join(", ");
        if md {
            out.push_str(&format!("| {} | {} | {} |\n", f(&file.path), max, libs));
        } else {
            out.push_str(&format!(
                "  {} requires GLIBC {} ({})\n",
                f(&file.path),
                max,
                libs
            ));
        }
    }
    for w in &report.warnings {
        out.push_str(&format!("\nWarning: {}\n", f(w)));
    }
    out.push_str("\nStatic result only: loader paths, architecture, other libraries, GUI startup and hardware functionality are not validated.\n");
    out
}
#[derive(Debug, Serialize)]
pub struct Comparison {
    pub baseline: Version,
    pub old_maximum: Option<Version>,
    pub new_maximum: Option<Version>,
    pub introduced_blockers: Vec<String>,
    pub resolved_blockers: Vec<String>,
    pub changed_requirements: Vec<(String, Option<Version>, Option<Version>)>,
    pub new_verdict: String,
}
pub fn compare(old: &Report, new: &Report) -> Result<Comparison> {
    if old.schema != 1 || new.schema != 1 {
        bail!("unsupported report schema");
    }
    if old.baseline != new.baseline {
        bail!("reports must use the same baseline");
    }
    let old_b: BTreeSet<_> = old.blockers().iter().map(|x| x.path.clone()).collect();
    let new_b: BTreeSet<_> = new.blockers().iter().map(|x| x.path.clone()).collect();
    let a: BTreeMap<_, _> = old
        .elf_files
        .iter()
        .map(|f| (f.path.clone(), f.maximum()))
        .collect();
    let b: BTreeMap<_, _> = new
        .elf_files
        .iter()
        .map(|f| (f.path.clone(), f.maximum()))
        .collect();
    let keys: BTreeSet<_> = a.keys().chain(b.keys()).cloned().collect();
    let changed_requirements = keys
        .into_iter()
        .filter_map(|k| {
            let x = a.get(&k).copied().flatten();
            let y = b.get(&k).copied().flatten();
            (x != y).then_some((k, x, y))
        })
        .collect();
    Ok(Comparison {
        baseline: old.baseline,
        old_maximum: old.maximum(),
        new_maximum: new.maximum(),
        introduced_blockers: new_b.difference(&old_b).cloned().collect(),
        resolved_blockers: old_b.difference(&new_b).cloned().collect(),
        changed_requirements,
        new_verdict: new.verdict().label().into(),
    })
}
pub fn read_report(path: &PathBuf) -> Result<Report> {
    if fs::metadata(path)?.len() > 32 * 1024 * 1024 {
        bail!("report exceeds 32 MiB");
    }
    Ok(serde_json::from_reader(BufReader::new(File::open(path)?))?)
}
