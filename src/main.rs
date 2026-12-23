use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use releaseguard::{Version, compare, read_report, render, scan};
use std::{
    fs::OpenOptions,
    io::{self, Write},
    path::PathBuf,
};
#[derive(Parser)]
#[command(
    version,
    about,
    long_about = "Inspect symbol version requirements without executing or mounting Linux artifacts. A passing static gate does not guarantee runtime compatibility."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Markdown,
}
#[derive(Subcommand)]
enum Command {
    /// Inspect a type-2 AppImage, regular ELF, or extracted directory.
    Scan {
        input: PathBuf,
        #[arg(long, default_value = "2.35")]
        max_glibc: Version,
        #[arg(long, value_enum, default_value = "text")]
        format: Format,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Render an existing JSON report without rescanning an artifact.
    Report {
        input: PathBuf,
        #[arg(long, value_enum, default_value = "markdown")]
        format: Format,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Compare two JSON scan reports with the same target GLIBC.
    Compare {
        old: PathBuf,
        new: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}
fn emit(s: &str, output: Option<PathBuf>) -> Result<()> {
    if let Some(p) = output {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(p)?
            .write_all(s.as_bytes())?;
    } else {
        io::stdout().lock().write_all(s.as_bytes())?;
    }
    Ok(())
}
fn json_report(report: &releaseguard::Report) -> Result<String> {
    let mut value = serde_json::to_value(report)?;
    value["summary"] = serde_json::json!({"verdict":report.verdict().label(),"exit_code":report.verdict().code(),"maximum_glibc":report.maximum().map(|v|v.to_string()),"elf_count":report.elf_files.len(),"blocker_count":report.blockers().len()});
    Ok(serde_json::to_string_pretty(&value)? + "\n")
}
fn run() -> Result<i32> {
    match Cli::parse().command {
        Command::Scan {
            input,
            max_glibc,
            format,
            output,
        } => {
            let report = scan(&input, max_glibc)?;
            let code = report.verdict().code();
            let s = match format {
                Format::Json => json_report(&report)?,
                Format::Text => render(&report, false),
                Format::Markdown => render(&report, true),
            };
            emit(&s, output)?;
            Ok(code)
        }
        Command::Report {
            input,
            format,
            output,
        } => {
            let report = read_report(&input)?;
            let code = report.verdict().code();
            let s = match format {
                Format::Json => json_report(&report)?,
                Format::Text => render(&report, false),
                Format::Markdown => render(&report, true),
            };
            emit(&s, output)?;
            Ok(code)
        }
        Command::Compare { old, new, output } => {
            let old = read_report(&old)?;
            let new = read_report(&new)?;
            let result = compare(&old, &new)?;
            emit(&(serde_json::to_string_pretty(&result)? + "\n"), output)?;
            Ok(new.verdict().code())
        }
    }
}
fn main() {
    match std::panic::catch_unwind(run) {
        Ok(Ok(code)) => std::process::exit(code),
        Ok(Err(e)) => {
            eprintln!("releaseguard: {e:#}");
            std::process::exit(2)
        }
        Err(_) => {
            eprintln!("releaseguard: parser failed; scan incomplete");
            std::process::exit(2)
        }
    }
}
