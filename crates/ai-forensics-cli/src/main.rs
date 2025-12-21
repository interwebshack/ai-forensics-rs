use ai_forensics_core::{InspectionConfig, InspectionError};
use ai_forensics_format_registry::inspect_source;
use ai_forensics_io::LocalFileSource;
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use tracing::{debug, error, info};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "aifx", version, about = "AI Forensics CLI")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
    #[arg(short, long, action = clap::ArgAction::SetTrue)]
    verbose: bool,
}

#[derive(Subcommand)]
enum Commands {
    Inspect {
        #[arg(value_name = "FILE")]
        file: PathBuf,
        #[arg(long, value_enum, default_value = "text")]
        output: OutputFormat,
        #[arg(long, value_name = "PATH")]
        output_file: Option<PathBuf>,
    },
}

#[derive(Copy, Clone, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
    Html,
}

fn main() {
    let cli = Cli::parse();
    init_tracing(cli.verbose);

    if let Err(error) = run(cli) {
        render_cli_error(&error);
        std::process::exit(exit_code_for(&error));
    }
}

fn run(cli: Cli) -> Result<(), InspectionError> {
    let Some(command) = cli.command else {
        Cli::command()
            .print_help()
            .map_err(|error| InspectionError::Internal(format!("failed to render help: {}", error)))?;
        return Ok(());
    };

    match command {
        Commands::Inspect {
            file,
            output,
            output_file,
        } => {
            info!("inspect command invoked");
            debug!("input path: {}", file.display());
            let source = LocalFileSource::new(&file);
            let report = inspect_source(&source, &InspectionConfig::default())?;
            let rendered = render_report(&report, output)?;
            write_output(&rendered, output_file)?;
        }
    }

    Ok(())
}

fn render_report(
    report: &ai_forensics_core::InspectionReport,
    format: OutputFormat,
) -> Result<String, InspectionError> {
    match format {
        OutputFormat::Text => Ok(render_text(report)),
        OutputFormat::Json => serde_json::to_string_pretty(report)
            .map_err(|error| InspectionError::Internal(error.to_string())),
        OutputFormat::Sarif => Ok(render_sarif(report)),
        OutputFormat::Html => Ok(render_html(report)?),
    }
}

fn render_text(report: &ai_forensics_core::InspectionReport) -> String {
    let mut output = String::new();
    output.push_str(&format!("Format: {}\n", report.format));
    output.push_str(&format!(
        "Compatibility mode: {}\n",
        report.compatibility.mode
    ));
    output.push_str(&format!(
        "Minimum version: {}\n",
        report.compatibility.min_version
    ));
    output.push_str(&format!(
        "Total declared bytes: {}\n",
        report.total_declared_bytes
    ));
    output.push_str("Findings:\n");
    if report.findings.is_empty() {
        output.push_str("- none\n");
    } else {
        for finding in &report.findings {
            output.push_str(&format!(
                "- [{}] {}: {}\n",
                format_severity(&finding.severity),
                finding.code,
                finding.message
            ));
        }
    }
    output
}

fn render_sarif(report: &ai_forensics_core::InspectionReport) -> String {
    let results: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|finding| {
            serde_json::json!({
                "ruleId": finding.code,
                "level": severity_to_sarif(&finding.severity),
                "message": { "text": finding.message },
            })
        })
        .collect();

    let sarif = serde_json::json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AI Forensics",
                        "informationUri": "https://example.invalid/ai-forensics"
                    }
                },
                "results": results
            }
        ]
    });

    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".to_string())
}

fn render_html(report: &ai_forensics_core::InspectionReport) -> Result<String, InspectionError> {
    let json = serde_json::to_string(report)
        .map_err(|error| InspectionError::Internal(error.to_string()))?;

    Ok(format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>AI Forensics Report</title>\n<style>\nbody{{font-family:Arial, sans-serif; margin:2rem;}}\nheader{{margin-bottom:1rem;}}\n.badge{{display:inline-block; padding:0.2rem 0.5rem; border-radius:0.25rem; background:#333; color:#fff;}}\n.finding{{border:1px solid #ccc; padding:0.5rem; margin:0.5rem 0;}}\n</style>\n</head>\n<body>\n<header><h1>AI Forensics Report</h1></header>\n<section>\n<p><strong>Format:</strong> {}</p>\n<p><strong>Minimum version:</strong> {}</p>\n<p><strong>Total declared bytes:</strong> {}</p>\n</section>\n<section>\n<h2>Findings</h2>\n<div id=\"findings\"></div>\n</section>\n<script>\nconst report = {};\nconst container = document.getElementById('findings');\nif (!report.findings || report.findings.length === 0) {{\n  container.innerHTML = '<p>No findings.</p>';\n}} else {{\n  report.findings.forEach(f => {{\n    const div = document.createElement('div');\n    div.className = 'finding';\n    div.innerHTML = `<div><span class=\"badge\">${{f.severity}}</span> <strong>${{f.code}}</strong></div><div>${{f.message}}</div>`;\n    container.appendChild(div);\n  }});\n}}\n</script>\n</body>\n</html>",
        report.format,
        report.compatibility.min_version,
        report.total_declared_bytes,
        json
    ))
}

fn write_output(content: &str, path: Option<PathBuf>) -> Result<(), InspectionError> {
    match path {
        Some(path) => {
            fs::write(path, content).map_err(InspectionError::Io)?;
        }
        None => {
            let mut stdout = io::stdout();
            stdout.write_all(content.as_bytes()).map_err(InspectionError::Io)?;
        }
    }

    Ok(())
}

fn format_severity(severity: &ai_forensics_core::FindingSeverity) -> &'static str {
    match severity {
        ai_forensics_core::FindingSeverity::Info => "INFO",
        ai_forensics_core::FindingSeverity::Warning => "WARN",
        ai_forensics_core::FindingSeverity::Error => "ERROR",
    }
}

fn severity_to_sarif(severity: &ai_forensics_core::FindingSeverity) -> &'static str {
    match severity {
        ai_forensics_core::FindingSeverity::Info => "note",
        ai_forensics_core::FindingSeverity::Warning => "warning",
        ai_forensics_core::FindingSeverity::Error => "error",
    }
}

fn init_tracing(verbose: bool) {
    let filter = if verbose { "info" } else { "warn" };
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new(filter))
        .finish();
    let _ = tracing::subscriber::set_global_default(subscriber);
}

fn render_cli_error(error: &InspectionError) {
    match error {
        InspectionError::Io(io_error) if io_error.kind() == io::ErrorKind::NotFound => {
            eprintln!("error: file not found");
        }
        InspectionError::Io(io_error) => {
            eprintln!("error: {}", io_error);
        }
        InspectionError::InvalidFormat(message) => {
            eprintln!("error: invalid format: {}", message);
        }
        InspectionError::Unsupported(message) => {
            eprintln!("error: unsupported: {}", message);
        }
        InspectionError::Internal(message) => {
            eprintln!("error: internal: {}", message);
        }
    }

    error!("inspect failed: {}", error);
}

fn exit_code_for(error: &InspectionError) -> i32 {
    match error {
        InspectionError::InvalidFormat(_) => 2,
        InspectionError::Unsupported(_) => 3,
        InspectionError::Io(_) => 4,
        InspectionError::Internal(_) => 5,
    }
}
