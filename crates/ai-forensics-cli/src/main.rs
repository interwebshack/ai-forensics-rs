use ai_forensics_core::{BytesFormat, InspectionConfig, InspectionError, InspectionOptions};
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
        #[arg(long, action = clap::ArgAction::SetTrue)]
        show_contents: bool,
        #[arg(long, action = clap::ArgAction::SetTrue)]
        show_bytes: bool,
        #[arg(long, action = clap::ArgAction::SetTrue)]
        show_tree: bool,
        #[arg(long, action = clap::ArgAction::SetTrue)]
        coverage: bool,
        #[arg(long, value_enum, default_value = "hex")]
        bytes_format: BytesFormatArg,
    },
}

#[derive(Copy, Clone, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
    Html,
}

#[derive(Copy, Clone, ValueEnum)]
enum BytesFormatArg {
    Hex,
    Base64,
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
        Cli::command().print_help().map_err(|error| {
            InspectionError::Internal(format!("failed to render help: {}", error))
        })?;
        return Ok(());
    };

    match command {
        Commands::Inspect {
            file,
            output,
            output_file,
            show_contents,
            show_bytes,
            show_tree,
            coverage,
            bytes_format,
        } => {
            info!("inspect command invoked");
            debug!("input path: {}", file.display());
            let source = LocalFileSource::new(&file);
            if matches!(output, OutputFormat::Sarif)
                && (show_contents || show_bytes || show_tree || coverage)
            {
                info!("content display options are ignored for SARIF output");
            }
            let options =
                build_options(show_contents, show_bytes, show_tree, coverage, bytes_format);
            let report = inspect_source(&source, &InspectionConfig::default(), &options)?;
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

    if let Some(contents) = &report.contents {
        output.push_str("Header JSON:\n");
        if let Ok(json) = serde_json::to_string_pretty(&contents.header) {
            output.push_str(&json);
            output.push('\n');
        }
        output.push_str("Tensor metadata:\n");
        for tensor in &contents.tensors {
            output.push_str(&format!(
                "- {} dtype={} shape={:?} offsets=[{}, {}] bytes={}\n",
                tensor.name,
                tensor.dtype,
                tensor.shape,
                tensor.data_offsets[0],
                tensor.data_offsets[1],
                tensor.byte_len
            ));
            if let Some(bytes) = &tensor.bytes {
                output.push_str(&format!("  data: {}\n", bytes));
            }
            if tensor.truncated.unwrap_or(false) {
                output.push_str("  data: truncated\n");
            }
        }
    }

    if let Some(tree) = &report.tree {
        output.push_str("Tensor tree:\n");
        render_tree_text(tree, 0, &mut output);
    }

    if let Some(coverage) = &report.coverage {
        output.push_str("Address coverage:\n");
        output.push_str(&format!("  file bytes: {}\n", coverage.file_len));
        output.push_str(&format!("  covered bytes: {}\n", coverage.covered_bytes));
        output.push_str(&format!("  full coverage: {}\n", coverage.full_coverage));
        output.push_str(&format!("  overlaps: {}\n", coverage.overlaps));
        output.push_str("  ranges:\n");
        for range in &coverage.ranges {
            output.push_str(&format!(
                "    - {} [{}..{}]\n",
                range.name, range.start, range.end
            ));
        }
        if !coverage.gaps.is_empty() {
            output.push_str("  gaps:\n");
            for gap in &coverage.gaps {
                output.push_str(&format!(
                    "    - {} [{}..{}]\n",
                    gap.name, gap.start, gap.end
                ));
            }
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

    let mut html = String::new();
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    html.push_str("<title>AI Forensics Report</title>\n<style>\n");
    html.push_str("body{font-family:Arial, sans-serif; margin:2rem;}\n");
    html.push_str("header{margin-bottom:1rem;}\n");
    html.push_str(".badge{display:inline-block; padding:0.2rem 0.5rem; border-radius:0.25rem; background:#333; color:#fff;}\n");
    html.push_str(".finding{border:1px solid #ccc; padding:0.5rem; margin:0.5rem 0;}\n");
    html.push_str("pre{background:#f5f5f5; padding:0.5rem; overflow:auto;}\n");
    html.push_str(
        "</style>\n</head>\n<body>\n<header><h1>AI Forensics Report</h1></header>\n<section>\n",
    );
    html.push_str(&format!(
        "<p><strong>Format:</strong> {}</p>\n",
        report.format
    ));
    html.push_str(&format!(
        "<p><strong>Minimum version:</strong> {}</p>\n",
        report.compatibility.min_version
    ));
    html.push_str(&format!(
        "<p><strong>Total declared bytes:</strong> {}</p>\n",
        report.total_declared_bytes
    ));
    html.push_str(
        "</section>\n<section>\n<h2>Findings</h2>\n<div id=\"findings\"></div>\n</section>\n",
    );
    html.push_str("<section id=\"contents\" style=\"display:none;\">\n<h2>Contents</h2>\n<h3>Header JSON</h3>\n<pre id=\"header-json\"></pre>\n<h3>Tensor metadata</h3>\n<pre id=\"tensor-metadata\"></pre>\n</section>\n");
    html.push_str("<section id=\"tree\" style=\"display:none;\">\n<h2>Tensor tree</h2>\n<pre id=\"tensor-tree\"></pre>\n</section>\n");
    html.push_str("<section id=\"coverage\" style=\"display:none;\">\n<h2>Address coverage</h2>\n<pre id=\"coverage-text\"></pre>\n</section>\n");
    html.push_str("<script>\n");
    html.push_str("const report = ");
    html.push_str(&json);
    html.push_str(";\n");
    html.push_str(
        "const container = document.getElementById('findings');\n\
if (!report.findings || report.findings.length === 0) {\n\
  container.innerHTML = '<p>No findings.</p>';\n\
} else {\n\
  report.findings.forEach(f => {\n\
    const div = document.createElement('div');\n\
    div.className = 'finding';\n\
    div.innerHTML = `<div><span class=\"badge\">${f.severity}</span> <strong>${f.code}</strong></div><div>${f.message}</div>`;\n\
    container.appendChild(div);\n\
  });\n\
}\n",
    );
    html.push_str(
        "if (report.contents) {\n\
  document.getElementById('contents').style.display = 'block';\n\
  document.getElementById('header-json').textContent = JSON.stringify(report.contents.header, null, 2);\n\
  const lines = report.contents.tensors.map(t => `- ${t.name} dtype=${t.dtype} shape=${JSON.stringify(t.shape)} offsets=[${t.data_offsets[0]}, ${t.data_offsets[1]}] bytes=${t.byte_len}`);\n\
  if (report.contents.tensors.some(t => t.bytes)) {\n\
    report.contents.tensors.forEach(t => {\n\
      if (t.bytes) {\n\
        lines.push(`  data: ${t.bytes}`);\n\
      }\n\
      if (t.truncated) {\n\
        lines.push('  data: truncated');\n\
      }\n\
    });\n\
  }\n\
  document.getElementById('tensor-metadata').textContent = lines.join('\\n');\n\
}\n",
    );
    html.push_str(
        "if (report.tree) {\n\
  document.getElementById('tree').style.display = 'block';\n\
  document.getElementById('tensor-tree').textContent = renderTree(report.tree, 0);\n\
}\n",
    );
    html.push_str(
        "if (report.coverage) {\n\
  document.getElementById('coverage').style.display = 'block';\n\
  const cov = report.coverage;\n\
  const lines = [];\n\
  lines.push(`file bytes: ${cov.file_len}`);\n\
  lines.push(`covered bytes: ${cov.covered_bytes}`);\n\
  lines.push(`full coverage: ${cov.full_coverage}`);\n\
  lines.push(`overlaps: ${cov.overlaps}`);\n\
  lines.push('ranges:');\n\
  cov.ranges.forEach(r => lines.push(`  - ${r.name} [${r.start}..${r.end}]`));\n\
  if (cov.gaps && cov.gaps.length > 0) {\n\
    lines.push('gaps:');\n\
    cov.gaps.forEach(g => lines.push(`  - ${g.name} [${g.start}..${g.end}]`));\n\
  }\n\
  document.getElementById('coverage-text').textContent = lines.join('\\n');\n\
}\n",
    );
    html.push_str(
        "function renderTree(nodes, indent) {\n\
  let out = '';\n\
  const pad = '  '.repeat(indent);\n\
  nodes.forEach(n => {\n\
    out += `${pad}${n.name}(${n.count})\\n`;\n\
    if (n.children && n.children.length > 0) {\n\
      out += renderTree(n.children, indent + 1);\n\
    }\n\
  });\n\
  return out;\n\
}\n",
    );
    html.push_str("</script>\n</body>\n</html>");
    Ok(html)
}

fn write_output(content: &str, path: Option<PathBuf>) -> Result<(), InspectionError> {
    match path {
        Some(path) => {
            fs::write(path, content).map_err(InspectionError::Io)?;
        }
        None => {
            let mut stdout = io::stdout();
            stdout
                .write_all(content.as_bytes())
                .map_err(InspectionError::Io)?;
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

fn render_tree_text(nodes: &[ai_forensics_core::TreeNode], indent: usize, output: &mut String) {
    let pad = "  ".repeat(indent);
    for node in nodes {
        output.push_str(&format!("{}{}({})\n", pad, node.name, node.count));
        if !node.children.is_empty() {
            render_tree_text(&node.children, indent + 1, output);
        }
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

fn build_options(
    show_contents: bool,
    show_bytes: bool,
    show_tree: bool,
    coverage: bool,
    bytes_format: BytesFormatArg,
) -> InspectionOptions {
    let mut options = InspectionOptions::default();
    options.include_contents = show_contents || show_bytes;
    options.include_bytes = show_bytes;
    options.include_tree = show_tree;
    options.include_coverage = coverage;
    options.bytes_format = match bytes_format {
        BytesFormatArg::Hex => BytesFormat::Hex,
        BytesFormatArg::Base64 => BytesFormat::Base64,
    };
    options
}
