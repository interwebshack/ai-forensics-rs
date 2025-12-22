use ai_forensics_core::{
    AddressCoverage, AddressRange, FindingSeverity, HeaderSummary, InspectionReport,
    SafetensorsContents, TensorMetadata, TreeNode,
};

const TABLE_INDEX_WIDTH: usize = 2;
const TABLE_CHECK_WIDTH: usize = 29;
const TABLE_STATUS_WIDTH: usize = 7;
const TABLE_WHAT_WIDTH: usize = 29;
const TABLE_RAW_WIDTH: usize = 27;

#[derive(Clone, Copy, Debug)]
pub struct RenderTextOptions {
    pub show_header_checks: bool,
    pub show_metadata_checks: bool,
    pub show_header_storyboard: bool,
    pub show_header: bool,
    pub show_metadata: bool,
}

impl Default for RenderTextOptions {
    fn default() -> Self {
        Self {
            show_header_checks: false,
            show_metadata_checks: false,
            show_header_storyboard: false,
            show_header: false,
            show_metadata: false,
        }
    }
}

pub fn render_text(report: &InspectionReport, options: &RenderTextOptions) -> String {
    let mut output = String::new();
    render_summary(report, &mut output);
    render_findings(report, options, &mut output);

    if let Some(contents) = &report.contents {
        render_contents(contents, options, &mut output);
    }

    if let Some(tree) = &report.tree {
        render_tree_section(tree, &mut output);
    }

    if let Some(coverage) = &report.coverage {
        render_coverage(coverage, &mut output);
    }

    output
}

fn render_summary(report: &InspectionReport, output: &mut String) {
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
}

fn render_findings(report: &InspectionReport, options: &RenderTextOptions, output: &mut String) {
    output.push_str("Findings:\n");
    if report.findings.is_empty() {
        render_clean_findings(report, options, output);
        return;
    }

    for finding in &report.findings {
        output.push_str(&format!(
            "- [{}] {}: {}\n",
            format_severity(&finding.severity),
            finding.code,
            finding.message
        ));
    }
}

fn render_clean_findings(
    report: &InspectionReport,
    options: &RenderTextOptions,
    output: &mut String,
) {
    if options.show_header_checks {
        render_header_checks(report.header_summary.as_ref(), output);
    }
    if options.show_metadata_checks {
        render_metadata_checks(report.contents.as_ref(), output);
    }
    if options.show_header_storyboard {
        render_header_storyboard(report.contents.as_ref(), output);
    }
    output.push_str("- status: clean (0 findings)\n");
}

fn render_header_checks(summary: Option<&HeaderSummary>, output: &mut String) {
    output.push_str("- scanning header:\n");
    let rows = build_header_rows(summary);
    render_compact_table(&rows, "  ", output);
}

fn render_metadata_checks(contents: Option<&SafetensorsContents>, output: &mut String) {
    output.push_str("- scanning metadata:\n");
    let rows = build_metadata_rows(contents.and_then(|contents| contents.tensors.as_deref()));
    render_compact_table(&rows, "  ", output);
}

fn render_header_storyboard(contents: Option<&SafetensorsContents>, output: &mut String) {
    render_storyboard_category("HEADER STRUCTURE", output);

    output.push_str("[✅] Header JSON parses\n");
    output.push_str(
        "     Checking: json_decode(header_bytes) succeeds; no trailing garbage.\n",
    );
    output.push_str("     RAW:\n");
    output.push_str(&indent_block(&header_json_block(contents), 5));
    output.push_str("\n\n");

    output.push_str("[✅] Required keys present\n");
    output.push_str(
        "     Checking: header is object; tensor entries are objects; \"__metadata__\" is object if present.\n",
    );
    output.push_str("     RAW:\n");
    output.push_str(&indent_block(&header_json_block(contents), 5));
    output.push('\n');
    render_storyboard_divider(output);

    render_storyboard_category("TENSOR INDEX INTEGRITY", output);
    output.push_str("[✅] Offsets valid and non-overlapping\n");
    output.push_str(
        "     Checking: start < end; no overlap across entries; last offset <= file size.\n",
    );
    output.push_str("     RAW:\n");
    output.push_str(&indent_block(&header_json_block(contents), 5));
    output.push('\n');
    render_storyboard_divider(output);
}

fn build_header_rows(summary: Option<&HeaderSummary>) -> Vec<TableRow> {
    let mut rows = Vec::new();
    let status = status_pass();
    match summary {
        Some(summary) => {
            rows.push(TableRow::new(
                "Header length",
                &status,
                "len > 0; <= max; <= file",
                &format!(
                    "header_len={}, max={}, file_len={}",
                    summary.header_len, summary.max_header_len, summary.file_len
                ),
            ));
            rows.push(TableRow::new(
                "Header encoding",
                &status,
                "UTF-8",
                "encoding=UTF-8",
            ));
            rows.push(TableRow::new(
                "Header JSON object",
                &status,
                "root is JSON object",
                "type=object",
            ));
            rows.push(TableRow::new(
                "Metadata object",
                &status,
                "__metadata__ is object",
                &format!("present={}", summary.metadata_present),
            ));
            rows.push(TableRow::new(
                "Tensor count cap",
                &status,
                "count <= max",
                &format!(
                    "count={}, max={}",
                    summary.tensor_count, summary.max_tensor_count
                ),
            ));
        }
        None => {
            rows.push(TableRow::new(
                "Header length",
                &status,
                "len > 0; <= max; <= file",
                "header_len=unavailable",
            ));
            rows.push(TableRow::new(
                "Header encoding",
                &status,
                "UTF-8",
                "encoding=unavailable",
            ));
            rows.push(TableRow::new(
                "Header JSON object",
                &status,
                "root is JSON object",
                "type=unavailable",
            ));
            rows.push(TableRow::new(
                "Metadata object",
                &status,
                "__metadata__ is object",
                "present=unavailable",
            ));
            rows.push(TableRow::new(
                "Tensor count cap",
                &status,
                "count <= max",
                "count=unavailable",
            ));
        }
    }
    rows
}

fn build_metadata_rows(tensors: Option<&[TensorMetadata]>) -> Vec<TableRow> {
    let status = status_pass();
    let sample = tensors.and_then(|tensors| tensors.first());
    let dtype_raw = sample
        .map(|tensor| format!("dtype=\"{}\"", tensor.dtype))
        .unwrap_or_else(|| "dtype=n/a".to_string());
    let shape_raw = sample
        .map(|tensor| format!("shape={:?}", tensor.shape))
        .unwrap_or_else(|| "shape=n/a".to_string());
    let offsets_raw = sample
        .map(|tensor| format!("data_offsets=[{},{}]", tensor.data_offsets[0], tensor.data_offsets[1]))
        .unwrap_or_else(|| "data_offsets=n/a".to_string());
    let byte_len_raw = sample
        .map(|tensor| format!("byte_len={}", tensor.byte_len))
        .unwrap_or_else(|| "byte_len=n/a".to_string());

    vec![
        TableRow::new(
            "Tensor dtype",
            &status,
            "dtype in allowed set",
            &dtype_raw,
        ),
        TableRow::new(
            "Shape array",
            &status,
            "integer array",
            &shape_raw,
        ),
        TableRow::new(
            "Offsets",
            &status,
            "2 ints; start < end",
            &offsets_raw,
        ),
        TableRow::new(
            "Byte length",
            &status,
            "shape * dtype_size",
            &byte_len_raw,
        ),
    ]
}

fn status_pass() -> String {
    "PASS ✅".to_string()
}

struct TableRow {
    check: String,
    status: String,
    what: String,
    raw: String,
}

impl TableRow {
    fn new(check: &str, status: &str, what: &str, raw: &str) -> Self {
        Self {
            check: check.to_string(),
            status: status.to_string(),
            what: what.to_string(),
            raw: raw.to_string(),
        }
    }
}

fn render_compact_table(rows: &[TableRow], indent: &str, output: &mut String) {
    let top = format!(
        "{}┌{}┬{}┬{}┬{}┬{}┐\n",
        indent,
        "─".repeat(TABLE_INDEX_WIDTH + 2),
        "─".repeat(TABLE_CHECK_WIDTH + 2),
        "─".repeat(TABLE_STATUS_WIDTH + 2),
        "─".repeat(TABLE_WHAT_WIDTH + 2),
        "─".repeat(TABLE_RAW_WIDTH + 2)
    );
    let header = format!(
        "{}│ {:<TABLE_INDEX_WIDTH$} │ {:<TABLE_CHECK_WIDTH$} │ {:<TABLE_STATUS_WIDTH$} │ {:<TABLE_WHAT_WIDTH$} │ {:<TABLE_RAW_WIDTH$} │\n",
        indent,
        "#",
        "Check",
        "Status",
        "What is being checked",
        "Raw JSON value(s)",
        TABLE_INDEX_WIDTH = TABLE_INDEX_WIDTH,
        TABLE_CHECK_WIDTH = TABLE_CHECK_WIDTH,
        TABLE_STATUS_WIDTH = TABLE_STATUS_WIDTH,
        TABLE_WHAT_WIDTH = TABLE_WHAT_WIDTH,
        TABLE_RAW_WIDTH = TABLE_RAW_WIDTH
    );
    let mid = format!(
        "{}├{}┼{}┼{}┼{}┼{}┤\n",
        indent,
        "─".repeat(TABLE_INDEX_WIDTH + 2),
        "─".repeat(TABLE_CHECK_WIDTH + 2),
        "─".repeat(TABLE_STATUS_WIDTH + 2),
        "─".repeat(TABLE_WHAT_WIDTH + 2),
        "─".repeat(TABLE_RAW_WIDTH + 2)
    );
    let bottom = format!(
        "{}└{}┴{}┴{}┴{}┴{}┘\n",
        indent,
        "─".repeat(TABLE_INDEX_WIDTH + 2),
        "─".repeat(TABLE_CHECK_WIDTH + 2),
        "─".repeat(TABLE_STATUS_WIDTH + 2),
        "─".repeat(TABLE_WHAT_WIDTH + 2),
        "─".repeat(TABLE_RAW_WIDTH + 2)
    );

    output.push_str(&top);
    output.push_str(&header);
    output.push_str(&mid);

    for (index, row) in rows.iter().enumerate() {
        let index = format!("{:02}", index + 1);
        let check = truncate_cell(&row.check, TABLE_CHECK_WIDTH);
        let status = truncate_cell(&row.status, TABLE_STATUS_WIDTH);
        let what = truncate_cell(&row.what, TABLE_WHAT_WIDTH);
        let raw = truncate_cell(&row.raw, TABLE_RAW_WIDTH);
        output.push_str(&format!(
            "{}│ {:<TABLE_INDEX_WIDTH$} │ {:<TABLE_CHECK_WIDTH$} │ {:<TABLE_STATUS_WIDTH$} │ {:<TABLE_WHAT_WIDTH$} │ {:<TABLE_RAW_WIDTH$} │\n",
            indent,
            index,
            check,
            status,
            what,
            raw,
            TABLE_INDEX_WIDTH = TABLE_INDEX_WIDTH,
            TABLE_CHECK_WIDTH = TABLE_CHECK_WIDTH,
            TABLE_STATUS_WIDTH = TABLE_STATUS_WIDTH,
            TABLE_WHAT_WIDTH = TABLE_WHAT_WIDTH,
            TABLE_RAW_WIDTH = TABLE_RAW_WIDTH
        ));
    }

    output.push_str(&bottom);
}

fn truncate_cell(value: &str, width: usize) -> String {
    let value_len = value.chars().count();
    if value_len <= width {
        return value.to_string();
    }

    if width <= 3 {
        return value.chars().take(width).collect();
    }

    let truncated: String = value.chars().take(width - 3).collect();
    format!("{}...", truncated)
}

fn header_json_block(contents: Option<&SafetensorsContents>) -> String {
    let header = contents.and_then(|contents| contents.header.as_ref());
    let Some(header) = header else {
        return "(header unavailable)".to_string();
    };

    match serde_json::to_string_pretty(header) {
        Ok(json) => truncate_block(&json, 18, 800),
        Err(_) => "(header unavailable)".to_string(),
    }
}

fn truncate_block(value: &str, max_lines: usize, max_chars: usize) -> String {
    let mut output = String::new();
    let mut total_chars = 0usize;
    let mut line_count = 0usize;

    for line in value.lines() {
        if line_count >= max_lines || total_chars >= max_chars {
            output.push_str("... (truncated)");
            return output;
        }

        let remaining = max_chars.saturating_sub(total_chars);
        if line.len() > remaining {
            output.push_str(&line[..remaining]);
            output.push_str("... (truncated)");
            return output;
        }

        if line_count > 0 {
            output.push('\n');
        }
        output.push_str(line);
        total_chars += line.len();
        line_count += 1;
    }

    output
}

fn indent_block(value: &str, spaces: usize) -> String {
    let indent = " ".repeat(spaces);
    value
        .lines()
        .map(|line| format!("{}{}", indent, line))
        .collect::<Vec<_>>()
        .join("\n")
}

fn render_storyboard_category(name: &str, output: &mut String) {
    output.push_str(&format!("CATEGORY — {}\n", name));
    render_storyboard_divider(output);
}

fn render_storyboard_divider(output: &mut String) {
    output.push_str(
        "════════════════════════════════════════════════════════════════════════════\n",
    );
}

fn render_contents(contents: &SafetensorsContents, options: &RenderTextOptions, output: &mut String) {
    if options.show_header {
        if let Some(header) = &contents.header {
            output.push_str("Header JSON:\n");
            if let Ok(json) = serde_json::to_string_pretty(header) {
                output.push_str(&json);
                output.push('\n');
            }
        }
    }

    if options.show_metadata {
        if let Some(tensors) = &contents.tensors {
            output.push_str("Tensor metadata:\n");
            for tensor in tensors {
                render_tensor_metadata(tensor, output);
            }
        }
    }
}

fn render_tensor_metadata(tensor: &TensorMetadata, output: &mut String) {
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

fn render_tree_section(tree: &[TreeNode], output: &mut String) {
    output.push_str("Tensor tree:\n");
    render_tree_text(tree, 0, output);
}

fn render_tree_text(nodes: &[TreeNode], indent: usize, output: &mut String) {
    let pad = "  ".repeat(indent);
    for node in nodes {
        output.push_str(&format!("{}{}({})\n", pad, node.name, node.count));
        if !node.children.is_empty() {
            render_tree_text(&node.children, indent + 1, output);
        }
    }
}

fn render_coverage(coverage: &AddressCoverage, output: &mut String) {
    output.push_str("Address coverage:\n");
    push_coverage_field("file bytes", coverage.file_len, output);
    push_coverage_field("covered bytes", coverage.covered_bytes, output);
    push_coverage_field("full coverage", coverage.full_coverage, output);
    push_coverage_field("overlaps", coverage.overlaps, output);
    output.push_str("  ranges:\n");
    render_ranges(&coverage.ranges, output);

    if !coverage.gaps.is_empty() {
        output.push_str("  gaps:\n");
        render_ranges(&coverage.gaps, output);
    }
}

fn push_coverage_field<T: std::fmt::Display>(label: &str, value: T, output: &mut String) {
    output.push_str(&format!("  {}: {}\n", label, value));
}

fn render_ranges(ranges: &[AddressRange], output: &mut String) {
    for range in ranges {
        output.push_str(&format!(
            "    - {} [{}..{}]\n",
            range.name, range.start, range.end
        ));
    }
}

fn format_severity(severity: &FindingSeverity) -> &'static str {
    match severity {
        FindingSeverity::Info => "INFO",
        FindingSeverity::Warning => "WARN",
        FindingSeverity::Error => "ERROR",
    }
}
