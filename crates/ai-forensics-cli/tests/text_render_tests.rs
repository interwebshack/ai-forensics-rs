use ai_forensics_cli::text_render::{render_text, RenderTextOptions};
use ai_forensics_core::{
    AddressCoverage, AddressRange, Finding, FindingSeverity, InspectionReport, SafetensorsContents,
    TensorMetadata, TreeNode, VersionCompatibility,
};

fn base_report() -> InspectionReport {
    InspectionReport {
        format: "safetensors".to_string(),
        compatibility: VersionCompatibility {
            mode: "strict".to_string(),
            min_version: "1.0".to_string(),
            compatible_versions: Vec::new(),
        },
        total_declared_bytes: 0,
        header_summary: None,
        contents: None,
        coverage: None,
        tree: None,
        findings: Vec::new(),
    }
}

#[test]
fn render_text_without_optional_sections() {
    let mut report = base_report();
    report.header_summary = Some(ai_forensics_core::HeaderSummary {
        header_len: 120,
        max_header_len: 1024,
        file_len: 2048,
        tensor_count: 1,
        max_tensor_count: 100,
        metadata_present: true,
    });
    report.total_declared_bytes = 123;

    let mut lines = Vec::new();
    lines.push("Format: safetensors".to_string());
    lines.push("Compatibility mode: strict".to_string());
    lines.push("Minimum version: 1.0".to_string());
    lines.push("Total declared bytes: 123".to_string());
    lines.push("Findings:".to_string());
    lines.push("- scanning header:".to_string());
    push_table(
        &mut lines,
        &[
            (
                "Header length",
                "PASS ✅",
                "len > 0; <= max; <= file",
                "header_len=120, max=1024, file_len=2048",
            ),
            (
                "Header encoding",
                "PASS ✅",
                "UTF-8",
                "encoding=UTF-8",
            ),
            (
                "Header JSON object",
                "PASS ✅",
                "root is JSON object",
                "type=object",
            ),
            (
                "Metadata object",
                "PASS ✅",
                "__metadata__ is object",
                "present=true",
            ),
            (
                "Tensor count cap",
                "PASS ✅",
                "count <= max",
                "count=1, max=100",
            ),
        ],
    );
    lines.push("- scanning metadata:".to_string());
    push_table(
        &mut lines,
        &[
            (
                "Tensor dtype",
                "PASS ✅",
                "dtype in allowed set",
                "dtype=n/a",
            ),
            ("Shape array", "PASS ✅", "integer array", "shape=n/a"),
            (
                "Offsets",
                "PASS ✅",
                "2 ints; start < end",
                "data_offsets=n/a",
            ),
            (
                "Byte length",
                "PASS ✅",
                "shape * dtype_size",
                "byte_len=n/a",
            ),
        ],
    );
    lines.push("- status: clean (0 findings)".to_string());
    lines.push(String::new());

    let expected = lines.join("\n");

    let options = RenderTextOptions {
        show_header_checks: true,
        show_metadata_checks: true,
        show_header_storyboard: false,
        show_header: false,
        show_metadata: false,
    };
    assert_eq!(render_text(&report, &options), expected);
}

const TABLE_INDEX_WIDTH: usize = 2;
const TABLE_CHECK_WIDTH: usize = 29;
const TABLE_STATUS_WIDTH: usize = 7;
const TABLE_WHAT_WIDTH: usize = 29;
const TABLE_RAW_WIDTH: usize = 27;

fn push_table(lines: &mut Vec<String>, rows: &[(&str, &str, &str, &str)]) {
    lines.push(format!(
        "  ┌{}┬{}┬{}┬{}┬{}┐",
        "─".repeat(TABLE_INDEX_WIDTH + 2),
        "─".repeat(TABLE_CHECK_WIDTH + 2),
        "─".repeat(TABLE_STATUS_WIDTH + 2),
        "─".repeat(TABLE_WHAT_WIDTH + 2),
        "─".repeat(TABLE_RAW_WIDTH + 2)
    ));
    lines.push(format!(
        "  │ {:<TABLE_INDEX_WIDTH$} │ {:<TABLE_CHECK_WIDTH$} │ {:<TABLE_STATUS_WIDTH$} │ {:<TABLE_WHAT_WIDTH$} │ {:<TABLE_RAW_WIDTH$} │",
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
    ));
    lines.push(format!(
        "  ├{}┼{}┼{}┼{}┼{}┤",
        "─".repeat(TABLE_INDEX_WIDTH + 2),
        "─".repeat(TABLE_CHECK_WIDTH + 2),
        "─".repeat(TABLE_STATUS_WIDTH + 2),
        "─".repeat(TABLE_WHAT_WIDTH + 2),
        "─".repeat(TABLE_RAW_WIDTH + 2)
    ));

    for (index, row) in rows.iter().enumerate() {
        let index = format!("{:02}", index + 1);
        lines.push(format!(
            "  │ {:<TABLE_INDEX_WIDTH$} │ {:<TABLE_CHECK_WIDTH$} │ {:<TABLE_STATUS_WIDTH$} │ {:<TABLE_WHAT_WIDTH$} │ {:<TABLE_RAW_WIDTH$} │",
            index,
            truncate_cell(row.0, TABLE_CHECK_WIDTH),
            truncate_cell(row.1, TABLE_STATUS_WIDTH),
            truncate_cell(row.2, TABLE_WHAT_WIDTH),
            truncate_cell(row.3, TABLE_RAW_WIDTH),
            TABLE_INDEX_WIDTH = TABLE_INDEX_WIDTH,
            TABLE_CHECK_WIDTH = TABLE_CHECK_WIDTH,
            TABLE_STATUS_WIDTH = TABLE_STATUS_WIDTH,
            TABLE_WHAT_WIDTH = TABLE_WHAT_WIDTH,
            TABLE_RAW_WIDTH = TABLE_RAW_WIDTH
        ));
    }

    lines.push(format!(
        "  └{}┴{}┴{}┴{}┴{}┘",
        "─".repeat(TABLE_INDEX_WIDTH + 2),
        "─".repeat(TABLE_CHECK_WIDTH + 2),
        "─".repeat(TABLE_STATUS_WIDTH + 2),
        "─".repeat(TABLE_WHAT_WIDTH + 2),
        "─".repeat(TABLE_RAW_WIDTH + 2)
    ));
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

#[test]
fn render_text_with_contents_tree_and_coverage() {
    let mut report = base_report();
    report.total_declared_bytes = 16;
    report.findings = vec![Finding {
        code: "F001".to_string(),
        severity: FindingSeverity::Warning,
        message: "test message".to_string(),
    }];
    report.contents = Some(SafetensorsContents {
        header: Some(serde_json::json!({ "foo": "bar" })),
        tensors: Some(vec![TensorMetadata {
            name: "tensor1".to_string(),
            dtype: "F32".to_string(),
            shape: vec![1, 2],
            data_offsets: [0, 8],
            byte_len: 8,
            bytes: Some("DEADBEEF".to_string()),
            truncated: Some(true),
        }]),
    });
    report.tree = Some(vec![TreeNode {
        name: "root".to_string(),
        count: 1,
        children: vec![TreeNode {
            name: "child".to_string(),
            count: 2,
            children: Vec::new(),
        }],
    }]);
    report.coverage = Some(AddressCoverage {
        file_len: 16,
        covered_bytes: 8,
        full_coverage: false,
        ranges: vec![AddressRange {
            name: "header".to_string(),
            start: 0,
            end: 8,
        }],
        gaps: vec![AddressRange {
            name: "tail".to_string(),
            start: 8,
            end: 16,
        }],
        overlaps: true,
    });

    let expected = [
        "Format: safetensors",
        "Compatibility mode: strict",
        "Minimum version: 1.0",
        "Total declared bytes: 16",
        "Findings:",
        "- [WARN] F001: test message",
        "Header JSON:",
        "{",
        "  \"foo\": \"bar\"",
        "}",
        "Tensor metadata:",
        "- tensor1 dtype=F32 shape=[1, 2] offsets=[0, 8] bytes=8",
        "  data: DEADBEEF",
        "  data: truncated",
        "Tensor tree:",
        "root(1)",
        "  child(2)",
        "Address coverage:",
        "  file bytes: 16",
        "  covered bytes: 8",
        "  full coverage: false",
        "  overlaps: true",
        "  ranges:",
        "    - header [0..8]",
        "  gaps:",
        "    - tail [8..16]",
        "",
    ]
    .join("\n");

    let options = RenderTextOptions {
        show_header_checks: true,
        show_metadata_checks: true,
        show_header_storyboard: false,
        show_header: true,
        show_metadata: true,
    };
    assert_eq!(render_text(&report, &options), expected);
}
