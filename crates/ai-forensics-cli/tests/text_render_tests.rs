use ai_forensics_cli::text_render::render_text;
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
        contents: None,
        coverage: None,
        tree: None,
        findings: Vec::new(),
    }
}

#[test]
fn render_text_without_optional_sections() {
    let mut report = base_report();
    report.total_declared_bytes = 123;

    let expected = [
        "Format: safetensors",
        "Compatibility mode: strict",
        "Minimum version: 1.0",
        "Total declared bytes: 123",
        "Findings:",
        "- none",
        "",
    ]
    .join("\n");

    assert_eq!(render_text(&report), expected);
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
        header: serde_json::json!({ "foo": "bar" }),
        tensors: vec![TensorMetadata {
            name: "tensor1".to_string(),
            dtype: "F32".to_string(),
            shape: vec![1, 2],
            data_offsets: [0, 8],
            byte_len: 8,
            bytes: Some("DEADBEEF".to_string()),
            truncated: Some(true),
        }],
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

    assert_eq!(render_text(&report), expected);
}
