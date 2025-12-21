use ai_forensics_core::{
    AddressCoverage, AddressRange, Finding, FindingSeverity, InspectionReport, SafetensorsContents,
    TensorMetadata, TreeNode,
};

pub fn render_text(report: &InspectionReport) -> String {
    let mut output = String::new();
    render_summary(report, &mut output);
    render_findings(&report.findings, &mut output);

    if let Some(contents) = &report.contents {
        render_contents(contents, &mut output);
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

fn render_findings(findings: &[Finding], output: &mut String) {
    output.push_str("Findings:\n");
    if findings.is_empty() {
        output.push_str("- none\n");
        return;
    }

    for finding in findings {
        output.push_str(&format!(
            "- [{}] {}: {}\n",
            format_severity(&finding.severity),
            finding.code,
            finding.message
        ));
    }
}

fn render_contents(contents: &SafetensorsContents, output: &mut String) {
    output.push_str("Header JSON:\n");
    if let Ok(json) = serde_json::to_string_pretty(&contents.header) {
        output.push_str(&json);
        output.push('\n');
    }

    output.push_str("Tensor metadata:\n");
    for tensor in &contents.tensors {
        render_tensor_metadata(tensor, output);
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
