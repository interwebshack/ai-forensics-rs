use ai_forensics_core::{Finding, FindingSeverity, InspectionReport, VersionCompatibility};

#[test]
fn report_detects_errors() {
    let report = InspectionReport {
        format: "safetensors".to_string(),
        compatibility: VersionCompatibility {
            mode: "capability-based".to_string(),
            min_version: "0.4.0".to_string(),
            compatible_versions: vec!["0.4.0".to_string()],
        },
        total_declared_bytes: 0,
        header_summary: None,
        contents: None,
        coverage: None,
        tree: None,
        findings: vec![Finding {
            code: "TEST".to_string(),
            severity: FindingSeverity::Error,
            message: "failure".to_string(),
        }],
    };

    assert!(report.has_errors());
}
