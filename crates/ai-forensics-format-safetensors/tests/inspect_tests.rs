use ai_forensics_core::{InspectionConfig, InspectionOptions};
use ai_forensics_format_safetensors::{inspect_source, FINDING_EXTERNAL_REFERENCE};
use ai_forensics_io::LocalFileSource;
use serde_json::json;
use std::io::Write;

fn write_safetensors(header: &str, data_len: usize) -> tempfile::NamedTempFile {
    let mut file = tempfile::NamedTempFile::new().expect("tempfile");
    let header_len = header.len() as u64;
    file.write_all(&header_len.to_le_bytes()).expect("write");
    file.write_all(header.as_bytes()).expect("write");
    file.write_all(&vec![0u8; data_len]).expect("write");
    file
}

#[test]
fn valid_file_passes() {
    let header = json!({
        "tensor": {
            "dtype": "F32",
            "shape": [1],
            "data_offsets": [0, 4]
        }
    });

    let header_text = header.to_string();
    let file = write_safetensors(&header_text, 4);

    let source = LocalFileSource::new(file.path());
    let options = InspectionOptions::default();
    let report = inspect_source(&source, &InspectionConfig::default(), &options).expect("inspect");
    assert!(!report.has_errors());
    assert_eq!(report.total_declared_bytes, 4);
}

#[test]
fn metadata_external_reference_is_flagged() {
    let header = json!({
        "tensor": {
            "dtype": "F32",
            "shape": [1],
            "data_offsets": [0, 4]
        },
        "__metadata__": {
            "source": "https://example.com/model"
        }
    });

    let header_text = header.to_string();
    let file = write_safetensors(&header_text, 4);

    let source = LocalFileSource::new(file.path());
    let options = InspectionOptions::default();
    let report = inspect_source(&source, &InspectionConfig::default(), &options).expect("inspect");
    assert!(report
        .findings
        .iter()
        .any(|finding| finding.code == FINDING_EXTERNAL_REFERENCE));
}

#[test]
fn complex64_sets_min_version() {
    let header = json!({
        "tensor": {
            "dtype": "COMPLEX64",
            "shape": [1],
            "data_offsets": [0, 8]
        }
    });

    let header_text = header.to_string();
    let file = write_safetensors(&header_text, 8);

    let source = LocalFileSource::new(file.path());
    let options = InspectionOptions::default();
    let report = inspect_source(&source, &InspectionConfig::default(), &options).expect("inspect");
    assert_eq!(report.compatibility.min_version, "0.7.0");
    assert_eq!(report.total_declared_bytes, 8);
}

#[test]
fn include_contents_exposes_header_and_metadata() {
    let header = json!({
        "tensor": {
            "dtype": "F32",
            "shape": [1, 2],
            "data_offsets": [0, 8]
        },
        "__metadata__": {
            "format": "pt"
        }
    });

    let header_text = header.to_string();
    let file = write_safetensors(&header_text, 8);
    let source = LocalFileSource::new(file.path());

    let options = InspectionOptions {
        include_header: true,
        include_metadata: true,
        ..InspectionOptions::default()
    };

    let report = inspect_source(&source, &InspectionConfig::default(), &options).expect("inspect");
    let contents = report.contents.expect("contents");
    let tensors = contents.tensors.expect("tensors");
    assert_eq!(tensors.len(), 1);
    assert_eq!(tensors[0].name, "tensor");
}

#[test]
fn include_coverage_reports_ranges() {
    let header = json!({
        "tensor": {
            "dtype": "F32",
            "shape": [1],
            "data_offsets": [0, 4]
        }
    });

    let header_text = header.to_string();
    let file = write_safetensors(&header_text, 4);
    let source = LocalFileSource::new(file.path());

    let options = InspectionOptions {
        include_coverage: true,
        ..InspectionOptions::default()
    };

    let report = inspect_source(&source, &InspectionConfig::default(), &options).expect("inspect");
    let coverage = report.coverage.expect("coverage");
    assert!(coverage.full_coverage);
    assert_eq!(coverage.ranges.len(), 2);
}

#[test]
fn zero_header_length_is_invalid() {
    let mut file = tempfile::NamedTempFile::new().expect("tempfile");
    file.write_all(&0u64.to_le_bytes()).expect("write");

    let source = LocalFileSource::new(file.path());
    let options = InspectionOptions::default();
    let error = inspect_source(&source, &InspectionConfig::default(), &options).unwrap_err();
    match error {
        ai_forensics_core::InspectionError::InvalidFormat(_) => {}
        other => panic!("expected invalid format, got {other:?}"),
    }
}
