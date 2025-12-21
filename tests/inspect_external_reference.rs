use ai_forensics_core::InspectionConfig;
use serde_json::json;
use std::io::Write;

fn write_safetensors(header: &str, data_len: usize) -> tempfile::NamedTempFile {
    let mut file = tempfile::NamedTempFile::new().expect("tempfile");
    let header_len = header.as_bytes().len() as u64;
    file.write_all(&header_len.to_le_bytes()).expect("write");
    file.write_all(header.as_bytes()).expect("write");
    file.write_all(&vec![0u8; data_len]).expect("write");
    file
}

#[test]
fn inspect_path_flags_external_reference_metadata() {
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
    let report = ai_forensics::inspect_path(file.path(), &InspectionConfig::default())
        .expect("inspect");

    assert!(report
        .findings
        .iter()
        .any(|finding| finding.code == "SAFETENSORS_EXTERNAL_REFERENCE"));
}
