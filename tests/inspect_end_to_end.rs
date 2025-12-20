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
fn end_to_end_inspect_works() {
    let header = json!({
        "tensor": {
            "dtype": "F32",
            "shape": [1],
            "data_offsets": [0, 4]
        }
    });

    let header_text = header.to_string();
    let file = write_safetensors(&header_text, 4);

    let report = ai_forensics::inspect_path(file.path(), &InspectionConfig::default())
        .expect("inspect");
    assert_eq!(report.format, "safetensors");
    assert_eq!(report.total_declared_bytes, 4);
}
