use ai_forensics_core::{InspectionConfig, InspectionError};
use std::io::Write;

#[test]
fn inspect_path_rejects_zero_header_len() {
    let mut file = tempfile::NamedTempFile::new().expect("tempfile");
    file.write_all(&0u64.to_le_bytes()).expect("write");

    let error = ai_forensics::inspect_path(file.path(), &InspectionConfig::default())
        .expect_err("inspect should fail");

    match error {
        InspectionError::InvalidFormat(_) => {}
        other => panic!("expected invalid format, got {other:?}"),
    }
}
