use ai_forensics_io::{LocalFileSource, ModelSource};
use std::io::Write;

#[test]
fn local_file_source_reports_length() {
    let mut file = tempfile::NamedTempFile::new().expect("tempfile");
    file.write_all(b"abcd").expect("write");

    let source = LocalFileSource::new(file.path());
    let handle = source.open().expect("open");

    assert_eq!(handle.len, 4);
}
