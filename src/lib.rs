use ai_forensics_core::{InspectionConfig, InspectionError, InspectionReport};
use ai_forensics_io::LocalFileSource;
use std::path::Path;

pub fn inspect_path(
    path: &Path,
    config: &InspectionConfig,
) -> Result<InspectionReport, InspectionError> {
    let source = LocalFileSource::new(path);
    ai_forensics_format_registry::inspect_source(&source, config)
}
