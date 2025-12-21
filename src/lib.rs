use ai_forensics_core::{InspectionConfig, InspectionError, InspectionOptions, InspectionReport};
use ai_forensics_io::LocalFileSource;
use std::path::Path;

pub fn inspect_path(
    path: &Path,
    config: &InspectionConfig,
) -> Result<InspectionReport, InspectionError> {
    let source = LocalFileSource::new(path);
    let options = InspectionOptions::default();
    ai_forensics_format_registry::inspect_source(&source, config, &options)
}
