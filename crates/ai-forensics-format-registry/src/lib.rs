use ai_forensics_core::{InspectionConfig, InspectionError, InspectionReport};
use std::path::Path;

pub fn inspect_path(
    path: &Path,
    config: &InspectionConfig,
) -> Result<InspectionReport, InspectionError> {
    ai_forensics_format_safetensors::inspect_path(path, config)
}
