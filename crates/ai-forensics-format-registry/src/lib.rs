use ai_forensics_core::{InspectionConfig, InspectionError, InspectionReport};
use ai_forensics_io::ModelSource;

pub fn inspect_source(
    source: &dyn ModelSource,
    config: &InspectionConfig,
    options: &ai_forensics_core::InspectionOptions,
) -> Result<InspectionReport, InspectionError> {
    ai_forensics_format_safetensors::inspect_source(source, config, options)
}
