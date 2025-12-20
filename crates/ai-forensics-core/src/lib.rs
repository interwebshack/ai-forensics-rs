use serde::Serialize;
use std::fmt;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub enum FindingSeverity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Finding {
    pub code: String,
    pub severity: FindingSeverity,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VersionCompatibility {
    pub mode: String,
    pub min_version: String,
    pub compatible_versions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct InspectionReport {
    pub format: String,
    pub compatibility: VersionCompatibility,
    pub total_declared_bytes: u64,
    pub findings: Vec<Finding>,
}

impl InspectionReport {
    pub fn has_errors(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.severity == FindingSeverity::Error)
    }
}

#[derive(Debug, Clone)]
pub struct ExternalReferencePolicy {
    pub enabled: bool,
    pub severity: FindingSeverity,
}

impl Default for ExternalReferencePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: FindingSeverity::Warning,
        }
    }
}

#[derive(Debug, Clone)]
pub struct InspectionConfig {
    pub max_header_len_bytes: u64,
    pub max_tensor_count: usize,
    pub external_reference_policy: ExternalReferencePolicy,
}

impl Default for InspectionConfig {
    fn default() -> Self {
        Self {
            max_header_len_bytes: 100 * 1024 * 1024,
            max_tensor_count: 100_000,
            external_reference_policy: ExternalReferencePolicy::default(),
        }
    }
}

#[derive(Debug)]
pub enum InspectionError {
    Io(std::io::Error),
    InvalidFormat(String),
    Unsupported(String),
    Internal(String),
}

impl fmt::Display for InspectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InspectionError::Io(error) => write!(f, "{}", error),
            InspectionError::InvalidFormat(message)
            | InspectionError::Unsupported(message)
            | InspectionError::Internal(message) => write!(f, "{}", message),
        }
    }
}

impl std::error::Error for InspectionError {}

impl From<std::io::Error> for InspectionError {
    fn from(error: std::io::Error) -> Self {
        InspectionError::Io(error)
    }
}

pub trait FormatInspector {
    fn inspect(
        &self,
        path: &std::path::Path,
        config: &InspectionConfig,
    ) -> Result<InspectionReport, InspectionError>;
}
