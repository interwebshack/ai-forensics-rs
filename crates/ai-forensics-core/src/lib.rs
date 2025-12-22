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

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct InspectionReport {
    pub format: String,
    pub compatibility: VersionCompatibility,
    pub total_declared_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header_summary: Option<HeaderSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contents: Option<SafetensorsContents>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<AddressCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree: Option<Vec<TreeNode>>,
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

#[derive(Debug, Clone)]
pub struct InspectionOptions {
    pub include_header: bool,
    pub include_metadata: bool,
    pub include_bytes: bool,
    pub include_tree: bool,
    pub include_coverage: bool,
    pub bytes_format: BytesFormat,
    pub max_bytes_per_tensor: usize,
    pub max_total_bytes: usize,
}

impl Default for InspectionOptions {
    fn default() -> Self {
        Self {
            include_header: false,
            include_metadata: false,
            include_bytes: false,
            include_tree: false,
            include_coverage: false,
            bytes_format: BytesFormat::Hex,
            max_bytes_per_tensor: 4096,
            max_total_bytes: 65536,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BytesFormat {
    Hex,
    Base64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TensorMetadata {
    pub name: String,
    pub dtype: String,
    pub shape: Vec<u64>,
    pub data_offsets: [u64; 2],
    pub byte_len: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SafetensorsContents {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tensors: Option<Vec<TensorMetadata>>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HeaderSummary {
    pub header_len: u64,
    pub max_header_len: u64,
    pub file_len: u64,
    pub tensor_count: usize,
    pub max_tensor_count: usize,
    pub metadata_present: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AddressRange {
    pub name: String,
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AddressCoverage {
    pub file_len: u64,
    pub covered_bytes: u64,
    pub full_coverage: bool,
    pub ranges: Vec<AddressRange>,
    pub gaps: Vec<AddressRange>,
    pub overlaps: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TreeNode {
    pub name: String,
    pub count: usize,
    pub children: Vec<TreeNode>,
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
        options: &InspectionOptions,
    ) -> Result<InspectionReport, InspectionError>;
}
