use ai_forensics_core::{
    ExternalReferencePolicy, Finding, InspectionConfig, InspectionError, InspectionReport,
    VersionCompatibility,
};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub const FINDING_EXTERNAL_REFERENCE: &str = "SAFETENSORS_EXTERNAL_REFERENCE";

#[derive(Debug, Clone)]
struct TensorEntry {
    dtype: String,
    shape: Vec<u64>,
    start: u64,
    end: u64,
}

pub fn inspect_path(
    path: &Path,
    config: &InspectionConfig,
) -> Result<InspectionReport, InspectionError> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();

    if file_len < 8 {
        return Err(InspectionError::InvalidFormat(
            "file too small to contain header length".to_string(),
        ));
    }

    let header_len = read_u64_le(&mut file)?;
    if header_len == 0 {
        return Err(InspectionError::InvalidFormat(
            "header length must be greater than zero".to_string(),
        ));
    }

    if header_len > config.max_header_len_bytes {
        return Err(InspectionError::InvalidFormat(format!(
            "header length {} exceeds maximum {}",
            header_len, config.max_header_len_bytes
        )));
    }

    let header_end = 8u64
        .checked_add(header_len)
        .ok_or_else(|| InspectionError::InvalidFormat("header length overflow".to_string()))?;

    if header_end > file_len {
        return Err(InspectionError::InvalidFormat(
            "header length exceeds file size".to_string(),
        ));
    }

    let header_bytes = read_exact_len(&mut file, header_len)?;
    let header_text = std::str::from_utf8(&header_bytes)
        .map_err(|_| InspectionError::InvalidFormat("header is not valid UTF-8".to_string()))?;

    let header_json: Value = serde_json::from_str(header_text)
        .map_err(|_| InspectionError::InvalidFormat("header is not valid JSON".to_string()))?;

    let header_obj = header_json
        .as_object()
        .ok_or_else(|| InspectionError::InvalidFormat("header must be JSON object".to_string()))?;

    let mut tensors = Vec::new();
    let mut dtypes_used = HashSet::new();
    let mut metadata_value: Option<Value> = None;

    for (key, value) in header_obj {
        if key == "__metadata__" {
            if !value.is_object() {
                return Err(InspectionError::InvalidFormat(
                    "__metadata__ must be an object".to_string(),
                ));
            }
            metadata_value = Some(value.clone());
            continue;
        }

        let entry = parse_tensor_entry(key, value)?;
        dtypes_used.insert(entry.dtype.clone());
        tensors.push(entry);
    }

    if tensors.len() > config.max_tensor_count {
        return Err(InspectionError::InvalidFormat(format!(
            "tensor count {} exceeds maximum {}",
            tensors.len(),
            config.max_tensor_count
        )));
    }

    validate_ranges(&tensors, header_end, file_len)?;

    let total_declared_bytes = sum_declared_bytes(&tensors)?;

    let mut findings = Vec::new();
    if let Some(metadata) = metadata_value {
        findings.extend(check_external_references(
            &metadata,
            &config.external_reference_policy,
        ));
    }

    let compatibility = build_compatibility(&dtypes_used);

    Ok(InspectionReport {
        format: "safetensors".to_string(),
        compatibility,
        total_declared_bytes,
        findings,
    })
}

fn read_u64_le(file: &mut File) -> Result<u64, InspectionError> {
    let mut buffer = [0u8; 8];
    file.read_exact(&mut buffer)?;
    Ok(u64::from_le_bytes(buffer))
}

fn read_exact_len(file: &mut File, len: u64) -> Result<Vec<u8>, InspectionError> {
    let mut buffer = vec![0u8; len as usize];
    file.read_exact(&mut buffer)?;
    Ok(buffer)
}

fn parse_tensor_entry(key: &str, value: &Value) -> Result<TensorEntry, InspectionError> {
    let object = value.as_object().ok_or_else(|| {
        InspectionError::InvalidFormat(format!(
            "tensor entry '{}' must be an object",
            key
        ))
    })?;

    let dtype = object
        .get("dtype")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            InspectionError::InvalidFormat(format!(
                "tensor entry '{}' missing dtype",
                key
            ))
        })?
        .to_string();

    let dtype_sizes = dtype_size_map();
    if !dtype_sizes.contains_key(dtype.as_str()) {
        return Err(InspectionError::InvalidFormat(format!(
            "tensor entry '{}' has unsupported dtype '{}'",
            key, dtype
        )));
    }

    let shape = object
        .get("shape")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            InspectionError::InvalidFormat(format!(
                "tensor entry '{}' missing shape",
                key
            ))
        })?
        .iter()
        .map(|value| {
            value
                .as_u64()
                .ok_or_else(|| InspectionError::InvalidFormat("shape must be integers".to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let offsets = object
        .get("data_offsets")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            InspectionError::InvalidFormat(format!(
                "tensor entry '{}' missing data_offsets",
                key
            ))
        })?;

    if offsets.len() != 2 {
        return Err(InspectionError::InvalidFormat(format!(
            "tensor entry '{}' data_offsets must have 2 elements",
            key
        )));
    }

    let start = offsets[0]
        .as_u64()
        .ok_or_else(|| InspectionError::InvalidFormat("data_offsets must be integers".to_string()))?;
    let end = offsets[1]
        .as_u64()
        .ok_or_else(|| InspectionError::InvalidFormat("data_offsets must be integers".to_string()))?;

    if start >= end {
        return Err(InspectionError::InvalidFormat(format!(
            "tensor entry '{}' has invalid data_offsets",
            key
        )));
    }

    let dtype_size = dtype_sizes
        .get(dtype.as_str())
        .copied()
        .unwrap_or(0);

    let element_count = shape
        .iter()
        .try_fold(1u64, |acc, value| acc.checked_mul(*value))
        .ok_or_else(|| {
            InspectionError::InvalidFormat(format!(
                "tensor entry '{}' shape multiplication overflow",
                key
            ))
        })?;

    let expected_len = element_count
        .checked_mul(dtype_size)
        .ok_or_else(|| {
            InspectionError::InvalidFormat(format!(
                "tensor entry '{}' size multiplication overflow",
                key
            ))
        })?;

    if expected_len != end - start {
        return Err(InspectionError::InvalidFormat(format!(
            "tensor entry '{}' data length mismatch",
            key
        )));
    }

    Ok(TensorEntry {
        dtype,
        shape,
        start,
        end,
    })
}

fn validate_ranges(
    tensors: &[TensorEntry],
    data_start: u64,
    file_len: u64,
) -> Result<(), InspectionError> {
    let mut ranges: Vec<(u64, u64)> = tensors.iter().map(|t| (t.start, t.end)).collect();
    ranges.sort_by_key(|(start, _)| *start);

    let mut prev_end = None;
    for (start, end) in ranges {
        if let Some(previous_end) = prev_end {
            if start < previous_end {
                return Err(InspectionError::InvalidFormat(
                    "tensor data ranges overlap".to_string(),
                ));
            }
        }

        data_start
            .checked_add(start)
            .ok_or_else(|| InspectionError::InvalidFormat("offset overflow".to_string()))?;
        let abs_end = data_start
            .checked_add(end)
            .ok_or_else(|| InspectionError::InvalidFormat("offset overflow".to_string()))?;

        if abs_end > file_len {
            return Err(InspectionError::InvalidFormat(
                "tensor data range exceeds file size".to_string(),
            ));
        }

        prev_end = Some(end);
    }

    Ok(())
}

fn check_external_references(
    metadata: &Value,
    policy: &ExternalReferencePolicy,
) -> Vec<Finding> {
    if !policy.enabled {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let mut stack = vec![metadata];

    while let Some(value) = stack.pop() {
        match value {
            Value::String(text) => {
                if is_external_reference(text) || is_absolute_path(text) {
                    findings.push(Finding {
                        code: FINDING_EXTERNAL_REFERENCE.to_string(),
                        severity: policy.severity.clone(),
                        message: format!(
                            "metadata contains external reference or absolute path: {}",
                            text
                        ),
                    });
                }
            }
            Value::Array(items) => {
                for item in items {
                    stack.push(item);
                }
            }
            Value::Object(map) => {
                for value in map.values() {
                    stack.push(value);
                }
            }
            _ => {}
        }
    }

    findings
}

fn is_external_reference(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("s3://")
}

fn is_absolute_path(text: &str) -> bool {
    if text.starts_with('/') {
        return true;
    }

    if text.len() >= 2 {
        let bytes = text.as_bytes();
        if bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
            return true;
        }
    }

    text.starts_with("\\\\")
}

fn dtype_size_map() -> HashMap<&'static str, u64> {
    HashMap::from([
        ("BOOL", 1),
        ("I8", 1),
        ("U8", 1),
        ("I16", 2),
        ("U16", 2),
        ("I32", 4),
        ("U32", 4),
        ("I64", 8),
        ("U64", 8),
        ("F16", 2),
        ("BF16", 2),
        ("F32", 4),
        ("F64", 8),
        ("COMPLEX64", 8),
    ])
}

fn build_compatibility(dtypes: &HashSet<String>) -> VersionCompatibility {
    let min_version = if dtypes.contains("COMPLEX64") {
        "0.7.0"
    } else if dtypes.contains("U16") || dtypes.contains("U32") || dtypes.contains("U64") {
        "0.6.1"
    } else {
        "0.4.0"
    };

    let compatible_versions = match min_version {
        "0.7.0" => vec!["0.7.0"],
        "0.6.1" => vec!["0.6.1", "0.6.2", "0.7.0"],
        _ => vec![
            "0.4.0", "0.4.1", "0.4.2", "0.4.3", "0.4.4", "0.4.5", "0.5.0", "0.5.1",
            "0.5.2", "0.5.3", "0.6.0", "0.6.1", "0.6.2", "0.7.0",
        ],
    };

    VersionCompatibility {
        mode: "capability-based".to_string(),
        min_version: min_version.to_string(),
        compatible_versions: compatible_versions
            .into_iter()
            .map(|version| version.to_string())
            .collect(),
    }
}

fn sum_declared_bytes(tensors: &[TensorEntry]) -> Result<u64, InspectionError> {
    let dtype_sizes = dtype_size_map();
    tensors.iter().try_fold(0u64, |acc, tensor| {
        let dtype_size = dtype_sizes
            .get(tensor.dtype.as_str())
            .copied()
            .ok_or_else(|| {
                InspectionError::InvalidFormat(format!(
                    "tensor dtype '{}' is not supported",
                    tensor.dtype
                ))
            })?;

        let element_count = tensor
            .shape
            .iter()
            .try_fold(1u64, |value, dim| value.checked_mul(*dim))
            .ok_or_else(|| {
                InspectionError::InvalidFormat(
                    "tensor shape multiplication overflow".to_string(),
                )
            })?;

        let byte_len = element_count
            .checked_mul(dtype_size)
            .ok_or_else(|| InspectionError::InvalidFormat("tensor size overflow".to_string()))?;

        acc.checked_add(byte_len).ok_or_else(|| {
            InspectionError::InvalidFormat("total declared bytes overflow".to_string())
        })
    })
}
