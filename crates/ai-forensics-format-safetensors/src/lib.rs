use ai_forensics_core::{
    AddressCoverage, AddressRange, ExternalReferencePolicy, Finding, HeaderSummary,
    InspectionConfig, InspectionError, InspectionOptions, InspectionReport, SafetensorsContents,
    TensorMetadata, TreeNode, VersionCompatibility,
};
use ai_forensics_io::{ModelSource, ReadSeek};
use base64::Engine;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, SeekFrom};

pub const FINDING_EXTERNAL_REFERENCE: &str = "SAFETENSORS_EXTERNAL_REFERENCE";

#[derive(Debug, Clone)]
struct TensorEntry {
    dtype: String,
    shape: Vec<u64>,
    start: u64,
    end: u64,
}

struct ParsedHeader {
    tensors: Vec<TensorEntry>,
    tensor_metadata: Vec<TensorMetadata>,
    tensor_names: Vec<String>,
    dtypes_used: HashSet<String>,
    metadata_value: Option<Value>,
}

pub fn inspect_source(
    source: &dyn ModelSource,
    config: &InspectionConfig,
    options: &InspectionOptions,
) -> Result<InspectionReport, InspectionError> {
    let handle = source.open()?;
    let file_len = handle.len;
    let mut reader = handle.reader;

    let header_len = read_header_len(&mut reader, file_len)?;
    let header_end = validate_header_len(header_len, file_len, config)?;
    let header_json = read_header_json(&mut reader, header_len)?;
    let header_obj = header_json
        .as_object()
        .ok_or_else(|| InspectionError::InvalidFormat("header must be JSON object".to_string()))?;

    let parsed = parse_header_entries(header_obj, config)?;
    validate_ranges(&parsed.tensors, header_end, file_len)?;
    let total_declared_bytes = sum_declared_bytes(&parsed.tensors)?;
    let findings = build_findings(
        parsed.metadata_value.as_ref(),
        &config.external_reference_policy,
    );
    let compatibility = build_compatibility(&parsed.dtypes_used);

    let mut tensor_metadata = parsed.tensor_metadata;
    let contents = build_contents(
        options,
        reader.as_mut(),
        header_end,
        &header_json,
        &mut tensor_metadata,
    )?;
    let tree = build_tree_option(options, &parsed.tensor_names);
    let coverage = build_coverage_option(
        options,
        header_end,
        file_len,
        &parsed.tensors,
        &parsed.tensor_names,
    );

    Ok(InspectionReport {
        format: "safetensors".to_string(),
        compatibility,
        total_declared_bytes,
        header_summary: Some(HeaderSummary {
            header_len,
            max_header_len: config.max_header_len_bytes,
            file_len,
            tensor_count: parsed.tensors.len(),
            max_tensor_count: config.max_tensor_count,
            metadata_present: parsed.metadata_value.is_some(),
        }),
        contents,
        coverage,
        tree,
        findings,
    })
}

fn read_header_len<R: Read>(reader: &mut R, file_len: u64) -> Result<u64, InspectionError> {
    if file_len < 8 {
        return Err(InspectionError::InvalidFormat(
            "file too small to contain header length".to_string(),
        ));
    }

    read_u64_le(reader)
}

fn validate_header_len(
    header_len: u64,
    file_len: u64,
    config: &InspectionConfig,
) -> Result<u64, InspectionError> {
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

    Ok(header_end)
}

fn read_header_json<R: Read>(reader: &mut R, header_len: u64) -> Result<Value, InspectionError> {
    let header_bytes = read_exact_len(reader, header_len)?;
    let header_text = std::str::from_utf8(&header_bytes)
        .map_err(|_| InspectionError::InvalidFormat("header is not valid UTF-8".to_string()))?;

    serde_json::from_str(header_text)
        .map_err(|_| InspectionError::InvalidFormat("header is not valid JSON".to_string()))
}

fn parse_header_entries(
    header_obj: &Map<String, Value>,
    config: &InspectionConfig,
) -> Result<ParsedHeader, InspectionError> {
    let mut tensors = Vec::new();
    let mut dtypes_used = HashSet::new();
    let mut metadata_value: Option<Value> = None;
    let mut tensor_metadata = Vec::new();
    let mut tensor_names = Vec::new();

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
        tensor_names.push(key.to_string());
        tensor_metadata.push(TensorMetadata {
            name: key.to_string(),
            dtype: entry.dtype.clone(),
            shape: entry.shape.clone(),
            data_offsets: [entry.start, entry.end],
            byte_len: entry.end - entry.start,
            bytes: None,
            truncated: None,
        });
        tensors.push(entry);
    }

    if tensors.len() > config.max_tensor_count {
        return Err(InspectionError::InvalidFormat(format!(
            "tensor count {} exceeds maximum {}",
            tensors.len(),
            config.max_tensor_count
        )));
    }

    Ok(ParsedHeader {
        tensors,
        tensor_metadata,
        tensor_names,
        dtypes_used,
        metadata_value,
    })
}

fn build_findings(metadata: Option<&Value>, policy: &ExternalReferencePolicy) -> Vec<Finding> {
    metadata
        .map(|value| check_external_references(value, policy))
        .unwrap_or_default()
}

fn build_contents(
    options: &InspectionOptions,
    reader: &mut dyn ReadSeek,
    header_end: u64,
    header_json: &Value,
    tensor_metadata: &mut Vec<TensorMetadata>,
) -> Result<Option<SafetensorsContents>, InspectionError> {
    if !options.include_header && !options.include_metadata {
        return Ok(None);
    }

    if options.include_metadata && options.include_bytes {
        attach_tensor_bytes(reader, header_end, options, tensor_metadata)?;
    }

    Ok(Some(SafetensorsContents {
        header: options.include_header.then(|| header_json.clone()),
        tensors: options
            .include_metadata
            .then(|| std::mem::take(tensor_metadata)),
    }))
}

fn build_tree_option(
    options: &InspectionOptions,
    tensor_names: &[String],
) -> Option<Vec<TreeNode>> {
    options.include_tree.then(|| build_tree(tensor_names))
}

fn build_coverage_option(
    options: &InspectionOptions,
    header_end: u64,
    file_len: u64,
    tensors: &[TensorEntry],
    tensor_names: &[String],
) -> Option<AddressCoverage> {
    options
        .include_coverage
        .then(|| build_coverage(header_end, file_len, tensors, tensor_names))
}

fn read_u64_le<R: Read>(reader: &mut R) -> Result<u64, InspectionError> {
    let mut buffer = [0u8; 8];
    reader.read_exact(&mut buffer)?;
    Ok(u64::from_le_bytes(buffer))
}

fn read_exact_len<R: Read>(reader: &mut R, len: u64) -> Result<Vec<u8>, InspectionError> {
    let len_usize = usize::try_from(len).map_err(|_| {
        InspectionError::InvalidFormat("header length exceeds platform limit".to_string())
    })?;
    let mut buffer = vec![0u8; len_usize];
    reader.read_exact(&mut buffer)?;
    Ok(buffer)
}

fn parse_tensor_entry(key: &str, value: &Value) -> Result<TensorEntry, InspectionError> {
    let object = value.as_object().ok_or_else(|| {
        InspectionError::InvalidFormat(format!("tensor entry '{}' must be an object", key))
    })?;

    let dtype = object
        .get("dtype")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            InspectionError::InvalidFormat(format!("tensor entry '{}' missing dtype", key))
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
            InspectionError::InvalidFormat(format!("tensor entry '{}' missing shape", key))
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
            InspectionError::InvalidFormat(format!("tensor entry '{}' missing data_offsets", key))
        })?;

    if offsets.len() != 2 {
        return Err(InspectionError::InvalidFormat(format!(
            "tensor entry '{}' data_offsets must have 2 elements",
            key
        )));
    }

    let start = offsets[0].as_u64().ok_or_else(|| {
        InspectionError::InvalidFormat("data_offsets must be integers".to_string())
    })?;
    let end = offsets[1].as_u64().ok_or_else(|| {
        InspectionError::InvalidFormat("data_offsets must be integers".to_string())
    })?;

    if start >= end {
        return Err(InspectionError::InvalidFormat(format!(
            "tensor entry '{}' has invalid data_offsets",
            key
        )));
    }

    let dtype_size = dtype_sizes.get(dtype.as_str()).copied().unwrap_or(0);

    let element_count = shape
        .iter()
        .try_fold(1u64, |acc, value| acc.checked_mul(*value))
        .ok_or_else(|| {
            InspectionError::InvalidFormat(format!(
                "tensor entry '{}' shape multiplication overflow",
                key
            ))
        })?;

    let expected_len = element_count.checked_mul(dtype_size).ok_or_else(|| {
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

fn check_external_references(metadata: &Value, policy: &ExternalReferencePolicy) -> Vec<Finding> {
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
            "0.4.0", "0.4.1", "0.4.2", "0.4.3", "0.4.4", "0.4.5", "0.5.0", "0.5.1", "0.5.2",
            "0.5.3", "0.6.0", "0.6.1", "0.6.2", "0.7.0",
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
                InspectionError::InvalidFormat("tensor shape multiplication overflow".to_string())
            })?;

        let byte_len = element_count
            .checked_mul(dtype_size)
            .ok_or_else(|| InspectionError::InvalidFormat("tensor size overflow".to_string()))?;

        acc.checked_add(byte_len).ok_or_else(|| {
            InspectionError::InvalidFormat("total declared bytes overflow".to_string())
        })
    })
}

fn attach_tensor_bytes(
    reader: &mut dyn ReadSeek,
    data_start: u64,
    options: &InspectionOptions,
    metadata: &mut [TensorMetadata],
) -> Result<(), InspectionError> {
    let mut total_read: usize = 0;
    for tensor in metadata {
        let len_u64 = tensor.byte_len;
        let len_usize = usize::try_from(len_u64).map_err(|_| {
            InspectionError::InvalidFormat("tensor byte length exceeds platform limit".to_string())
        })?;

        if total_read >= options.max_total_bytes {
            tensor.truncated = Some(true);
            continue;
        }

        let remaining_total = options.max_total_bytes - total_read;
        let mut max_bytes = options.max_bytes_per_tensor;
        if remaining_total < max_bytes {
            max_bytes = remaining_total;
        }

        let read_len = len_usize.min(max_bytes);
        let truncated = read_len < len_usize;

        let abs_start = data_start
            .checked_add(tensor.data_offsets[0])
            .ok_or_else(|| InspectionError::InvalidFormat("offset overflow".to_string()))?;

        reader
            .seek(SeekFrom::Start(abs_start))
            .map_err(InspectionError::Io)?;

        let mut buffer = vec![0u8; read_len];
        reader.read_exact(&mut buffer)?;

        let encoded = match options.bytes_format {
            ai_forensics_core::BytesFormat::Hex => hex_encode(&buffer),
            ai_forensics_core::BytesFormat::Base64 => {
                base64::engine::general_purpose::STANDARD.encode(&buffer)
            }
        };

        tensor.bytes = Some(encoded);
        if truncated {
            tensor.truncated = Some(true);
        }

        total_read = total_read.saturating_add(read_len);
    }

    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push_str(&format!("{:02x}", byte));
    }
    output
}

fn build_tree(names: &[String]) -> Vec<TreeNode> {
    let mut root: BTreeMap<String, Node> = BTreeMap::new();
    for name in names {
        let parts: Vec<&str> = name.split('.').collect();
        let mut current = &mut root;
        let mut prefix = String::new();
        for (idx, part) in parts.iter().enumerate() {
            if idx > 0 {
                prefix.push('.');
            }
            prefix.push_str(part);
            let node = current.entry(prefix.clone()).or_default();
            node.count += 1;
            current = &mut node.children;
        }
    }

    root.into_iter()
        .map(|(name, node)| node.into_tree(name))
        .collect()
}

#[derive(Default)]
struct Node {
    count: usize,
    children: BTreeMap<String, Node>,
}

impl Node {
    fn into_tree(self, name: String) -> TreeNode {
        let children = self
            .children
            .into_iter()
            .map(|(child_name, node)| node.into_tree(child_name))
            .collect();
        TreeNode {
            name,
            count: self.count,
            children,
        }
    }
}

fn build_coverage(
    header_end: u64,
    file_len: u64,
    tensors: &[TensorEntry],
    names: &[String],
) -> AddressCoverage {
    let mut ranges = Vec::new();
    ranges.push(AddressRange {
        name: "header".to_string(),
        start: 0,
        end: header_end,
    });

    for (tensor, name) in tensors.iter().zip(names.iter()) {
        let start = header_end.saturating_add(tensor.start);
        let end = header_end.saturating_add(tensor.end);
        ranges.push(AddressRange {
            name: name.clone(),
            start,
            end,
        });
    }

    ranges.sort_by_key(|range| range.start);
    let mut gaps = Vec::new();
    let mut overlaps = false;
    let mut covered_bytes = 0u64;
    let mut cursor = 0u64;

    for range in &ranges {
        if range.start > cursor {
            gaps.push(AddressRange {
                name: "gap".to_string(),
                start: cursor,
                end: range.start,
            });
            covered_bytes = covered_bytes.saturating_add(range.end - range.start);
            cursor = range.end;
        } else {
            if range.start < cursor {
                overlaps = true;
            }
            if range.end > cursor {
                covered_bytes = covered_bytes.saturating_add(range.end - cursor);
                cursor = range.end;
            }
        }
    }

    if cursor < file_len {
        gaps.push(AddressRange {
            name: "gap".to_string(),
            start: cursor,
            end: file_len,
        });
    }

    let full_coverage = gaps.is_empty() && !overlaps && cursor >= file_len;

    AddressCoverage {
        file_len,
        covered_bytes,
        full_coverage,
        ranges,
        gaps,
        overlaps,
    }
}
