# CWE → Code Location Traceability

This table maps **Common Weakness Enumerations (CWEs)** to the concrete implementation locations and controls in this project.
It is intended to support **security audits, code reviews, and compliance documentation**.

---

## Legend
* **Status**
  * `Implemented` – code exists and enforces the control
  * `Planned` – design exists; code pending
  * `N/A` – not applicable due to design constraints

---

## Traceability Table

| CWE ID   | CWE Name                                            | Mitigation Strategy                                             | Code Location(s)                                 | Tests                          | Status            |
| -------- | --------------------------------------------------- | --------------------------------------------------------------- | ------------------------------------------------ | ------------------------------ | ----------------- |
| CWE-20   | Improper Input Validation                           | Strict validation of SafeTensors header JSON and tensor schema  | `src/format/header.rs`, `src/validate/schema.rs` | `tests/invalid_header.rs`      | Planned           |
| CWE-1284 | Improper Validation of Specified Quantity in Input  | Cross-check `shape × dtype_size == data_offsets length`         | `src/validate/tensor.rs`                         | `tests/invalid_tensor_size.rs` | Planned           |
| CWE-176  | Improper Handling of Unicode Encoding               | Reject invalid UTF-8 in header and names                        | `src/format/header.rs`                           | `tests/invalid_utf8.rs`        | Planned           |
| CWE-1321 | Improperly Controlled Modification of Object Prototype Attributes | Deserialize JSON into strict typed structures; reject reserved or unexpected keys | `src/format/header.rs`, `src/validate/schema.rs` | `tests/json_reserved_keys.rs`  | Planned           |
| CWE-116  | Improper Encoding or Escaping of Output             | Sanitize and truncate untrusted strings in CLI/log output       | `src/cli/output.rs`                              | `tests/output_sanitization.rs` | Planned           |
| CWE-125  | Out-of-Bounds Read                                  | Bounds checking on all offset-based reads                       | `src/io/reader.rs`                               | `tests/out_of_bounds_read.rs`  | Planned           |
| CWE-787  | Out-of-Bounds Write                                 | Bounded writes during tensor extraction                         | `src/io/extract.rs`                              | `tests/out_of_bounds_write.rs` | Planned           |
| CWE-190  | Integer Overflow or Wraparound                      | Checked arithmetic for offsets, sizes, and counts               | `src/validate/limits.rs`                         | `tests/integer_overflow.rs`    | Planned           |
| CWE-681  | Incorrect Conversion Between Numeric Types          | Checked conversions between `u64`, `usize`, and platform types  | `src/validate/limits.rs`                         | `tests/numeric_casts.rs`       | Planned           |
| CWE-416  | Use After Free                                      | Controlled lifetimes for mmap/IO buffers; minimized `unsafe`    | `src/io/mmap.rs`                                 | `tests/mmap_lifetime.rs`       | Planned           |
| CWE-400  | Uncontrolled Resource Consumption                   | Header size, tensor count, and dimension limits                 | `src/validate/limits.rs`                         | `tests/resource_limits.rs`     | Planned           |
| CWE-770  | Allocation of Resources Without Limits              | Streaming parsing; no bulk allocation from declared sizes       | `src/io/stream.rs`                               | `tests/large_header.rs`        | Planned           |
| CWE-789  | Uncontrolled Memory Allocation                      | Avoid heap allocation proportional to attacker-controlled input | `src/io/reader.rs`                               | `tests/memory_caps.rs`         | Planned           |
| CWE-843  | Access of Resource Using Incompatible Type          | Strict dtype allowlist; no implicit coercion                    | `src/format/dtype.rs`                            | `tests/unknown_dtype.rs`       | Planned           |
| CWE-345  | Insufficient Verification of Data Authenticity      | Explicit non-goal; hashing provided for inspection only         | `src/cli/hash.rs`, `SECURITY.md`                 | `tests/hash_consistency.rs`    | Implemented (Doc) |
| CWE-807  | Reliance on Untrusted Inputs in a Security Decision | Metadata never used for trust or security decisions             | `src/format/metadata.rs`, `SECURITY.md`          | `tests/metadata_ignore.rs`     | Implemented (Doc) |
| CWE-73   | External Control of File Name or Path               | Reject filesystem paths or external references in metadata      | `src/validate/metadata.rs`                       | `tests/metadata_paths.rs`      | Planned           |

---

## Notes for Auditors

* SafeTensors files **do not embed a version marker**; compatibility is enforced via **capabilities-based validation**, not version checks.
* No code execution, dynamic loading, or deserialization into executable structures occurs.
* All parsing logic is designed to be compatible with fuzzing and property-based testing.
* Any use of `unsafe` is localized, documented, and reviewed.

---

## Maintenance Guidance
* New CWEs should be added here before implementation.
* When code is added:
  * Update **Code Location(s)**
  * Update **Tests**
  * Change **Status** to `Implemented`
* CI SHOULD fail if a referenced file is removed without updating this table.

---

