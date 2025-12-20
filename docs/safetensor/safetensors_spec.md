# SafeTensors File Format Specification
**Current Version: v0.7.0 (Inspection-Oriented)**  
**Audience:** Cybersecurity & Tooling Engineers  
**Purpose:** Enable safe, offline inspection of untrusted `.safetensors` files  

---

### 1. Scope & Security Goals  

This document defines the **SafeTensors on-disk file format** as used by the SafeTensors project, with the **baseline behavior anchored at v0.7.0**.  

This specification is written for **model inspection and analysis tools**, not for training or inference. The tool consuming this spec:  

* MUST treat all inputs as **untrusted**  
* MUST NOT execute code  
* MUST NOT allocate memory proportional to attacker-controlled sizes  
* MUST allow safe enumeration of tensors and metadata  
* MAY allow bounded extraction of raw tensor bytes  

---

### 2. High-Level File Structure  

A SafeTensors file consists of:  

```bash
+----------------------+-----------------------------------+
| Header Length (8B)   | Header JSON (N bytes)             |
+----------------------+-----------------------------------+
| Tensor Data (bytes...)                                   |
+----------------------------------------------------------+
```

**2.1 Header Length Field**
* Size: **8 bytes**  
* Type: **unsigned 64-bit integer**  
* Endianness: **little-endian**  
* Meaning: length in **bytes** of the JSON header that immediately follows

**Validation rules:**
* Header length MUST be > 0
* Header length MUST be ≤ a configured safe maximum (RECOMMENDED: 100 MB)
* Header length MUST NOT cause integer overflow when computing offsets

---

### 3. Header JSON  

**3.1 Encoding**
* Encoding: **UTF-8**
* Structure: **JSON object**
* No trailing bytes before tensor data

**3.2 Top-Level Keys**
The header object contains:
* One entry per tensor (key = tensor name)
* Optionally, a reserved metadata entry

Example:

```json
{
  "weight": {
    "dtype": "F32",
    "shape": [768, 768],
    "data_offsets": [0, 2359296]
  },
  "__metadata__": {
    "format": "pt"
  }
}
```

**3.3 Reserved Key: __metadata__**
* OPTIONAL
* Value MUST be a JSON object
* Contents are opaque to the inspection tool
* MUST NOT be interpreted as tensor data

---

### 4. Tensor Entry Schema

Each tensor entry MUST be an object with the following keys:

| Key            | Type                | Meaning                               |
| -------------- | ------------------- | ------------------------------------- |
| `dtype`        | string              | Element data type                     |
| `shape`        | array of integers   | Tensor dimensions                     |
| `data_offsets` | array of 2 integers | Byte range within tensor data section |

**4.1 `data_offsets` Semantics**
* Exactly two elements: `[start, end)`
* Units: **bytes**
* Start is inclusive, end is exclusive
* Offset 0 refers to the **start of tensor data section**, not file start

**Validation rules:**
* `start < end`
* Ranges MUST NOT overlap
* Ranges MUST be within file bounds
* Ranges SHOULD be monotonic (recommended but not required)

---

### 5. Tensor Data Section
* Raw tensor bytes, concatenated
* No compression
* No padding between tensors (padding MAY exist only via offsets)

**5.1 Endianness**
* All numeric tensor data is little-endian

---

### 6. Supported Data Types

**6.1 Canonical DType Table**
| dtype       | Bytes | Notes                |
| ----------- | ----- | -------------------- |
| `BOOL`      | 1     | Boolean              |
| `I8`        | 1     | Signed               |
| `U8`        | 1     | Unsigned             |
| `I16`       | 2     | Signed               |
| `U16`       | 2     | Unsigned             |
| `I32`       | 4     | Signed               |
| `U32`       | 4     | Unsigned             |
| `I64`       | 8     | Signed               |
| `U64`       | 8     | Unsigned             |
| `F16`       | 2     | IEEE 754             |
| `BF16`      | 2     | Brain float          |
| `F32`       | 4     | IEEE 754             |
| `F64`       | 8     | IEEE 754             |
| `COMPLEX64` | 8     | 2 × F32 (real, imag) |

**Validation rule:**
`(product(shape) * dtype_size) == (data_offsets[1] - data_offsets[0])`

---

### 7. Version Differences & Impact Analysis

**7.1 Critical Observation**

> **SafeTensors library versions do NOT generally imply different on-disk formats.**
> Most releases change APIs, validation strictness, or supported dtypes — not file layout.

The file format defined above is **stable from v0.4.0 through v0.7.0**.

**7.2 Version Matrix**

| Version | On-Disk Format Change? | Impact on Inspection Tool        |
| ------- | ---------------------- | -------------------------------- |
| v0.7.0  | ❌ No structural change | Accept `COMPLEX64` dtype       |
| v0.6.2  | ❌ No                   | None                           |
| v0.6.1  | ❌ No                   | Accept `U16`, `U32`, `U64`     |
| v0.6.0  | ❌ No                   | None                           |
| v0.5.3  | ❌ No                   | None                           |
| v0.5.2  | ❌ No                   | None                           |
| v0.5.1  | ❌ No                   | None                           |
| v0.5.0  | ❌ No                   | None                           |
| v0.4.5  | ❌ No                   | None                           |
| v0.4.4  | ❌ No                   | None                           |
| v0.4.3  | ❌ No                   | None                           |
| v0.4.2  | ❌ No                   | None                           |
| v0.4.1  | ❌ No                   | Clarified endianness & padding |
| v0.4.0  | ❌ No                   | Baseline compatibility         |

**7.3 Key Takeaway for Cybersecurity**

* **There is no embedded version marker in the file**
* Inspection tools MUST be **capability-based**, not version-based
* Differences affect:
  * Accepted dtype strings
  * Writer-side validation strictness
* Differences do **not** affect:
  * Header layout
  * Offset semantics
  * JSON schema
  * Byte ordering

---

### 8. Defensive Validation Rules (MANDATORY)  

An inspection tool MUST:
1. Cap header length (RECOMMENDED ≤ 100 MB)
2. Reject invalid UTF-8
3. Reject non-object JSON headers
4. Reject overlapping or out-of-bounds data ranges
5. Reject integer overflow in size calculations
6. Reject unknown dtypes (unless permissive mode enabled)
7. Enforce maximum tensor count (RECOMMENDED ≤ 100k)
8. Avoid allocating based on declared tensor sizes

---

### 9. Capability-Based Compatibility Model (RECOMMENDED)  

Instead of version detection, tools SHOULD implement:  

```text
Capabilities:
- supported_dtypes
- max_header_size
- max_tensor_count
- strict_validation (on/off)
```

A file is acceptable if **all required capabilities are met**, regardless of the library version used to produce it.  

