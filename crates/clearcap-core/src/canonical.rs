use std::collections::BTreeSet;

use serde_json::Value;
use sha2::{Digest, Sha256};

pub const MAX_JSON_DEPTH: usize = 64;
pub const MAX_JSON_BYTES: usize = 262_144; // 256 KiB

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalError {
    InputTooLarge,
    DepthLimitExceeded,
    DuplicateObjectKey(String),
    NonFiniteNumber,
    MalformedJson(&'static str),
}

impl std::fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CanonicalError::InputTooLarge => write!(f, "JSON payload exceeds 256 KiB safety limit"),
            CanonicalError::DepthLimitExceeded => {
                write!(f, "JSON nesting exceeds maximum depth ({MAX_JSON_DEPTH})")
            }
            CanonicalError::DuplicateObjectKey(k) => {
                write!(f, "duplicate JSON object key '{k}' rejected (anti-smuggling)")
            }
            CanonicalError::NonFiniteNumber => write!(f, "non-finite JSON number rejected"),
            CanonicalError::MalformedJson(msg) => write!(f, "malformed JSON: {msg}"),
        }
    }
}

/// Constant-time byte slice equality to prevent timing side-channels on hashes/digests.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Depth-bounded, RFC 8785 (JCS) canonical JSON serializer.
/// Sorts object keys by UTF-16 code units (per RFC 8785 §3.2.3) and normalizes numbers.
pub fn canonicalize_json_checked(value: &Value) -> Result<String, CanonicalError> {
    let mut out = String::new();
    write_canonical(value, 0, &mut out)?;
    Ok(out)
}

fn write_canonical(value: &Value, depth: usize, out: &mut String) -> Result<(), CanonicalError> {
    if depth > MAX_JSON_DEPTH {
        return Err(CanonicalError::DepthLimitExceeded);
    }
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(CanonicalError::NonFiniteNumber);
                }
                if f == 0.0 {
                    out.push('0');
                } else if f.fract() == 0.0 && f.abs() < 9_007_199_254_740_992.0 {
                    out.push_str(&(f as i64).to_string());
                } else {
                    out.push_str(&format!("{f}"));
                }
            } else {
                return Err(CanonicalError::NonFiniteNumber);
            }
        }
        Value::String(s) => {
            let escaped = serde_json::to_string(s)
                .map_err(|_| CanonicalError::MalformedJson("string escape error"))?;
            out.push_str(&escaped);
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical(item, depth + 1, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            // RFC 8785 §3.2.3: sort property names by UTF-16 code unit sequence
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, k) in keys.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let key_json = serde_json::to_string(k)
                    .map_err(|_| CanonicalError::MalformedJson("key escape error"))?;
                out.push_str(&key_json);
                out.push(':');
                write_canonical(&map[k], depth + 1, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Backwards-compatible canonicalizer (returns empty fail-closed marker only if depth exceeded).
pub fn canonicalize_json(value: &Value) -> String {
    canonicalize_json_checked(value).unwrap_or_else(|_| "__CLEARCAP_CANONICAL_ERROR__".to_string())
}

pub fn hash_canonical_json_checked(value: &Value) -> Result<String, CanonicalError> {
    let canonical = canonicalize_json_checked(value)?;
    Ok(sha256_str(&canonical))
}

pub fn hash_canonical_json(value: &Value) -> String {
    let canonical = canonicalize_json(value);
    sha256_str(&canonical)
}

pub fn hash_mcp_tool_definition(tool_def: &Value) -> String {
    hash_canonical_json(tool_def)
}

pub fn hash_mcp_tool_definition_checked(tool_def: &Value) -> Result<String, CanonicalError> {
    hash_canonical_json_checked(tool_def)
}

pub fn sha256_str(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Scans raw JSON text BEFORE `serde_json` parsing to reject:
/// 1. Payloads exceeding `MAX_JSON_BYTES`
/// 2. Nesting deeper than `MAX_JSON_DEPTH`
/// 3. Duplicate keys in ANY JSON object (defeats JSON parser-differential smuggling such as
///    `{"amount_usdc": 1, "amount_usdc": 9999}` where parsers disagree on first-vs-last key).
pub fn reject_duplicate_json_keys(raw: &str) -> Result<(), CanonicalError> {
    if raw.len() > MAX_JSON_BYTES {
        return Err(CanonicalError::InputTooLarge);
    }

    let bytes = raw.as_bytes();
    let mut pos = 0usize;

    fn skip_ws(b: &[u8], pos: &mut usize) {
        while *pos < b.len() && matches!(b[*pos], b' ' | b'\t' | b'\r' | b'\n') {
            *pos += 1;
        }
    }

    fn parse_json_string(b: &[u8], pos: &mut usize) -> Result<String, CanonicalError> {
        if *pos >= b.len() || b[*pos] != b'"' {
            return Err(CanonicalError::MalformedJson("expected opening quote"));
        }
        let start = *pos;
        *pos += 1;
        while *pos < b.len() {
            let ch = b[*pos];
            if ch == b'\\' {
                *pos += 2;
                continue;
            }
            if ch == b'"' {
                *pos += 1;
                let slice = std::str::from_utf8(&b[start..*pos])
                    .map_err(|_| CanonicalError::MalformedJson("invalid utf8 in string"))?;
                return serde_json::from_str::<String>(slice)
                    .map_err(|_| CanonicalError::MalformedJson("invalid JSON string escape"));
            }
            if ch < 0x20 {
                return Err(CanonicalError::MalformedJson("unescaped control char in string"));
            }
            *pos += 1;
        }
        Err(CanonicalError::MalformedJson("unterminated string"))
    }

    fn scan_value(b: &[u8], pos: &mut usize, depth: usize) -> Result<(), CanonicalError> {
        if depth > MAX_JSON_DEPTH {
            return Err(CanonicalError::DepthLimitExceeded);
        }
        skip_ws(b, pos);
        if *pos >= b.len() {
            return Err(CanonicalError::MalformedJson("unexpected EOF"));
        }
        match b[*pos] {
            b'{' => {
                *pos += 1;
                let mut seen: BTreeSet<String> = BTreeSet::new();
                skip_ws(b, pos);
                if *pos < b.len() && b[*pos] == b'}' {
                    *pos += 1;
                    return Ok(());
                }
                loop {
                    skip_ws(b, pos);
                    let key = parse_json_string(b, pos)?;
                    if !seen.insert(key.clone()) {
                        return Err(CanonicalError::DuplicateObjectKey(key));
                    }
                    skip_ws(b, pos);
                    if *pos >= b.len() || b[*pos] != b':' {
                        return Err(CanonicalError::MalformedJson("expected ':' after object key"));
                    }
                    *pos += 1;
                    scan_value(b, pos, depth + 1)?;
                    skip_ws(b, pos);
                    if *pos >= b.len() {
                        return Err(CanonicalError::MalformedJson("unterminated object"));
                    }
                    match b[*pos] {
                        b',' => {
                            *pos += 1;
                        }
                        b'}' => {
                            *pos += 1;
                            return Ok(());
                        }
                        _ => {
                            return Err(CanonicalError::MalformedJson("expected ',' or '}' in object"));
                        }
                    }
                }
            }
            b'[' => {
                *pos += 1;
                skip_ws(b, pos);
                if *pos < b.len() && b[*pos] == b']' {
                    *pos += 1;
                    return Ok(());
                }
                loop {
                    scan_value(b, pos, depth + 1)?;
                    skip_ws(b, pos);
                    if *pos >= b.len() {
                        return Err(CanonicalError::MalformedJson("unterminated array"));
                    }
                    match b[*pos] {
                        b',' => {
                            *pos += 1;
                        }
                        b']' => {
                            *pos += 1;
                            return Ok(());
                        }
                        _ => {
                            return Err(CanonicalError::MalformedJson("expected ',' or ']' in array"));
                        }
                    }
                }
            }
            b'"' => {
                let _ = parse_json_string(b, pos)?;
                Ok(())
            }
            _ => {
                // Primitive token (number, true, false, null) — advance until delimiter
                let start = *pos;
                while *pos < b.len()
                    && !matches!(b[*pos], b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']')
                {
                    *pos += 1;
                }
                if *pos == start {
                    return Err(CanonicalError::MalformedJson("unexpected token"));
                }
                Ok(())
            }
        }
    }

    scan_value(bytes, &mut pos, 0)?;
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err(CanonicalError::MalformedJson("trailing characters after JSON root"));
    }
    Ok(())
}
