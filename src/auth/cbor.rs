//! Minimal, safe RFC 8949 CBOR decoder (and test encoder) for WebAuthn attestation objects and COSE keys.

use anyhow::{Result, anyhow};

const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq)]
pub enum CborValue {
    Unsigned(u64),
    Negative(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Bool(bool),
    Null,
}

impl CborValue {
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            CborValue::Unsigned(u) => i64::try_from(*u).ok(),
            CborValue::Negative(n) => i64::try_from(*n).ok(),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            CborValue::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            CborValue::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&[(CborValue, CborValue)]> {
        match self {
            CborValue::Map(m) => Some(m.as_slice()),
            _ => None,
        }
    }

    pub fn map_get_str(&self, key: &str) -> Option<&CborValue> {
        self.as_map()?.iter().find_map(|(k, v)| {
            if k.as_text() == Some(key) {
                Some(v)
            } else {
                None
            }
        })
    }

    pub fn map_get_int(&self, key: i64) -> Option<&CborValue> {
        self.as_map()?.iter().find_map(|(k, v)| {
            if k.as_i64() == Some(key) {
                Some(v)
            } else {
                None
            }
        })
    }
}

/// Decode a single CBOR item from the beginning of `input`, returning `(value, remaining_slice)`.
pub fn decode_prefix(input: &[u8]) -> Result<(CborValue, &[u8])> {
    let mut cursor = input;
    let val = decode_item(&mut cursor, 0)?;
    Ok((val, cursor))
}

/// Decode an entire byte slice as a single CBOR value (ignoring no trailing bytes).
pub fn decode(input: &[u8]) -> Result<CborValue> {
    let (val, rest) = decode_prefix(input)?;
    if !rest.is_empty() {
        return Err(anyhow!("unexpected trailing bytes in CBOR ({} remaining)", rest.len()));
    }
    Ok(val)
}

fn read_u8(cursor: &mut &[u8]) -> Result<u8> {
    if cursor.is_empty() {
        return Err(anyhow!("unexpected EOF in CBOR"));
    }
    let b = cursor[0];
    *cursor = &cursor[1..];
    Ok(b)
}

fn read_exact<'a>(cursor: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    if cursor.len() < len {
        return Err(anyhow!(
            "unexpected EOF in CBOR: needed {len} bytes, had {}",
            cursor.len()
        ));
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}

fn read_arg(cursor: &mut &[u8], add_info: u8) -> Result<u64> {
    match add_info {
        0..=23 => Ok(add_info as u64),
        24 => Ok(read_u8(cursor)? as u64),
        25 => {
            let b = read_exact(cursor, 2)?;
            Ok(u16::from_be_bytes([b[0], b[1]]) as u64)
        }
        26 => {
            let b = read_exact(cursor, 4)?;
            Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64)
        }
        27 => {
            let b = read_exact(cursor, 8)?;
            Ok(u64::from_be_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        }
        _ => Err(anyhow!("unsupported CBOR additional info: {add_info}")),
    }
}

fn decode_item(cursor: &mut &[u8], depth: usize) -> Result<CborValue> {
    if depth > MAX_DEPTH {
        return Err(anyhow!("CBOR nesting depth exceeded"));
    }
    let initial = read_u8(cursor)?;
    let major = initial >> 5;
    let add_info = initial & 0x1f;

    match major {
        0 => {
            let v = read_arg(cursor, add_info)?;
            Ok(CborValue::Unsigned(v))
        }
        1 => {
            let v = read_arg(cursor, add_info)?;
            Ok(CborValue::Negative(-1i128 - (v as i128)))
        }
        2 => {
            let len = read_arg(cursor, add_info)? as usize;
            let bytes = read_exact(cursor, len)?;
            Ok(CborValue::Bytes(bytes.to_vec()))
        }
        3 => {
            let len = read_arg(cursor, add_info)? as usize;
            let bytes = read_exact(cursor, len)?;
            let s = String::from_utf8(bytes.to_vec())
                .map_err(|_| anyhow!("invalid UTF-8 in CBOR text string"))?;
            Ok(CborValue::Text(s))
        }
        4 => {
            let len = read_arg(cursor, add_info)? as usize;
            if len > 10_000 {
                return Err(anyhow!("CBOR array too large"));
            }
            let mut items = Vec::with_capacity(len.min(256));
            for _ in 0..len {
                items.push(decode_item(cursor, depth + 1)?);
            }
            Ok(CborValue::Array(items))
        }
        5 => {
            let len = read_arg(cursor, add_info)? as usize;
            if len > 10_000 {
                return Err(anyhow!("CBOR map too large"));
            }
            let mut entries = Vec::with_capacity(len.min(256));
            for _ in 0..len {
                let k = decode_item(cursor, depth + 1)?;
                let v = decode_item(cursor, depth + 1)?;
                entries.push((k, v));
            }
            Ok(CborValue::Map(entries))
        }
        6 => {
            // Semantic tag: consume tag number and decode inner value
            let _tag = read_arg(cursor, add_info)?;
            decode_item(cursor, depth + 1)
        }
        7 => match add_info {
            20 => Ok(CborValue::Bool(false)),
            21 => Ok(CborValue::Bool(true)),
            22 | 23 => Ok(CborValue::Null),
            _ => Err(anyhow!("unsupported CBOR simple/float value: {add_info}")),
        },
        _ => unreachable!(),
    }
}

/// Encode a `CborValue` to canonical definite-length CBOR bytes (used in tests and COSE normalization).
pub fn encode(value: &CborValue) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(value, &mut out);
    out
}

fn write_type_arg(out: &mut Vec<u8>, major: u8, arg: u64) {
    let m = major << 5;
    if arg < 24 {
        out.push(m | (arg as u8));
    } else if arg <= u8::MAX as u64 {
        out.push(m | 24);
        out.push(arg as u8);
    } else if arg <= u16::MAX as u64 {
        out.push(m | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= u32::MAX as u64 {
        out.push(m | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

fn encode_into(value: &CborValue, out: &mut Vec<u8>) {
    match value {
        CborValue::Unsigned(v) => write_type_arg(out, 0, *v),
        CborValue::Negative(v) => {
            let n = (-1i128 - *v) as u64;
            write_type_arg(out, 1, n);
        }
        CborValue::Bytes(b) => {
            write_type_arg(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        CborValue::Text(s) => {
            write_type_arg(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        CborValue::Array(items) => {
            write_type_arg(out, 4, items.len() as u64);
            for item in items {
                encode_into(item, out);
            }
        }
        CborValue::Map(entries) => {
            write_type_arg(out, 5, entries.len() as u64);
            for (k, v) in entries {
                encode_into(k, out);
                encode_into(v, out);
            }
        }
        CborValue::Bool(false) => out.push(0xf4),
        CborValue::Bool(true) => out.push(0xf5),
        CborValue::Null => out.push(0xf6),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_cbor_map() {
        let val = CborValue::Map(vec![
            (CborValue::Unsigned(1), CborValue::Unsigned(2)),
            (CborValue::Unsigned(3), CborValue::Negative(-7)),
            (CborValue::Negative(-1), CborValue::Unsigned(1)),
            (CborValue::Negative(-2), CborValue::Bytes(vec![1, 2, 3, 4])),
            (CborValue::Text("fmt".into()), CborValue::Text("none".into())),
        ]);
        let encoded = encode(&val);
        let decoded = decode(&encoded).unwrap();
        assert_eq!(decoded, val);
        assert_eq!(decoded.map_get_int(3).and_then(|v| v.as_i64()), Some(-7));
        assert_eq!(
            decoded.map_get_str("fmt").and_then(|v| v.as_text()),
            Some("none")
        );
    }
}
