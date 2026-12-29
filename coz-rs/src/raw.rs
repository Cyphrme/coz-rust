//! Byte-preserving strict UTF-8 JSON scanner (`#![no_std]` + `alloc`).
//!
//! Coz 1.0 defines canonical form by three rules only (omit fields not in
//! canon, order by canon, omit insignificant whitespace), so value bytes
//! (number spellings such as `1e2`/`1.0`/`12345678901234567890`, string
//! escapes such as `\u0041`, and nested member order) must survive verbatim.
//!
//! This scanner enforces RFC 8259 syntax, valid UTF-8, rejection of lone
//! UTF-16 surrogates (`\ud800`), rejection of trailing tokens, nesting depth
//! bounds, and rejection of duplicate member names at any depth (including
//! Unicode-escaped duplicates such as `"alg"` and `"\u0061lg"`).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::ops::Range;

use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};

/// Maximum JSON nesting depth accepted by the scanner (matches `serde_json`).
const MAX_JSON_DEPTH: usize = 128;

/// One top-level JSON object member.
#[derive(Debug)]
pub(crate) struct Member {
    /// Decoded member name (with JSON escapes unescaped).
    pub name: String,
    /// Raw member key token as received, quotes and escapes included.
    pub key: Vec<u8>,
    /// Compacted member value (insignificant whitespace stripped, value bytes preserved).
    pub value: Vec<u8>,
    /// Byte range of the raw (uncompacted) value in the original input slice.
    #[allow(dead_code)]
    pub raw_range: Range<usize>,
}

/// One top-level JSON object member located in the original input slice
/// without copying or allocating its value bytes.
#[derive(Debug)]
pub(crate) struct MemberSpan {
    /// Decoded member name (with JSON escapes unescaped).
    pub name: String,
    /// Byte range of the raw (uncompacted) value in the original input slice.
    #[allow(dead_code)]
    pub raw_range: Range<usize>,
}

/// RAII guard that zeroizes every [`Member::value`] buffer on drop.
///
/// Used when scanning JSON objects that may contain private key material
/// (`Key` and `Coz` envelopes) so early `?` returns and trailing-data errors
/// never leave unzeroized copies of `"prv"` on the heap.
pub(crate) struct ZeroizingMembers(Vec<Member>);

impl ZeroizingMembers {
    pub(crate) fn as_slice(&self) -> &[Member] {
        &self.0
    }
}

impl Drop for ZeroizingMembers {
    fn drop(&mut self) {
        for m in &mut self.0 {
            m.value.zeroize();
        }
    }
}

/// Validate a single JSON value of any kind for strict Coz 1.0 JSON rules:
/// valid UTF-8, RFC 8259 syntax, no lone surrogates, no duplicate member names
/// at any depth, and no trailing data.
pub(crate) fn check_json_value(input: &[u8]) -> Result<()> {
    let s = core::str::from_utf8(input).map_err(|e| bad(&format!("invalid UTF-8: {e}")))?;
    let mut sc = Scanner::new(input, s);
    sc.ws();
    if sc.peek().is_none() {
        return Err(bad("unexpected end of JSON input"));
    }
    sc.value(None, 0)?;
    sc.ws();
    if sc.i != input.len() {
        return Err(bad("invalid data after top-level value"));
    }
    Ok(())
}

/// Validate and compact a single JSON value of any kind, preserving exact
/// value bytes (number spellings, string escapes, nested member order).
pub(crate) fn compact_value(input: &[u8]) -> Result<Vec<u8>> {
    let s = core::str::from_utf8(input).map_err(|e| bad(&format!("invalid UTF-8: {e}")))?;
    let mut sc = Scanner::new(input, s);
    sc.ws();
    if sc.peek().is_none() {
        return Err(bad("unexpected end of JSON input"));
    }
    let mut out = Vec::with_capacity(input.len());
    sc.value(Some(&mut out), 0)?;
    sc.ws();
    if sc.i != input.len() {
        return Err(bad("invalid data after top-level value"));
    }
    Ok(out)
}

/// Validate and compact a single JSON object.
///
/// Returns:
/// - [`ErrorCode::Json`](crate::ErrorCode::Json) on invalid UTF-8, malformed
///   JSON, lone surrogates, empty input, or trailing data
/// - [`ErrorCode::Duplicate`](crate::ErrorCode::Duplicate) on duplicate member
///   names at any depth (including Unicode-escaped duplicates)
/// - [`ErrorCode::NotObject`](crate::ErrorCode::NotObject) on valid non-object
///   JSON (`null`, `[]`, `1`, `"x"`, `true`, `false`)
pub(crate) fn compact_object(input: &[u8]) -> Result<Vec<u8>> {
    let s = core::str::from_utf8(input).map_err(|e| bad(&format!("invalid UTF-8: {e}")))?;
    let mut sc = Scanner::new(input, s);
    sc.ws();
    match sc.peek() {
        None => Err(bad("unexpected end of JSON input")),
        Some(b'{') => {
            let mut out = Vec::with_capacity(input.len());
            sc.object_into(Some(&mut out), 0)?;
            sc.ws();
            if sc.i != input.len() {
                return Err(bad("invalid data after top-level value"));
            }
            Ok(out)
        },
        Some(_) => {
            sc.value(None, 0)?;
            sc.ws();
            if sc.i != input.len() {
                return Err(bad("invalid data after top-level value"));
            }
            Err(Error::NotObject("must be an object".into()))
        },
    }
}

/// Scan a single JSON object, returning its top-level members in order of
/// appearance while refusing duplicate member names at any depth.
///
/// Returns:
/// - [`ErrorCode::Json`](crate::ErrorCode::Json) on invalid UTF-8, malformed
///   JSON, lone surrogates, empty input, or trailing data
/// - [`ErrorCode::Duplicate`](crate::ErrorCode::Duplicate) on duplicate member
///   names at any depth
/// - [`ErrorCode::NotObject`](crate::ErrorCode::NotObject) on valid non-object
///   JSON
pub(crate) fn members(input: &[u8]) -> Result<Vec<Member>> {
    let s = core::str::from_utf8(input).map_err(|e| bad(&format!("invalid UTF-8: {e}")))?;
    let mut sc = Scanner::new(input, s);
    sc.ws();
    match sc.peek() {
        None => Err(bad("unexpected end of JSON input")),
        Some(b'{') => {
            let mut members = ZeroizingMembers(sc.object(0)?);
            sc.ws();
            if sc.i != input.len() {
                return Err(bad("invalid data after top-level value"));
            }
            Ok(core::mem::take(&mut members.0))
        },
        Some(_) => {
            sc.value(None, 0)?;
            sc.ws();
            if sc.i != input.len() {
                return Err(bad("invalid data after top-level value"));
            }
            Err(Error::NotObject("must be an object".into()))
        },
    }
}

/// Same as [`members`], returning a [`ZeroizingMembers`] guard that wipes all
/// member value buffers on drop (including early `?` error returns).
pub(crate) fn zeroizing_members(input: &[u8]) -> Result<ZeroizingMembers> {
    members(input).map(ZeroizingMembers)
}

/// Scan a single JSON object, validating all nested values (UTF-8, RFC 8259
/// syntax, surrogates, nesting depth, and duplicate member names at any depth)
/// and returning each top-level member's decoded name and raw byte span without
/// allocating or copying value bytes.
pub(crate) fn member_spans(input: &[u8]) -> Result<Vec<MemberSpan>> {
    let s = core::str::from_utf8(input).map_err(|e| bad(&format!("invalid UTF-8: {e}")))?;
    let mut sc = Scanner::new(input, s);
    sc.ws();
    match sc.peek() {
        None => Err(bad("unexpected end of JSON input")),
        Some(b'{') => {
            let spans = sc.object_spans(0)?;
            sc.ws();
            if sc.i != input.len() {
                return Err(bad("invalid data after top-level value"));
            }
            Ok(spans)
        },
        Some(_) => {
            sc.value(None, 0)?;
            sc.ws();
            if sc.i != input.len() {
                return Err(bad("invalid data after top-level value"));
            }
            Err(Error::NotObject("must be an object".into()))
        },
    }
}

/// Decode a single JSON string token into a Rust `String`.
///
/// Valid non-string JSON values (`null`, numbers, booleans, objects, arrays)
/// fail with [`ErrorCode::Type`](crate::ErrorCode::Type); malformed JSON,
/// invalid UTF-8, lone surrogates, or trailing data fail with
/// [`ErrorCode::Json`](crate::ErrorCode::Json).
pub(crate) fn decode_json_string(raw: &[u8]) -> Result<String> {
    let s = core::str::from_utf8(raw).map_err(|e| bad(&format!("invalid UTF-8: {e}")))?;
    let mut sc = Scanner::new(raw, s);
    sc.ws();
    match sc.peek() {
        None => Err(bad("unexpected end of JSON input")),
        Some(b'"') => {
            let (_, decoded) = sc.scan_string(true)?;
            sc.ws();
            if sc.i != raw.len() {
                return Err(bad("invalid data after string value"));
            }
            decoded.ok_or_else(|| bad("internal string decode failure"))
        },
        Some(_) => {
            sc.value(None, 0)?;
            sc.ws();
            if sc.i != raw.len() {
                return Err(bad("invalid data after value"));
            }
            Err(Error::Type("must be a string".into()))
        },
    }
}

/// Decode a JSON array of strings (e.g. `can`).
///
/// Rejects `null`, non-arrays, and arrays containing `null` or any non-string
/// element with [`ErrorCode::Type`](crate::ErrorCode::Type). Accepts `[]`.
pub(crate) fn decode_json_string_array(raw: &[u8]) -> Result<Vec<String>> {
    let s = core::str::from_utf8(raw).map_err(|e| bad(&format!("invalid UTF-8: {e}")))?;
    let mut sc = Scanner::new(raw, s);
    sc.ws();
    match sc.peek() {
        None => Err(bad("unexpected end of JSON input")),
        Some(b'[') => {
            sc.i += 1;
            let mut out = Vec::new();
            let mut first_type_err: Option<Error> = None;
            let mut elem_idx = 0usize;
            sc.ws();
            if sc.peek() == Some(b']') {
                sc.i += 1;
                sc.ws();
                if sc.i != raw.len() {
                    return Err(bad("invalid data after array value"));
                }
                return Ok(out);
            }
            loop {
                sc.ws();
                match sc.peek() {
                    Some(b'"') => {
                        let (_, decoded) = sc.scan_string(true)?;
                        let elem = decoded.ok_or_else(|| bad("internal string decode failure"))?;
                        if first_type_err.is_none() {
                            out.push(elem);
                        }
                    },
                    Some(_) => {
                        sc.value(None, 1)?;
                        if first_type_err.is_none() {
                            first_type_err =
                                Some(Error::Type(format!("/{elem_idx}: must be a string")));
                        }
                    },
                    None => return Err(bad("unterminated array")),
                }
                elem_idx += 1;
                sc.ws();
                match sc.peek() {
                    Some(b',') => sc.i += 1,
                    Some(b']') => {
                        sc.i += 1;
                        break;
                    },
                    _ => return Err(bad("expected `,` or `]`")),
                }
            }
            sc.ws();
            if sc.i != raw.len() {
                return Err(bad("invalid data after array value"));
            }
            if let Some(err) = first_type_err {
                return Err(err);
            }
            Ok(out)
        },
        Some(_) => {
            sc.value(None, 0)?;
            sc.ws();
            if sc.i != raw.len() {
                return Err(bad("invalid data after value"));
            }
            Err(Error::Type("must be an array".into()))
        },
    }
}

/// Compute the exact byte length produced by [`encode_json_string`] for `s`.
#[must_use]
pub(crate) fn encoded_json_string_len(s: &str) -> usize {
    let mut len = 2 + s.len();
    for &b in s.as_bytes() {
        match b {
            b'"' | b'\\' | 0x08 | 0x0c | b'\n' | b'\r' | b'\t' => len += 1,
            0x00..=0x1f => len += 5,
            _ => {},
        }
    }
    len
}

/// Append `s` encoded as an RFC 8259 JSON string to `out`.
///
/// Never escapes `<`, `>`, or `&` (matching Coz 1.0's `EscapeForHTML(false)`
/// requirement).
pub(crate) fn encode_json_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    let bytes = s.as_bytes();
    let mut start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        let esc: Option<&[u8]> = match b {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            0x08 => Some(b"\\b"),
            0x0c => Some(b"\\f"),
            b'\n' => Some(b"\\n"),
            b'\r' => Some(b"\\r"),
            b'\t' => Some(b"\\t"),
            0x00..=0x1f => None,
            _ => continue,
        };
        if let Some(chunk) = bytes.get(start..idx) {
            out.extend_from_slice(chunk);
        }
        if let Some(seq) = esc {
            out.extend_from_slice(seq);
        } else {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let hi = HEX[(b >> 4) as usize];
            let lo = HEX[(b & 0x0f) as usize];
            out.extend_from_slice(&[b'\\', b'u', b'0', b'0', hi, lo]);
        }
        start = idx + 1;
    }
    if let Some(tail) = bytes.get(start..) {
        out.extend_from_slice(tail);
    }
    out.push(b'"');
}

fn bad(msg: &str) -> Error {
    Error::Canonicalization(msg.to_string())
}

struct Scanner<'a> {
    b: &'a [u8],
    s: &'a str,
    i: usize,
}

impl<'a> Scanner<'a> {
    const fn new(b: &'a [u8], s: &'a str) -> Self {
        Self { b, s, i: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn expect(&mut self, c: u8) -> Result<()> {
        if self.peek() == Some(c) {
            self.i += 1;
            Ok(())
        } else {
            Err(bad(&format!("expected `{}` at byte {}", c as char, self.i)))
        }
    }

    fn hex4(&mut self) -> Result<u16> {
        let Some(slice) = self.b.get(self.i..self.i + 4) else {
            return Err(bad("unterminated \\u escape"));
        };
        let mut val = 0u16;
        for &b in slice {
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(bad("invalid hex digit in \\u escape")),
            };
            val = (val << 4) | digit;
        }
        self.i += 4;
        Ok(val)
    }

    /// Scan and validate a JSON string token at the cursor, returning the exact
    /// raw slice (quotes included) and optionally the unescaped `String`.
    fn scan_string(&mut self, decode: bool) -> Result<(&'a [u8], Option<String>)> {
        let start = self.i;
        self.expect(b'"')?;
        let mut decoded = if decode { Some(String::new()) } else { None };
        let mut chunk_start = self.i;

        loop {
            match self.peek() {
                None => return Err(bad("unterminated string")),
                Some(b'"') => {
                    if let Some(buf) = &mut decoded {
                        let chunk = self
                            .s
                            .get(chunk_start..self.i)
                            .ok_or_else(|| bad("invalid UTF-8 boundary in string"))?;
                        buf.push_str(chunk);
                    }
                    self.i += 1;
                    let raw = self
                        .b
                        .get(start..self.i)
                        .ok_or_else(|| bad("unterminated string"))?;
                    return Ok((raw, decoded));
                },
                Some(b'\\') => {
                    if let Some(buf) = &mut decoded {
                        let chunk = self
                            .s
                            .get(chunk_start..self.i)
                            .ok_or_else(|| bad("invalid UTF-8 boundary in string"))?;
                        buf.push_str(chunk);
                    }
                    self.i += 1;
                    let ch = match self.peek() {
                        Some(b'"') => {
                            self.i += 1;
                            '"'
                        },
                        Some(b'\\') => {
                            self.i += 1;
                            '\\'
                        },
                        Some(b'/') => {
                            self.i += 1;
                            '/'
                        },
                        Some(b'b') => {
                            self.i += 1;
                            '\u{0008}'
                        },
                        Some(b'f') => {
                            self.i += 1;
                            '\u{000C}'
                        },
                        Some(b'n') => {
                            self.i += 1;
                            '\n'
                        },
                        Some(b'r') => {
                            self.i += 1;
                            '\r'
                        },
                        Some(b't') => {
                            self.i += 1;
                            '\t'
                        },
                        Some(b'u') => {
                            self.i += 1;
                            let code = self.hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.b.get(self.i..self.i + 2) != Some(b"\\u") {
                                    return Err(bad("invalid surrogate pair"));
                                }
                                self.i += 2;
                                let low = self.hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(bad("invalid surrogate pair"));
                                }
                                let cp = 0x10000u32
                                    + (((code as u32) - 0xD800) << 10)
                                    + ((low as u32) - 0xDC00);
                                char::from_u32(cp).ok_or_else(|| bad("invalid surrogate pair"))?
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(bad("invalid surrogate pair"));
                            } else {
                                char::from_u32(code as u32)
                                    .ok_or_else(|| bad("invalid unicode escape"))?
                            }
                        },
                        _ => return Err(bad("invalid string escape")),
                    };
                    if let Some(buf) = &mut decoded {
                        buf.push(ch);
                    }
                    chunk_start = self.i;
                },
                Some(c) if c < 0x20 => {
                    return Err(bad("unescaped control character in string"));
                },
                Some(_) => {
                    self.i += 1;
                },
            }
        }
    }

    /// Scan and validate an RFC 8259 JSON number, returning its exact raw bytes.
    fn scan_number(&mut self) -> Result<&'a [u8]> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.i += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(bad("leading zero in JSON number"));
                }
            },
            Some(b'1'..=b'9') => {
                self.i += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            },
            _ => return Err(bad("invalid JSON number")),
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(bad("invalid fraction in JSON number"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(bad("invalid exponent in JSON number"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        self.b
            .get(start..self.i)
            .ok_or_else(|| bad("invalid JSON number"))
    }

    fn scan_literal(&mut self, lit: &[u8]) -> Result<&'a [u8]> {
        let end = self
            .i
            .checked_add(lit.len())
            .ok_or_else(|| bad("unexpected end of JSON input"))?;
        match self.b.get(self.i..end) {
            Some(slice) if slice == lit => {
                self.i = end;
                Ok(slice)
            },
            _ => Err(bad("invalid JSON literal")),
        }
    }

    fn object_spans(&mut self, depth: usize) -> Result<Vec<MemberSpan>> {
        let next_depth = depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err(bad("maximum JSON nesting depth exceeded"));
        }
        self.expect(b'{')?;
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(out);
        }
        loop {
            self.ws();
            let (_, decoded) = self.scan_string(true)?;
            let name = decoded.ok_or_else(|| bad("internal key decode failure"))?;
            if !seen.insert(name.clone()) {
                return Err(Error::DuplicateMember(name));
            }
            self.ws();
            self.expect(b':')?;
            self.ws();
            let raw_start = self.i;
            self.value(None, next_depth)?;
            let raw_end = self.i;
            out.push(MemberSpan {
                name,
                raw_range: raw_start..raw_end,
            });
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(out);
                },
                _ => return Err(bad("expected `,` or `}`")),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Vec<Member>> {
        let next_depth = depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err(bad("maximum JSON nesting depth exceeded"));
        }
        self.expect(b'{')?;
        let mut out = ZeroizingMembers(Vec::new());
        let mut seen = BTreeSet::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(core::mem::take(&mut out.0));
        }
        loop {
            self.ws();
            let (key_slice, decoded) = self.scan_string(true)?;
            let key = key_slice.to_vec();
            let name = decoded.ok_or_else(|| bad("internal key decode failure"))?;
            if !seen.insert(name.clone()) {
                return Err(Error::DuplicateMember(name));
            }
            self.ws();
            self.expect(b':')?;
            self.ws();
            let raw_start = self.i;
            let mut value = Zeroizing::new(Vec::new());
            self.value(Some(&mut value), next_depth)?;
            let raw_end = self.i;
            out.0.push(Member {
                name,
                key,
                value: core::mem::take(&mut *value),
                raw_range: raw_start..raw_end,
            });
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(core::mem::take(&mut out.0));
                },
                _ => return Err(bad("expected `,` or `}`")),
            }
        }
    }

    fn object_into(&mut self, mut out: Option<&mut Vec<u8>>, depth: usize) -> Result<()> {
        let next_depth = depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err(bad("maximum JSON nesting depth exceeded"));
        }
        self.expect(b'{')?;
        if let Some(buf) = out.as_deref_mut() {
            buf.push(b'{');
        }
        let mut seen = BTreeSet::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            if let Some(buf) = out.as_deref_mut() {
                buf.push(b'}');
            }
            return Ok(());
        }
        let mut first = true;
        loop {
            self.ws();
            let (key_slice, decoded) = self.scan_string(true)?;
            let name = decoded.ok_or_else(|| bad("internal key decode failure"))?;
            if !seen.insert(name.clone()) {
                return Err(Error::DuplicateMember(name));
            }
            if let Some(buf) = out.as_deref_mut() {
                if !first {
                    buf.push(b',');
                }
                buf.extend_from_slice(key_slice);
            }
            first = false;
            self.ws();
            self.expect(b':')?;
            if let Some(buf) = out.as_deref_mut() {
                buf.push(b':');
            }
            self.ws();
            self.value(out.as_deref_mut(), next_depth)?;
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    if let Some(buf) = out.as_deref_mut() {
                        buf.push(b'}');
                    }
                    return Ok(());
                },
                _ => return Err(bad("expected `,` or `}`")),
            }
        }
    }

    /// Scan one JSON value, optionally appending compacted bytes to `out`
    /// (stripping only insignificant whitespace). When `out` is `None`,
    /// validates syntax, UTF-8, surrogates, depth, and duplicate member names
    /// without allocating or copying value bytes.
    fn value(&mut self, mut out: Option<&mut Vec<u8>>, depth: usize) -> Result<()> {
        match self.peek() {
            Some(b'{') => self.object_into(out, depth),
            Some(b'[') => {
                let next_depth = depth + 1;
                if next_depth > MAX_JSON_DEPTH {
                    return Err(bad("maximum JSON nesting depth exceeded"));
                }
                self.i += 1;
                if let Some(buf) = out.as_deref_mut() {
                    buf.push(b'[');
                }
                self.ws();
                if self.peek() == Some(b']') {
                    self.i += 1;
                    if let Some(buf) = out.as_deref_mut() {
                        buf.push(b']');
                    }
                    return Ok(());
                }
                loop {
                    self.ws();
                    self.value(out.as_deref_mut(), next_depth)?;
                    self.ws();
                    match self.peek() {
                        Some(b',') => {
                            self.i += 1;
                            if let Some(buf) = out.as_deref_mut() {
                                buf.push(b',');
                            }
                        },
                        Some(b']') => {
                            self.i += 1;
                            if let Some(buf) = out.as_deref_mut() {
                                buf.push(b']');
                            }
                            return Ok(());
                        },
                        _ => return Err(bad("expected `,` or `]`")),
                    }
                }
            },
            Some(b'"') => {
                let (s, _) = self.scan_string(false)?;
                if let Some(buf) = out {
                    buf.extend_from_slice(s);
                }
                Ok(())
            },
            Some(b't') => {
                let lit = self.scan_literal(b"true")?;
                if let Some(buf) = out {
                    buf.extend_from_slice(lit);
                }
                Ok(())
            },
            Some(b'f') => {
                let lit = self.scan_literal(b"false")?;
                if let Some(buf) = out {
                    buf.extend_from_slice(lit);
                }
                Ok(())
            },
            Some(b'n') => {
                let lit = self.scan_literal(b"null")?;
                if let Some(buf) = out {
                    buf.extend_from_slice(lit);
                }
                Ok(())
            },
            Some(b'-' | b'0'..=b'9') => {
                let num = self.scan_number()?;
                if let Some(buf) = out {
                    buf.extend_from_slice(num);
                }
                Ok(())
            },
            Some(_) => Err(bad("unexpected token in JSON value")),
            None => Err(bad("unexpected end of JSON input")),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::ErrorCode;

    #[test]
    fn compact_object_preserves_exact_value_bytes() {
        let input = br#" { "z" : 1 , "a" : "<&>\u0041" , "m" : { "b" : 1.0 , "a" : [ 1e3 , 12345678901234567890 ] } } "#;
        let compacted = compact_object(input).unwrap();
        assert_eq!(
            compacted,
            br#"{"z":1,"a":"<&>\u0041","m":{"b":1.0,"a":[1e3,12345678901234567890]}}"#
        );
    }

    #[test]
    fn rejects_non_object_with_not_object_code() {
        for raw in [
            b"null".as_slice(),
            b"[]",
            b"[1,2]",
            b"1",
            b"\"x\"",
            b"true",
            b"false",
        ] {
            assert_eq!(
                compact_object(raw).unwrap_err().code(),
                ErrorCode::NotObject,
                "compact_object({:?})",
                core::str::from_utf8(raw)
            );
            assert_eq!(
                members(raw).unwrap_err().code(),
                ErrorCode::NotObject,
                "members({:?})",
                core::str::from_utf8(raw)
            );
            assert!(check_json_value(raw).is_ok());
        }
    }

    #[test]
    fn rejects_syntax_utf8_surrogates_and_trailing_with_json_code() {
        let bad_cases: &[&[u8]] = &[
            b"",
            b"   ",
            b"{",
            b"{a}",
            b"{\"a\":1,}",
            b"[1,]",
            b"{\"a\":1} {\"b\":2}",
            b"[] 1",
            b"{\"a\":\"\xff\"}",
            b"{\"\xff\":1}",
            br#"{"a":"\ud800"}"#,
            br#"{"a":"\udfff"}"#,
            br#"{"a":"\ud800\u0041"}"#,
            br#"{"a":"\udc00\ud800"}"#,
            br#"{"\ud800":1}"#,
            b"{\"a\":\"line1\nline2\"}",
            br#"{"a":01}"#,
            br#"{"a":+1}"#,
            br#"{"a":1.}"#,
            br#"{"a":1e}"#,
            br#"{"a":1e+}"#,
            br#"{"a":tru}"#,
        ];
        for raw in bad_cases {
            assert_eq!(
                compact_object(raw).unwrap_err().code(),
                ErrorCode::Json,
                "compact_object({raw:?})"
            );
            assert_eq!(
                check_json_value(raw).unwrap_err().code(),
                ErrorCode::Json,
                "check_json_value({raw:?})"
            );
        }
    }

    #[test]
    fn rejects_duplicates_including_escaped_and_surrogate_pair_names() {
        let dup_cases: &[(&[u8], &str)] = &[
            (br#"{"alg":"ES256","alg":"ES384"}"#, "alg"),
            (br#"{"alg":"ES256","\u0061lg":"ES384"}"#, "alg"),
            (br#"{"a":{"b":1,"b":2}}"#, "b"),
            (br#"{"a":[1,{"b":1,"b":2}]}"#, "b"),
            (br#"[{"b":1,"b":2}]"#, "b"),
            ("{\"\\ud83d\\ude00\":1,\"😀\":2}".as_bytes(), "😀"),
            (br#"{"a\/b":1,"a/b":2}"#, "a/b"),
        ];
        for (raw, want) in dup_cases {
            let err = compact_object(raw).unwrap_err();
            assert_eq!(err.code(), ErrorCode::Duplicate, "raw={raw:?}");
            assert!(
                matches!(err, Error::DuplicateMember(ref n) if n == want),
                "expected DuplicateMember({want}), got {err:?}"
            );
        }
    }

    #[test]
    fn valid_surrogate_pair_accepted_and_preserved() {
        let raw = br#"{"emoji":"\ud83d\ude00"}"#;
        assert_eq!(compact_object(raw).unwrap(), raw);
        let ms = members(br#"{"\ud83d\ude00":"ok"}"#).unwrap();
        assert_eq!(ms.len(), 1);
        assert_eq!(ms[0].name, "😀");
        assert_eq!(ms[0].key, br#""\ud83d\ude00""#);
    }

    #[test]
    fn deep_nesting_boundary_accepts_128_containers_and_rejects_129() {
        // 128 nested arrays holding a primitive scalar must succeed (matches serde_json).
        let mut arr_128 = vec![b'['; MAX_JSON_DEPTH];
        arr_128.push(b'1');
        arr_128.extend(core::iter::repeat_n(b']', MAX_JSON_DEPTH));
        assert!(check_json_value(&arr_128).is_ok());
        assert_eq!(compact_value(&arr_128).unwrap(), arr_128);

        // 129 nested arrays must fail with ErrorCode::Json.
        let mut arr_129 = vec![b'['; MAX_JSON_DEPTH + 1];
        arr_129.extend(core::iter::repeat_n(b']', MAX_JSON_DEPTH + 1));
        assert_eq!(
            check_json_value(&arr_129).unwrap_err().code(),
            ErrorCode::Json
        );

        // 128 nested objects holding a primitive scalar must succeed.
        let mut obj_128 = Vec::new();
        for _ in 0..MAX_JSON_DEPTH {
            obj_128.extend_from_slice(br#"{"a":"#);
        }
        obj_128.push(b'1');
        obj_128.extend(core::iter::repeat_n(b'}', MAX_JSON_DEPTH));
        assert!(compact_object(&obj_128).is_ok());
        assert!(members(&obj_128).is_ok());

        // 129 nested objects must fail with ErrorCode::Json.
        let mut obj_129 = Vec::new();
        for _ in 0..=MAX_JSON_DEPTH {
            obj_129.extend_from_slice(br#"{"a":"#);
        }
        obj_129.push(b'1');
        obj_129.extend(core::iter::repeat_n(b'}', MAX_JSON_DEPTH + 1));
        assert_eq!(
            compact_object(&obj_129).unwrap_err().code(),
            ErrorCode::Json
        );
    }

    #[test]
    fn decode_string_and_string_array_rules() {
        assert_eq!(decode_json_string(br#""<&>\u0041""#).unwrap(), "<&>A");
        assert_eq!(decode_json_string(br#""""#).unwrap(), "");
        for bad in [b"null".as_slice(), b"5", b"true", b"[]", b"{}"] {
            assert_eq!(decode_json_string(bad).unwrap_err().code(), ErrorCode::Type);
        }

        assert_eq!(
            decode_json_string_array(b"[]").unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            decode_json_string_array(br#"["alg","now"]"#).unwrap(),
            vec!["alg", "now"]
        );
        for bad in [
            b"null".as_slice(),
            b"\"x\"",
            b"5",
            b"{}",
            br#"["alg",null]"#,
            br#"["alg",5]"#,
        ] {
            assert_eq!(
                decode_json_string_array(bad).unwrap_err().code(),
                ErrorCode::Type
            );
        }
        // Syntax, trailing tokens, and nested duplicates after a non-string element are not masked.
        assert_eq!(
            decode_json_string_array(br#"["alg",5"#).unwrap_err().code(),
            ErrorCode::Json
        );
        assert_eq!(
            decode_json_string_array(br#"["alg",5] 1"#)
                .unwrap_err()
                .code(),
            ErrorCode::Json
        );
        assert_eq!(
            decode_json_string_array(br#"["alg",5,{"a":1,"a":2}]"#)
                .unwrap_err()
                .code(),
            ErrorCode::Duplicate
        );
    }

    #[test]
    fn encode_json_string_does_not_escape_html() {
        let mut out = Vec::new();
        encode_json_string("<&> \"\\ \n\t\x00\x1f\x7f é", &mut out);
        assert_eq!(
            core::str::from_utf8(&out).unwrap(),
            "\"<&> \\\"\\\\ \\n\\t\\u0000\\u001f\x7f é\""
        );
    }
}
