//! Byte-preserving JSON member scanner.
//!
//! The README defines canonical form as three steps only (omit fields not in
//! canon, order by canon, omit insignificant whitespace), so value bytes
//! (number spelling, string escapes, nested member order) must reach the
//! digest exactly as received. A parsed-and-reserialized value cannot promise
//! that, so canonicalization works on the input bytes instead.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::{Error, Result};

/// MAX_SAFE_INTEGER: 2^53 - 1 (README, `now` and `rvk`).
pub(crate) const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// One top-level member: its decoded name and its value with insignificant
/// whitespace removed and every other byte kept.
pub(crate) struct Member {
    pub name: String,
    /// The name token as received, quotes and escapes included.
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

/// Scan a JSON object, refusing duplicate member names at any depth.
pub(crate) fn members(input: &[u8]) -> Result<Vec<Member>> {
    // serde_json skips string contents without decoding them, so UTF-8 is
    // checked here (README: non-strict UTF-8 must error). Syntax and nesting
    // depth are serde_json's; the scanner below relies on that but still
    // returns errors rather than indexing.
    core::str::from_utf8(input).map_err(|e| bad(&format!("invalid UTF-8: {e}")))?;
    serde_json::from_slice::<serde::de::IgnoredAny>(input)?;
    let mut s = Scanner { b: input, i: 0 };
    s.ws();
    let members = s.object()?;
    s.ws();
    if s.i != input.len() {
        return Err(bad("trailing bytes after object"));
    }
    Ok(members)
}

/// Check the README range for a raw `now`/`rvk` value (compacted bytes):
/// an integer in `0..=2^53-1`.
pub(crate) fn check_time(name: &str, value: &[u8]) -> Result<()> {
    if value == b"null" {
        return Ok(());
    }
    let n = core::str::from_utf8(value)
        .ok()
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<i64>().ok());
    match n {
        Some(n) if n <= MAX_SAFE_INTEGER => Ok(()),
        _ => Err(Error::InvalidTimestamp(format!(
            "`{name}` must be an integer from 0 to {MAX_SAFE_INTEGER}"
        ))),
    }
}

/// Check `now` and `rvk` in a raw pay.
#[cfg(any(feature = "ecdsa", feature = "ed25519"))]
pub(crate) fn check_pay_times(members: &[Member]) -> Result<()> {
    members
        .iter()
        .filter(|m| m.name == "now" || m.name == "rvk")
        .try_for_each(|m| check_time(&m.name, &m.value))
}

fn bad(msg: &str) -> Error {
    Error::Canonicalization(msg.to_string())
}

struct Scanner<'a> {
    b: &'a [u8],
    i: usize,
}

impl Scanner<'_> {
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

    /// Raw bytes of the string token at the cursor, quotes included.
    fn string(&mut self) -> Result<&[u8]> {
        let start = self.i;
        self.expect(b'"')?;
        loop {
            match self.peek() {
                None => return Err(bad("unterminated string")),
                Some(b'\\') => self.i += 2,
                Some(b'"') => {
                    self.i += 1;
                    return Ok(&self.b[start..self.i]);
                },
                Some(_) => self.i += 1,
            }
        }
    }

    fn object(&mut self) -> Result<Vec<Member>> {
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
            let key_raw = self.string()?.to_vec();
            // Decode escapes so `"a"` and `"a"` count as the same name.
            let name: String = serde_json::from_slice(&key_raw)?;
            if !seen.insert(name.clone()) {
                return Err(Error::DuplicateMember(name));
            }
            self.ws();
            self.expect(b':')?;
            self.ws();
            let mut value = Vec::new();
            self.value(&mut value)?;
            out.push(Member {
                name,
                key: key_raw,
                value,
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

    /// Append one value to `out`, without insignificant whitespace.
    fn value(&mut self, out: &mut Vec<u8>) -> Result<()> {
        match self.peek() {
            Some(b'{') => {
                out.push(b'{');
                for (n, m) in self.object()?.iter().enumerate() {
                    if n > 0 {
                        out.push(b',');
                    }
                    out.extend_from_slice(&m.key);
                    out.push(b':');
                    out.extend_from_slice(&m.value);
                }
                out.push(b'}');
                Ok(())
            },
            Some(b'[') => {
                self.i += 1;
                out.push(b'[');
                self.ws();
                if self.peek() == Some(b']') {
                    self.i += 1;
                    out.push(b']');
                    return Ok(());
                }
                loop {
                    self.ws();
                    self.value(out)?;
                    self.ws();
                    match self.peek() {
                        Some(b',') => {
                            self.i += 1;
                            out.push(b',');
                        },
                        Some(b']') => {
                            self.i += 1;
                            out.push(b']');
                            return Ok(());
                        },
                        _ => return Err(bad("expected `,` or `]`")),
                    }
                }
            },
            Some(b'"') => {
                let s = self.string()?;
                out.extend_from_slice(s);
                Ok(())
            },
            Some(_) => {
                // number, true, false, null
                let start = self.i;
                while !matches!(
                    self.peek(),
                    None | Some(b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')
                ) {
                    self.i += 1;
                }
                out.extend_from_slice(&self.b[start..self.i]);
                Ok(())
            },
            None => Err(bad("unexpected end of input")),
        }
    }
}
