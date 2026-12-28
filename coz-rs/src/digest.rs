//! External digest serialization and parsing (`<b64ut>`, `<alg>:<b64ut>`,
//! `coz:<alg>:<b64ut>`).
//!
//! When Coz digest values (`tmb`, `dig`, `cad`, `czd`) are stored outside a
//! Coz message and `alg` is not otherwise available, Coz 1.0 defines a
//! self-describing non-JSON format:
//!
//! - `<b64ut>`: bare canonical `b64ut` digest (algorithm comes from `pay.alg`).
//! - `<alg>:<b64ut>`: labeled digest preserving the original `alg` label.
//! - `coz:<alg>:<b64ut>`: labeled digest with the optional `coz:` prefix.
//!
//! Labels are preserved verbatim (`"ES256"` is never rewritten to `"SHA-256"`).

use alloc::format;
use alloc::string::String;
use core::fmt;
use core::str::FromStr;

use crate::alg::{AnyAlg, validate_alg_name};
use crate::b64::NonEmptyB64;
use crate::error::{Error, Result};

/// A parsed external Coz digest, either bare or algorithm-labeled.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ExternalDigest {
    /// Bare `<b64ut>` digest with no algorithm label.
    Bare(NonEmptyB64),
    /// Labeled `<alg>:<b64ut>` (or `coz:<alg>:<b64ut>`) digest preserving the
    /// original algorithm label.
    Labeled {
        /// Original algorithm label (e.g. `"ES256"`, `"SHA-256"`, or a custom
        /// registered algorithm name).
        alg: String,
        /// Decoded non-empty digest bytes.
        digest: NonEmptyB64,
    },
}

impl ExternalDigest {
    /// Construct a bare external digest.
    #[must_use]
    pub const fn bare(digest: NonEmptyB64) -> Self {
        Self::Bare(digest)
    }

    /// Construct a labeled external digest after validating `alg` as a legal
    /// Coz algorithm label (non-empty, not `"coz"`, no `':'`, not `Unknown*`).
    pub fn labeled(alg: impl Into<String>, digest: NonEmptyB64) -> Result<Self> {
        let alg = alg.into();
        validate_alg_name(&alg)?;
        Ok(Self::Labeled { alg, digest })
    }

    /// Return the original algorithm label, or `None` if this digest is bare.
    #[must_use]
    pub fn alg(&self) -> Option<&str> {
        match self {
            Self::Bare(_) => None,
            Self::Labeled { alg, .. } => Some(alg.as_str()),
        }
    }

    /// Borrow the non-empty digest bytes wrapper.
    #[must_use]
    pub const fn digest(&self) -> &NonEmptyB64 {
        match self {
            Self::Bare(digest) | Self::Labeled { digest, .. } => digest,
        }
    }

    /// Borrow the raw digest bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.digest().as_bytes()
    }

    /// Consume and return the non-empty digest bytes wrapper.
    #[must_use]
    pub fn into_digest(self) -> NonEmptyB64 {
        match self {
            Self::Bare(digest) | Self::Labeled { digest, .. } => digest,
        }
    }

    /// Return `true` if this digest has no algorithm label.
    #[must_use]
    pub const fn is_bare(&self) -> bool {
        matches!(self, Self::Bare(_))
    }

    /// Return `true` if this digest carries an algorithm label.
    #[must_use]
    pub const fn is_labeled(&self) -> bool {
        matches!(self, Self::Labeled { .. })
    }

    /// Format as `coz:<alg>:<b64ut>` if labeled, or `None` if bare.
    ///
    /// A bare digest carries no algorithm label, so it cannot be formatted
    /// with the `coz:<alg>:` prefix.
    #[must_use]
    pub fn to_prefixed_string(&self) -> Option<String> {
        match self {
            Self::Bare(_) => None,
            Self::Labeled { alg, digest } => Some(format!("coz:{alg}:{digest}")),
        }
    }
}

impl fmt::Display for ExternalDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bare(digest) => fmt::Display::fmt(digest, f),
            Self::Labeled { alg, digest } => write!(f, "{alg}:{digest}"),
        }
    }
}

impl FromStr for ExternalDigest {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        parse_digest(s)
    }
}

/// Parse an external Coz digest serialized as `<b64ut>`, `<alg>:<b64ut>`, or
/// `coz:<alg>:<b64ut>`, validating labels against built-in Coz 1.0 algorithms
/// ([`AnyAlg`]).
///
/// For custom registered algorithms, use
/// [`Registry::parse_digest`](crate::Registry::parse_digest).
///
/// Error mapping matches Coz 1.0 (`Coz/coz.go` `ParseDigest`):
/// - Empty input `""` -> [`ErrorCode::Empty`](crate::ErrorCode::Empty)
/// - Malformed bare or labeled syntax, or invalid `b64ut` ->
///   [`ErrorCode::Type`](crate::ErrorCode::Type)
/// - Unrecognized or reserved algorithm label ->
///   [`ErrorCode::UnknownAlg`](crate::ErrorCode::UnknownAlg)
pub fn parse_digest(s: &str) -> Result<ExternalDigest> {
    parse_digest_with(s, |label| label.parse::<AnyAlg>().is_ok())
}

/// Shared parser for [`parse_digest`] and [`Registry::parse_digest`](crate::Registry::parse_digest).
pub(crate) fn parse_digest_with(
    s: &str,
    is_known_alg: impl Fn(&str) -> bool,
) -> Result<ExternalDigest> {
    if s.is_empty() {
        return Err(Error::Empty("empty digest".into()));
    }

    let (label, b64, labeled) = match s.split_once(':') {
        Some(("coz", rest)) => match rest.split_once(':') {
            Some((alg, dig)) => (alg, dig, true),
            None => ("", "", false),
        },
        Some((alg, dig)) => (alg, dig, true),
        None => ("", "", false),
    };

    if !labeled {
        let digest =
            NonEmptyB64::decode(s).map_err(|_| Error::Type(format!("invalid digest `{s}`")))?;
        return Ok(ExternalDigest::Bare(digest));
    }

    if label.is_empty() || b64.is_empty() {
        return Err(Error::Type(format!("invalid labeled digest `{s}`")));
    }

    if validate_alg_name(label).is_err() || !is_known_alg(label) {
        return Err(Error::UnknownAlg(format!("unknown alg `{label}`")));
    }

    let digest =
        NonEmptyB64::decode(b64).map_err(|_| Error::Type(format!("invalid digest `{b64}`")))?;

    Ok(ExternalDigest::Labeled {
        alg: String::from(label),
        digest,
    })
}
