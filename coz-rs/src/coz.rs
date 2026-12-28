//! Coz message types.
//!
//! This module provides [`Pay`] (payload), [`PayBuilder`] for ergonomic
//! construction, and [`Coz`] for signed messages.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::marker::PhantomData;

use base64ct::{Base64UrlUnpadded, Encoding};
#[cfg(feature = "std")]
use indexmap::IndexMap;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::alg::Algorithm;
use crate::canon::{Cad, Czd, canonical_hash};
use crate::error::Result;
use crate::key::{SigningKey, Thumbprint, VerifyingKey};
use crate::raw;
#[cfg(feature = "std")]
use crate::strict::StrictMap;

#[cfg(feature = "std")]
type ExtraMap = IndexMap<String, Value>;
#[cfg(not(feature = "std"))]
type ExtraMap = alloc::collections::BTreeMap<String, Value>;

#[cfg(not(feature = "std"))]
struct StrictMap(ExtraMap);

#[cfg(not(feature = "std"))]
impl<'de> Deserialize<'de> for StrictMap {
    fn deserialize<D: Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        use core::fmt;

        use serde::de::{self, MapAccess, Visitor};
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = StrictMap;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> core::result::Result<Self::Value, A::Error> {
                let mut out = ExtraMap::new();
                while let Some((k, v)) = map.next_entry::<String, Value>()? {
                    if out.contains_key(&k) {
                        return Err(de::Error::custom(format!("duplicate field `{k}`")));
                    }
                    out.insert(k, v);
                }
                Ok(StrictMap(out))
            }
        }
        d.deserialize_map(V)
    }
}

#[cfg(feature = "std")]
fn map_remove(m: &mut ExtraMap, key: &str) -> Option<Value> {
    m.shift_remove(key)
}

#[cfg(not(feature = "std"))]
fn map_remove(m: &mut ExtraMap, key: &str) -> Option<Value> {
    m.remove(key)
}

// ============================================================================
// Pay - Payload
// ============================================================================

/// Standard Coz payload fields.
///
/// Contains the standard fields (`alg`, `now`, `tmb`, `typ`) plus optional
/// message (`msg`) and digest (`dig`) fields.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Pay {
    /// Algorithm name (e.g., "ES256").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,

    /// Unix timestamp of signature.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub now: Option<i64>,

    /// Key thumbprint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tmb: Option<Thumbprint>,

    /// Application-defined type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,

    /// Message content.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub msg: Option<String>,

    /// Digest of external content.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(with = "option_b64")]
    pub dig: Option<Vec<u8>>,

    /// Revocation timestamp.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rvk: Option<i64>,

    /// Additional custom fields.
    #[serde(flatten)]
    pub extra: ExtraMap,
}

/// Helper for optional b64 fields.
mod option_b64 {
    use alloc::vec::Vec;

    use base64ct::{Base64UrlUnpadded, Encoding};
    use serde::Serializer;

    pub fn serialize<S: Serializer>(
        opt: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match opt {
            Some(bytes) => serializer.serialize_str(&Base64UrlUnpadded::encode_string(bytes)),
            None => serializer.serialize_none(),
        }
    }
}

impl<'de> Deserialize<'de> for Pay {
    /// Refuses duplicate members at any depth and `now`/`rvk` outside
    /// 0..=2^53-1 or not an integer (README).
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        use serde::de::Error as _;

        let StrictMap(mut m) = StrictMap::deserialize(deserializer)?;

        fn take<T: serde::de::DeserializeOwned, E: serde::de::Error>(
            m: &mut ExtraMap,
            name: &str,
        ) -> core::result::Result<Option<T>, E> {
            match map_remove(m, name) {
                None | Some(Value::Null) => Ok(None),
                Some(v) => serde_json::from_value(v)
                    .map(Some)
                    .map_err(|e| E::custom(format!("field `{name}`: {e}"))),
            }
        }
        fn time<E: serde::de::Error>(
            m: &mut ExtraMap,
            name: &str,
        ) -> core::result::Result<Option<i64>, E> {
            let Some(n) = take::<i64, E>(m, name)? else {
                return Ok(None);
            };
            raw::check_time(name, n.to_string().as_bytes()).map_err(E::custom)?;
            Ok(Some(n))
        }

        let dig = take::<String, D::Error>(&mut m, "dig")?
            .map(|s| Base64UrlUnpadded::decode_vec(&s).map_err(D::Error::custom))
            .transpose()?;
        Ok(Pay {
            alg: take(&mut m, "alg")?,
            now: time(&mut m, "now")?,
            tmb: take(&mut m, "tmb")?,
            typ: take(&mut m, "typ")?,
            msg: take(&mut m, "msg")?,
            dig,
            rvk: time(&mut m, "rvk")?,
            extra: m,
        })
    }
}

impl Pay {
    /// Create a new empty payload.
    pub fn new() -> Self {
        Self::default()
    }

    /// Check if this is a revocation payload.
    pub fn is_revoke(&self) -> bool {
        self.rvk.map(|r| r > 0).unwrap_or(false)
    }
}

// ============================================================================
// PayBuilder
// ============================================================================

/// Builder for constructing [`Pay`] payloads.
///
/// # Example
///
/// ```ignore
/// let pay = PayBuilder::new()
///     .msg("Hello, Coz!")
///     .typ("example/hello")
///     .build();
/// ```
#[derive(Debug, Default)]
#[must_use = "builders do nothing unless you call .build() or .sign()"]
pub struct PayBuilder {
    pay: Pay,
}

impl PayBuilder {
    /// Create a new builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the message content.
    pub fn msg(mut self, msg: impl Into<String>) -> Self {
        self.pay.msg = Some(msg.into());
        self
    }

    /// Set the type.
    pub fn typ(mut self, typ: impl Into<String>) -> Self {
        self.pay.typ = Some(typ.into());
        self
    }

    /// Set the algorithm.
    pub fn alg(mut self, alg: impl Into<String>) -> Self {
        self.pay.alg = Some(alg.into());
        self
    }

    /// Set the timestamp.
    pub fn now(mut self, now: i64) -> Self {
        self.pay.now = Some(now);
        self
    }

    /// Set the thumbprint.
    pub fn tmb(mut self, tmb: Thumbprint) -> Self {
        self.pay.tmb = Some(tmb);
        self
    }

    /// Set the external content digest.
    pub fn dig(mut self, dig: Vec<u8>) -> Self {
        self.pay.dig = Some(dig);
        self
    }

    /// Set the revocation timestamp.
    pub fn rvk(mut self, rvk: i64) -> Self {
        self.pay.rvk = Some(rvk);
        self
    }

    /// Set a custom field.
    pub fn field(mut self, key: impl Into<String>, value: Value) -> Self {
        self.pay.extra.insert(key.into(), value);
        self
    }

    /// Build the payload.
    pub fn build(self) -> Pay {
        self.pay
    }

    /// Build and sign the payload, returning a [`Coz`] message.
    pub fn sign<A>(mut self, key: &SigningKey<A>) -> Result<Coz<A>>
    where
        A: Algorithm + crate::key::ops::KeyOps,
    {
        // Set standard fields from key
        self.pay.alg = Some(A::NAME.to_string());
        self.pay.tmb = Some(key.thumbprint().clone());

        Coz::sign(self.pay, key)
    }
}

// ============================================================================
// Coz - Signed Message
// ============================================================================

/// A signed Coz message.
///
/// Contains the payload, signature, and computed digests.
#[must_use = "signed messages should not be discarded"]
pub struct Coz<A: Algorithm> {
    /// The payload.
    pub pay: Pay,

    /// Signature over the canonical digest.
    sig: Vec<u8>,

    /// Canonical digest of pay.
    cad: Cad,

    /// Coz digest of {cad, sig}.
    czd: Czd,

    /// Phantom for algorithm.
    _marker: PhantomData<A>,
}

impl<A> Coz<A>
where
    A: Algorithm + crate::key::ops::KeyOps,
{
    /// Sign a payload and create a Coz message.
    pub fn sign(pay: Pay, key: &SigningKey<A>) -> Result<Self> {
        for (name, v) in [("now", pay.now), ("rvk", pay.rvk)] {
            if let Some(v) = v {
                raw::check_time(name, v.to_string().as_bytes())?;
            }
        }
        // Serialize pay to JSON
        let pay_json = serde_json::to_vec(&pay)?;

        // Compute canonical digest
        let cad = canonical_hash::<A>(&pay_json, None)?;

        // Sign the cad
        let sig = key.sign(cad.as_bytes());

        // Compute czd
        let czd = Czd::compute::<A>(&cad, &sig);

        Ok(Self {
            pay,
            sig,
            cad,
            czd,
            _marker: PhantomData,
        })
    }

    /// Verify the signature.
    pub fn verify(&self, key: &VerifyingKey<A>) -> bool {
        key.verify(self.cad.as_bytes(), &self.sig)
    }

    /// Get the signature bytes.
    pub fn sig(&self) -> &[u8] {
        &self.sig
    }

    /// Get the canonical digest.
    pub fn cad(&self) -> &Cad {
        &self.cad
    }

    /// Get the coz digest.
    pub fn czd(&self) -> &Czd {
        &self.czd
    }

    /// Get the algorithm name.
    pub fn algorithm(&self) -> &'static str {
        A::NAME
    }
}

// ============================================================================
// Serialization for Coz
// ============================================================================

/// Algorithm-agnostic JSON representation of a Coz message.
///
/// This type is useful for storage and serialization when the algorithm
/// type is not known at compile time. It contains the raw pay object
/// and signature bytes.
///
/// # Example
///
/// ```ignore
/// use coz::CozJson;
///
/// // Deserialize from JSON
/// let coz: CozJson = serde_json::from_str(json)?;
///
/// // Access fields
/// let sig_bytes = coz.sig();
/// let pay_value = coz.pay();
/// ```
#[derive(Debug, Clone, Serialize)]
pub struct CozJson {
    /// The payload as a raw JSON value.
    pub pay: Value,
    /// The signature bytes (base64url-encoded in JSON).
    #[serde(with = "crate::b64")]
    pub sig: Vec<u8>,
}

impl<'de> Deserialize<'de> for CozJson {
    /// Accepts the plain form `{"pay":..,"sig":..}` and the wrapped form
    /// `{"coz":{"pay":..,"sig":..}}` (README, "Coz object"), refusing
    /// duplicate members at any depth.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        use serde::de::Error as _;

        let StrictMap(mut top) = StrictMap::deserialize(deserializer)?;
        let mut m = match map_remove(&mut top, "coz") {
            None => top,
            Some(Value::Object(inner)) => {
                if top.contains_key("pay") || top.contains_key("sig") {
                    return Err(D::Error::custom(
                        "`coz` wrapper beside top-level `pay` or `sig`",
                    ));
                }
                inner.into_iter().collect::<ExtraMap>()
            },
            Some(_) => return Err(D::Error::custom("`coz` must be an object")),
        };
        let pay = map_remove(&mut m, "pay").ok_or_else(|| D::Error::missing_field("pay"))?;
        let sig = match map_remove(&mut m, "sig") {
            Some(Value::String(s)) => {
                Base64UrlUnpadded::decode_vec(&s).map_err(D::Error::custom)?
            },
            Some(_) => return Err(D::Error::custom("`sig` must be a string")),
            None => return Err(D::Error::missing_field("sig")),
        };
        Ok(CozJson { pay, sig })
    }
}

impl<A: Algorithm + crate::key::ops::KeyOps> Serialize for Coz<A> {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let pay_value = serde_json::to_value(&self.pay).map_err(serde::ser::Error::custom)?;
        let json = CozJson {
            pay: pay_value,
            sig: self.sig.clone(),
        };
        json.serialize(serializer)
    }
}

// ============================================================================
// Runtime verification
// ============================================================================

/// Verify a Coz message signature from JSON components.
///
/// This function enables verification without needing compile-time algorithm types.
/// Returns `None` for unknown algorithms.
///
/// # Arguments
///
/// * `pay_json` - The raw JSON bytes of the pay object
/// * `sig` - The signature bytes
/// * `alg` - The algorithm name (e.g., "ES256", "Ed25519")
/// * `pub_bytes` - The public key bytes
///
/// # Example
///
/// ```ignore
/// let valid = verify_json(pay_json, &sig, "ES256", &pub_bytes);
/// ```
pub fn verify_json(pay_json: &[u8], sig: &[u8], alg: &str, pub_bytes: &[u8]) -> Option<bool> {
    match alg {
        #[cfg(feature = "ecdsa")]
        "ES256" => Some(verify_with_alg::<crate::alg::ES256>(
            pay_json, sig, pub_bytes,
        )),
        #[cfg(feature = "ecdsa")]
        "ES384" => Some(verify_with_alg::<crate::alg::ES384>(
            pay_json, sig, pub_bytes,
        )),
        #[cfg(feature = "ecdsa")]
        "ES512" => Some(verify_with_alg::<crate::alg::ES512>(
            pay_json, sig, pub_bytes,
        )),
        #[cfg(feature = "ed25519")]
        "Ed25519" => Some(verify_with_alg::<crate::alg::Ed25519>(
            pay_json, sig, pub_bytes,
        )),
        _ => {
            let _ = (pay_json, sig, pub_bytes);
            None
        },
    }
}

#[cfg(any(feature = "ecdsa", feature = "ed25519"))]
fn verify_with_alg<A>(pay_json: &[u8], sig: &[u8], pub_bytes: &[u8]) -> bool
where
    A: Algorithm + crate::key::ops::KeyOps,
{
    // Compute canonical hash of pay
    let Ok(cad) = checked_cad::<A>(pay_json) else {
        return false;
    };

    // Create verifying key from pub bytes and verify
    let Some(vk) = create_verifying_key::<A>(pub_bytes) else {
        return false;
    };

    vk.verify(cad.as_bytes(), sig)
}

/// Canonical digest of a raw pay, after the README's `now`/`rvk` range rule.
#[cfg(any(feature = "ecdsa", feature = "ed25519"))]
fn checked_cad<A: Algorithm>(pay_json: &[u8]) -> Result<Cad> {
    raw::check_pay_times(&raw::members(pay_json)?)?;
    canonical_hash::<A>(pay_json, None)
}

#[cfg(any(feature = "ecdsa", feature = "ed25519"))]
fn create_verifying_key<A>(pub_bytes: &[u8]) -> Option<VerifyingKey<A>>
where
    A: Algorithm + crate::key::ops::KeyOps,
{
    crate::key::verifying_key_from_bytes::<A>(pub_bytes)
}

/// Sign a payload and return the signature bytes and cad.
///
/// This function enables signing without needing compile-time algorithm types.
/// Returns `None` for unknown algorithms or signing failures.
///
/// # Arguments
///
/// * `pay_json` - The raw JSON bytes of the pay object
/// * `alg` - The algorithm name (e.g., "ES256", "Ed25519")
/// * `prv_bytes` - The private key bytes
/// * `pub_bytes` - The public key bytes (needed for cad computation)
///
/// # Returns
///
/// A tuple of (signature_bytes, cad_bytes) on success.
pub fn sign_json(
    pay_json: &[u8],
    alg: &str,
    prv_bytes: &[u8],
    pub_bytes: &[u8],
) -> Option<(Vec<u8>, Cad)> {
    match alg {
        #[cfg(feature = "ecdsa")]
        "ES256" => sign_with_alg::<crate::alg::ES256>(pay_json, prv_bytes, pub_bytes),
        #[cfg(feature = "ecdsa")]
        "ES384" => sign_with_alg::<crate::alg::ES384>(pay_json, prv_bytes, pub_bytes),
        #[cfg(feature = "ecdsa")]
        "ES512" => sign_with_alg::<crate::alg::ES512>(pay_json, prv_bytes, pub_bytes),
        #[cfg(feature = "ed25519")]
        "Ed25519" => sign_with_alg::<crate::alg::Ed25519>(pay_json, prv_bytes, pub_bytes),
        _ => {
            let _ = (pay_json, prv_bytes, pub_bytes);
            None
        },
    }
}

#[cfg(any(feature = "ecdsa", feature = "ed25519"))]
fn sign_with_alg<A>(pay_json: &[u8], prv_bytes: &[u8], _pub_bytes: &[u8]) -> Option<(Vec<u8>, Cad)>
where
    A: Algorithm + crate::key::ops::KeyOps,
{
    // Compute canonical hash of pay
    let cad = checked_cad::<A>(pay_json).ok()?;

    // Create signing key from private bytes and sign
    let sk = crate::key::signing_key_from_bytes::<A>(prv_bytes)?;
    let sig = sk.sign(cad.as_bytes());

    Some((sig, cad))
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(all(test, feature = "std", feature = "ecdsa"))]
mod tests {
    use super::*;
    use crate::alg::ES256;

    #[test]
    fn pay_builder_basic() {
        let pay = PayBuilder::new()
            .msg("Hello, Coz!")
            .typ("example/hello")
            .build();

        assert_eq!(pay.msg, Some("Hello, Coz!".to_string()));
        assert_eq!(pay.typ, Some("example/hello".to_string()));
    }

    #[test]
    fn pay_serialize() {
        let pay = PayBuilder::new().msg("test").alg("ES256").build();

        let json = serde_json::to_string(&pay).unwrap();
        assert!(json.contains("\"msg\":\"test\""));
        assert!(json.contains("\"alg\":\"ES256\""));
    }

    #[test]
    fn pay_custom_fields() {
        let pay = PayBuilder::new()
            .msg("test")
            .field("custom", Value::String("value".to_string()))
            .build();

        let json = serde_json::to_string(&pay).unwrap();
        assert!(json.contains("\"custom\":\"value\""));
    }

    #[test]
    fn coz_sign_and_verify() {
        let key = SigningKey::<ES256>::generate();
        let coz = PayBuilder::new()
            .msg("Hello, Coz!")
            .typ("example/hello")
            .sign(&key)
            .unwrap();

        assert!(coz.verify(key.verifying_key()));
        assert_eq!(coz.algorithm(), "ES256");
        assert_eq!(coz.sig().len(), 64);
        assert_eq!(coz.cad().as_bytes().len(), 32);
        assert_eq!(coz.czd().as_bytes().len(), 32);
    }

    #[test]
    fn coz_verify_wrong_key_fails() {
        let key1 = SigningKey::<ES256>::generate();
        let key2 = SigningKey::<ES256>::generate();

        let coz = PayBuilder::new().msg("test").sign(&key1).unwrap();

        assert!(!coz.verify(key2.verifying_key()));
    }

    #[test]
    fn coz_serialize() {
        let key = SigningKey::<ES256>::generate();
        let coz = PayBuilder::new().msg("test").sign(&key).unwrap();

        let json = serde_json::to_string(&coz).unwrap();
        assert!(json.contains("\"pay\":"));
        assert!(json.contains("\"sig\":"));
    }

    #[test]
    fn pay_is_revoke() {
        let mut pay = Pay::new();
        assert!(!pay.is_revoke());

        pay.rvk = Some(1623132000);
        assert!(pay.is_revoke());

        pay.rvk = Some(0);
        assert!(!pay.is_revoke());
    }

    #[test]
    fn unicode_in_message() {
        let key = SigningKey::<ES256>::generate();

        // Test various Unicode content
        let messages = [
            "Hello, 世界!",  // Chinese
            "Привет мир",    // Russian
            "مرحبا بالعالم", // Arabic
            "🔐🔑✅",        // Emoji
            "Ñoño señor",    // Spanish diacritics
            "日本語テスト",  // Japanese
        ];

        for msg in messages {
            let coz = PayBuilder::new().msg(msg).sign(&key).unwrap();

            assert!(coz.verify(key.verifying_key()));
            assert_eq!(coz.pay.msg, Some(msg.to_string()));
        }
    }

    #[test]
    fn nested_json_in_extra_fields() {
        let key = SigningKey::<ES256>::generate();

        // Build with nested JSON structure
        let nested = serde_json::json!({
            "user": {
                "name": "Alice",
                "roles": ["admin", "user"],
                "metadata": {
                    "created": 1623132000,
                    "active": true
                }
            }
        });

        let coz = PayBuilder::new()
            .msg("test")
            .field("data", nested.clone())
            .sign(&key)
            .unwrap();

        assert!(coz.verify(key.verifying_key()));
        assert_eq!(coz.pay.extra.get("data"), Some(&nested));
    }

    #[test]
    fn timestamp_boundary_values() {
        let pay_zero = PayBuilder::new().now(0).build();
        assert_eq!(pay_zero.now, Some(0));

        let pay_one = PayBuilder::new().now(1).build();
        assert_eq!(pay_one.now, Some(1));

        // MAX_SAFE_INTEGER (2^53 - 1)
        let max_safe = 9007199254740991_i64;
        let pay_max = PayBuilder::new().now(max_safe).build();
        assert_eq!(pay_max.now, Some(max_safe));

        // Negative timestamps
        let pay_neg = PayBuilder::new().now(-1).build();
        assert_eq!(pay_neg.now, Some(-1));
    }
}
