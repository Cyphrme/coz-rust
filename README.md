# Coz Rust

[![License](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE.md)

A Rust implementation of the [Coz 1.0](https://github.com/Cyphrme/Coz)
cryptographic JSON messaging specification (`coz-rs`).

## What is Coz?

**Coz** is a cryptographic JSON messaging specification that uses digital
signatures and hashes to ensure secure, human-readable, and interoperable
communication.

### Example Coz Message

```json
{
  "pay": {
    "msg": "Coz is a cryptographic JSON messaging specification.",
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "typ": "cyphr.me/msg/create"
  },
  "sig": "6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoA"
}
```

## Highlights

- **Coz 1.0 spec conformant** — passes **119/119 (100%)** shared conformance
  vectors (`coz-rs/tests/fixtures/vectors.json`, with `--all-features`; 112/119
  under pure-Rust default features, where the 7 `BLS12-381` vectors are opt-in)
  and implements all 16 canonical error codes (`ErrorCode`, matching
  `coz-rs/tests/fixtures/errors.json`).
- **`#![no_std]` + `alloc` core** — works without the standard library via
  `--no-default-features` and explicit RNG/timestamp APIs; `std`-only
  conveniences (OS CSPRNG, `Timestamp::now()`) sit behind the `std` feature.
- **`#![forbid(unsafe_code)]`** — zero `unsafe` in `coz-rs`; private key bytes
  are wrapped in `Zeroizing` and redacted in `Debug` output.
- **Strict wire validation** — byte-preserving JSON canonicalization rejecting
  duplicate member names at any depth (including Unicode escapes), invalid
  UTF-8, lone surrogates, and trailing data; strict canonical unpadded `b64ut`
  (`B64` / `NonEmptyB64`); and strict safe-integer `Timestamp` (`0..=2^53 - 1`).
- **Extensible, non-global `Registry`** — open traits (`HashAlgorithm`,
  `HmacHashAlgorithm`, `SigningAlgorithm`, `SymmetricAlgorithm`) and an
  explicit, clonable `Registry` for composing custom algorithms with zero
  process-global mutable state.
- **MSRV 1.88** — Rust edition 2024.

## Algorithm Support

### Signing Algorithms

10 built-in Coz 1.0 asymmetric signing algorithms are supported (plus extensible
custom signing and symmetric algorithms):

| Algorithm         | Status        | Hash     | `pub` / `prv` / `sig` (B) | Feature     | Notes                                                           |
| ----------------- | ------------- | -------- | ------------------------- | ----------- | --------------------------------------------------------------- |
| `ES256`           | Supported     | SHA-256  | 64 / 32 / 64              | `ecdsa`     | Pure Rust; ECDSA P-256, RFC 6979, low-S normalized, signs H(cad) |
| `ES384`           | Supported     | SHA-384  | 96 / 48 / 96              | `ecdsa`     | Pure Rust; ECDSA P-384, RFC 6979, low-S normalized, signs H(cad) |
| `ES512`           | Supported     | SHA-512  | 132 / 66 / 132            | `ecdsa`     | Pure Rust; ECDSA P-521, RFC 6979, low-S normalized, signs H(cad) |
| `ES256k`          | Supported     | SHA-256  | 64 / 32 / 64              | `es256k`    | Pure Rust; ECDSA secp256k1, RFC 6979, low-S normalized          |
| `Ed25519`         | Supported     | SHA-512  | 32 / 32 / 64              | `ed25519`   | Pure Rust; RFC 8032 signing, ZIP-215 cofactored verification    |
| `Ed25519ph`       | Supported     | SHA-512  | 32 / 32 / 64              | `ed25519`   | Pure Rust; RFC 8032 pre-hashed Ed25519, ZIP-215 verification    |
| `Ed448`           | Supported     | SHAKE256 | 57 / 57 / 114             | `ed448`     | Pure Rust; RFC 8032 signing, canonical + cofactored verification |
| `Ed448ph`         | Supported     | SHAKE256 | 57 / 57 / 114             | `ed448`     | Pure Rust; RFC 8032 pre-hashed Ed448, canonical + cofactored verification |
| `MLDSA65-Ed25519` | Supported     | SHA-512  | 1984 / 64 / 3373          | `mldsa`     | Pure Rust; RFC 10073 post-quantum composite ML-DSA-65 + Ed25519 |
| `BLS12-381`       | Opt-in        | SHA-256  | 96 / 32 / 48              | `bls12-381` | Minimal-signature-size BLS (`NUL` ciphersuite) via audited `blst` |
| Symmetric (custom)| Extensible    | Any HMAC | 0 / >=16 / custom         | `symmetric` | `SymmetricAlgorithm` + `SymmetricKey<S>` + `Registry::register_sym`; no built-ins per Coz 1.0 |
| `ES224`           | Deferred      | SHA-224  | 56 / 28 / 56              | —           | Deferred pending a `p224` release aligned with `ecdsa 0.17`     |

> **Security note (`Ed448` / `Ed448ph`):** Curve448 field and point arithmetic
> uses the pure-Rust `#![no_std]` crate `ed448-goldilocks-plus`, which has not
> undergone a formal third-party cryptographic audit. `coz-rs` encapsulates it
> behind its own constant-time RFC 8032 seed expansion/signing, strict
> RFC 8032 §5.2.3 canonical point decoding, exact `S < L` scalar checking, and
> cofactored `[4]R = [4]([S]B - [k]A)` verification. Disable the `ed448`
> feature with `default-features = false` if you require only audited curve
> backends.

### Hash Algorithms

All 11 normative Coz 1.0 hash algorithms are supported with one-shot hashing,
clone-safe streaming (`HashStreamer`), HMAC (`HmacHashAlgorithm` /
`HashAlg::hmac` when `symmetric` is enabled), and external digests
(`ExternalDigest`: `<b64ut>`, `<alg>:<b64ut>`, and `coz:<alg>:<b64ut>`).

| Family | Algorithms                                                            | Digest Sizes (B)           | Feature  |
| ------ | --------------------------------------------------------------------- | -------------------------- | -------- |
| SHA-2  | `SHA-224`, `SHA-256`, `SHA-384`, `SHA-512`                            | 28, 32, 48, 64             | `sha2`   |
| SHA-3  | `SHA3-224`, `SHA3-256`, `SHA3-384`, `SHA3-512`, `SHAKE128`, `SHAKE256`| 28, 32, 48, 64, 32, 64     | `sha3`   |
| BLAKE3 | `BLAKE3`                                                              | 32                         | `blake3` |

## Cargo Features

| Feature     | Default | Description                                                                                 |
| ----------- | ------- | ------------------------------------------------------------------------------------------- |
| `default`   | Yes     | 100% pure Rust: `std`, `ecdsa`, `es256k`, `ed25519`, `ed448`, `mldsa`, `sha2`, `sha3`, `blake3`, `symmetric` |
| `full`      | No      | `default` + `bls12-381` (uses `blst`, which compiles C/assembly)                            |
| `std`       | Yes     | Enables OS CSPRNG helpers (`generate`, `sign`, `revoke`), `Timestamp::now()`, and `std` impls |
| `sha2`      | Yes     | `SHA-224`, `SHA-256`, `SHA-384`, `SHA-512`                                                  |
| `sha3`      | Yes     | `SHA3-224`, `SHA3-256`, `SHA3-384`, `SHA3-512`, `SHAKE128`, `SHAKE256`                      |
| `blake3`    | Yes     | `BLAKE3`                                                                                    |
| `ecdsa`     | Yes     | `ES256`, `ES384`, `ES512` (enables `sha2`)                                                  |
| `es256k`    | Yes     | `ES256k` (enables `sha2`)                                                                   |
| `ed25519`   | Yes     | `Ed25519`, `Ed25519ph` (enables `sha2`)                                                     |
| `ed448`     | Yes     | `Ed448`, `Ed448ph` (enables `sha3`)                                                         |
| `mldsa`     | Yes     | `MLDSA65-Ed25519` (enables `ed25519`)                                                       |
| `bls12-381` | No      | `BLS12-381` via `blst` (enables `sha2`)                                                     |
| `symmetric` | Yes     | `SymmetricKey<S>`, `compute_symmetric_thumbprint`, and `HmacHashAlgorithm` on built-in hashes |

```toml
# Default pure-Rust feature set
[dependencies]
coz-rs = "0.7"

# Including BLS12-381
[dependencies]
coz-rs = { version = "0.7", features = ["full"] }

# Minimal #![no_std] + alloc build (e.g. ES256 only)
[dependencies]
coz-rs = { version = "0.7", default-features = false, features = ["ecdsa"] }
```

## Usage

### Typed Signing and Verification

```rust
use coz_rs::{ES256, PayBuilder, SigningKey};

// Generate a new ES256 signing key
let key = SigningKey::<ES256>::generate()?;

// Create and sign a payload (populates `alg` and `tmb` from `key`)
let coz = PayBuilder::new()
    .msg("Hello from Coz Rust!")
    .typ("example/hello")
    .sign(&key)?;

// Verify with the strongly typed verifying key
assert!(key.verifying_key().verify_coz(&coz)?);

// Inspect key thumbprint (b64ut)
println!("Key thumbprint: {}", key.thumbprint());
```

### Dynamic Wire Parsing, Metadata, and Verification

Use `Registry::standard()` with wire `Key` and `Coz` when algorithms are
determined at runtime from incoming JSON:

```rust
use coz_rs::{Coz, Key, Registry};

let reg = Registry::standard();

let key_json = br#"{
  "alg": "ES256",
  "pub": "2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g"
}"#;
let coz_json = br#"{
  "pay": {
    "msg": "Coz is a cryptographic JSON messaging specification.",
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "typ": "cyphr.me/msg/create"
  },
  "sig": "6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoA"
}"#;

let key = Key::from_json_bytes(key_json, &reg)?;
let mut coz = Coz::from_json_bytes(coz_json, &reg)?;

// Compute canonical metadata (can, cad, czd, parsed pay)
let meta = coz.meta(&reg)?;
assert_eq!(meta.can, ["msg", "alg", "now", "tmb", "typ"]);

// Or populate coz.can, coz.cad, coz.czd in place
coz.apply_meta(&reg)?;

// Cryptographically verify the envelope
assert!(key.verify_coz(&coz, &reg)?);
```

### External Digests

```rust
use coz_rs::{ExternalDigest, Registry, parse_digest};

// Parse bare <b64ut>, <alg>:<b64ut>, or coz:<alg>:<b64ut>
let d = parse_digest("coz:ES256:U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg")?;
assert_eq!(d.alg(), Some("ES256"));
assert_eq!(d.to_string(), "ES256:U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg");
assert_eq!(
    d.to_prefixed_string().as_deref(),
    Some("coz:ES256:U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg")
);

// For custom registered algorithms, parse via Registry::parse_digest
let reg = Registry::standard();
let bare: ExternalDigest = reg.parse_digest("U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg")?;
assert!(bare.is_bare());
```

### Canonicalization

```rust
use coz_rs::{ES256, Registry, canon, canonical, canonical_hash, canonical_hash_for_alg};

let raw_pay = br#"{ "msg": "Hello", "alg": "ES256" }"#;

// Extract top-level field order (rejecting duplicates at any depth)
let fields = canon(raw_pay)?;
assert_eq!(fields, ["msg", "alg"]);

// Byte-preserving canonical JSON (full or projected subset)
let compact = canonical(raw_pay, None)?;
let subset = canonical(raw_pay, Some(&["alg", "msg"]))?;

// Compute canonical digest (typed or dynamic via Registry)
let cad_typed = canonical_hash::<ES256>(raw_pay, None)?;
let cad_dyn = canonical_hash_for_alg(raw_pay, "ES256", None, &Registry::standard())?;
assert_eq!(cad_typed, cad_dyn);
```

### Key Revocation

Classical keys (`pub.len() <= 132` bytes) embed `"pub"` inside the revoke
payload; post-quantum keys omit `"pub"` from `pay` and attach a public-only
`Key` in `coz.key` via `revoke_with_key`:

```rust
use coz_rs::{ES256, SigningKey, is_valid_rvk, revoke};

let mut key = SigningKey::<ES256>::generate()?;

// Self-revoke at the current UTC timestamp (marks `key` revoked atomically)
let rvk_coz = revoke(&mut key, None)?;
assert!(key.is_revoked());
assert!(key.verifying_key().verify_coz(&rvk_coz)?);

// Or attach a public-only Key in `coz.key` (recommended for large PQ keys)
let rvk_with_key = key.revoke_with_key()?;
assert!(rvk_with_key.key.is_some());

assert!(is_valid_rvk(1_623_132_000));
```

### Custom Symmetric Algorithms

Per the Coz 1.0 specification, `Registry::standard()` registers no built-in
symmetric signing algorithms. Implement `SymmetricAlgorithm` and use either
`SymmetricKey<S>` directly or `Registry::register_sym`:

```rust
use coz_rs::{
    AlgParams, FamAlg, GenAlg, HmacHashAlgorithm, Pay, Registry, Sha256, SymmetricAlgorithm,
    SymmetricKey,
};

struct Hs256;

impl SymmetricAlgorithm for Hs256 {
    const PARAMS: AlgParams = AlgParams::symmetric(
        "HS256",
        GenAlg::Hmac,
        FamAlg::Symmetric,
        "SHA-256",
        32, // hash_size
        32, // prv_size (>= MIN_SYM_PRV_SIZE = 16)
        32, // sig_size
    );
    type Hash = Sha256;

    fn sign(prv: &[u8], cad: &[u8]) -> coz_rs::Result<Vec<u8>> {
        <Sha256 as HmacHashAlgorithm>::hmac(prv, cad)
    }

    fn verify(prv: &[u8], cad: &[u8], sig: &[u8]) -> bool {
        Self::sign(prv, cad).is_ok_and(|expected| {
            expected.len() == sig.len()
                && expected.iter().zip(sig).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
        })
    }
}

// Use strongly typed SymmetricKey<Hs256> directly...
let sym_key = SymmetricKey::<Hs256>::generate()?;
let mut pay = Pay::new();
pay.alg = Some("HS256".into());
pay.msg = Some("authenticated".into());
let coz = sym_key.sign_pay_raw(&pay)?;
assert!(sym_key.verify_coz(&coz)?);

// ...or register in an explicit Registry for dynamic wire Key/Coz dispatch
let mut reg = Registry::standard();
reg.register_sym::<Hs256>()?;
let wire_key = sym_key.to_wire_key();
assert!(wire_key.verify_coz(&coz, &reg)?);
```

### `#![no_std]` + `alloc` Usage

With `default-features = false` (plus desired algorithm features such as
`ecdsa` or `ed25519`), supply an explicit `CryptoRng` and `Timestamp`:

```rust
use coz_rs::{ES256, PayBuilder, SigningKey, Timestamp, revoke_with_rng};
use rand_core::{CryptoRng, Rng};

fn sign_and_revoke_no_std<R: Rng + CryptoRng>(rng: &mut R) -> coz_rs::Result<()> {
    let mut key = SigningKey::<ES256>::generate_with_rng(rng)?;
    let now = Timestamp::from_u64(1_623_132_000)?;

    let coz = PayBuilder::new()
        .msg("Hello from no_std!")
        .now(now.as_i64())
        .sign_with_rng(&key, rng)?;
    assert!(key.verifying_key().verify_coz(&coz)?);

    let rvk = revoke_with_rng(&mut key, now, rng)?;
    assert!(key.verifying_key().verify_coz(&rvk)?);
    Ok(())
}
```

## CLI

The workspace also includes [`coz-cli`](coz-cli/), a command-line interface for
Coz key generation, signing, verification, metadata, and revocation. Updates to
align `coz-cli` with the full Coz 1.0 library API follow separately.

## Specification & Related Projects

- [Coz 1.0 Specification & Reference Implementation (Go)](https://github.com/Cyphrme/Coz)
- [CozJS](https://github.com/Cyphrme/CozJS) — JavaScript implementation
- [`coz-cli`](coz-cli/) — Rust command-line tool in this workspace

## License

BSD-3-Clause. See [LICENSE.md](LICENSE.md).

---

_Coz is created by [Cyphr.me](https://cyphr.me)._
