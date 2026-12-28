# AGENTS.md

Project boundary for `coz-rust` (`coz-rs` library crate and `coz-cli`).

## Goal

Bring `coz-rs` to full [Coz 1.0](https://github.com/Cyphrme/Coz) specification
conformance — matching `Cyphrme/Coz` (`Coz_1.0.0`) across all implemented
algorithms, strict field validation, the 16 canonical error codes
(`tests/fixtures/errors.json`), and shared conformance vectors
(`tests/fixtures/vectors.json`) — with a `#![no_std]` + `alloc`,
`#![forbid(unsafe_code)]`, cleanly extensible Rust type architecture.

## Maturity

**`molten`** (pre-1.0). Refactor and replace pre-1.0 APIs cleanly rather than
carrying legacy compatibility shims once downstream callers are updated.

## Invariants

- **Safety & docs:** `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]` on
  `coz-rs`. Zero `.unwrap()`, `.expect()`, or `panic!` in library code; return
  typed `Result<T, Error>` values where every `Error` maps to one of the 16
  canonical `ErrorCode` variants.
- **`no_std` + `alloc` core:** `coz-rs` compiles with
  `--no-default-features --features "sha2"`. `std`-only conveniences (such as
  `Timestamp::now()` and OS RNG helpers) sit behind the `std` feature.
- **MSRV & edition:** Rust `1.88.0`, edition `2024` (pinned in
  `rust-toolchain.toml`). Do not raise MSRV above `1.88`.
- **Feature matrix:**
  - `default`: pure Rust (`std`, `ecdsa`, `es256k`, `ed25519`, `mldsa`, `sha2`,
    `sha3`, `blake3`, `symmetric`).
  - `full`: `default` + `bls12-381` (uses `blst`, which compiles C/assembly).
- **Coz 1.0 conformance:**
  - Strict canonical RFC 4648 URL-safe unpadded base64 (`b64ut`): reject
    padding, non-canonical trailing bits, CR/LF, and non-string JSON values
    (`ErrorCode::Type`); reject empty strings on non-empty wire fields
    (`ErrorCode::Empty`).
  - Strict `Timestamp`: integer in `0..=9_007_199_254_740_991` (`2^53 - 1`),
    rejecting `-0`, floats (`1.0`), exponents (`1e2`), leading zeros, `+`,
    `null`, strings, and out-of-range values (`ErrorCode::Timestamp`).
  - Strict byte-preserving JSON canonicalization: reject invalid UTF-8, lone
    surrogates, trailing data (`ErrorCode::Json`), and duplicate member names at
    any depth including Unicode escapes (`ErrorCode::Duplicate`).
  - Non-global extensible `Registry` for custom hash, signing, and symmetric
    algorithms; reject empty names, `Unknown*` sentinels, `:`, and `"coz"`.
- **Commit hygiene:** Small, atomic Conventional Commits (`<= 50`-char header,
  blank line, why-centric body wrapped at `<= 72` chars, no `Co-Authored-By`
  trailers). Never rewrite history or push without explicit authorization.

## Verification Commands

```bash
cargo check -p coz-rs --all-features
cargo check -p coz-rs --no-default-features --features "sha2"
cargo test -p coz-rs
cargo clippy -p coz-rs --all-targets --all-features -- -D warnings
cargo fmt --check
```

## Known-Unknowns

- **`ES224` (P-224 ECDSA):** Deferred. No maintained RustCrypto `p224` 0.14
  crate currently matches the `ecdsa 0.17` / `digest 0.11` stack.
  *Signpost:* Revisit if `p224` publishes a `0.14` release aligned with
  `elliptic-curve 0.14`.
- **`Ed448` / `Ed448ph`:** Deferred. No audited pure-Rust `no_std` Ed448 crate
  currently aligns with `digest 0.11` and Coz's cofactored `[4]R = [4]([s]B - [k]A)`
  verification rules (`S < L`, accept `S = 0` and low-order points, reject
  non-canonical encodings).
  *Signpost:* Revisit when an audited `no_std` Ed448 implementation aligns with
  `digest 0.11` or if a dedicated curve448 implementation is scoped.
