# Changelog

## coz-rs 0.5.2

- Fix: canonical form follows the README's three steps and no more (omit
  fields not in canon, order by canon, omit insignificant whitespace). Member
  values keep their bytes as received: number spelling (`1e2`, `2.50`), string
  escapes (`\/`, `\u00e9`) and nested member order. Before, values were
  reparsed and reserialized, so cozies signed by other implementations with
  such values failed `verify_json`.
- Fix: duplicate member names are an error at any depth in `canon`,
  `canonical`, `verify_json`, `sign_json`, `Pay` and `CozJson` parsing.
  Invalid UTF-8 in the digest input is an error.
- Fix: `now` and `rvk` must be integers from 0 to 2^53-1. `Pay` parsing,
  `Coz::sign` and the raw `verify_json`/`sign_json` paths refuse values
  outside that range, non-integers and negatives.
- `CozJson` accepts the wrapped form `{"coz":{"pay":..,"sig":..}}`.
- Not changed: algorithm set (ES224, ES256k, Ed448 and Ed25519ph are still
  unsupported), public key point validation, and Ed25519 strictness.
- Known limit: `CozJson.pay` is a parsed `Value`; verify from raw pay bytes
  with `verify_json` to keep value bytes exact.

## coz-rs 0.5.1

- Security: a public key must be a key of its algorithm wherever one is built
  from `(alg, pub)`. `compute_thumbprint_for_alg` (and `Alg::compute_thumbprint`)
  now return `None` for wrong-length bytes, ES256/ES384/ES512 bytes that are
  not a point on the curve, and Ed25519 bytes that are non-canonical or a
  small-order point (the identity included). Ed25519 verification uses
  `verify_strict`. Before, such keys were hashed into a thumbprint and a
  signature no private key made could verify under a small-order Ed25519 key.

## coz-rs 0.5.0

- Security: RustCrypto curve crates move to 0.14 (`p256`, `p384`, `p521`;
  `ecdsa` 0.17, `elliptic-curve` 0.14). This replaces `crypto-bigint` 0.5.5
  with 0.7.11 and clears RUSTSEC-2026-0387 (timing variability).
- Breaking: the associated types of the public `key::ops::KeyOps` trait are
  the curve crates' key types, so they change with the curve crates.
- Behaviour: ES512 signing is now deterministic (RFC 6979). 0.4.1 signed
  ES512 with a random nonce. ES256, ES384 and Ed25519 signatures, public
  keys and thumbprints are byte-identical to 0.4.1, and 0.4.1 signatures
  still verify.
- MSRV is now Rust 1.88, required by the new curve dependency tree.

## coz-cli 0.3.1

- Depends on coz-rs 0.5; no CLI changes.
