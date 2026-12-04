# Changelog

## coz-rs 0.7.0

- Add: `check_unique_members`, the duplicate-member scan `canon` and
  `canonical` already apply, public so a caller gets the refusal typed.
- Change: a repeated member name in `canon`, `canonical`, `canonical_hash`
  and `check_unique_members` is now `Error::DuplicateMember(name)` rather
  than a `Canonicalization` string. This adds an `Error` variant, which
  breaks exhaustive matches, so the release is 0.7.0; `Error` is now
  `#[non_exhaustive]`, so later variants are not breaking. `verify_json`
  still returns only `Some(false)` for such a pay; call
  `check_unique_members` first to tell a duplicate from a bad signature.
  The serde `Deserialize` impls of `Pay` and `CozJson` still report it as
  `Error::Json`, since serde errors cannot carry a typed variant.

## coz-rs 0.6.0

- Behaviour: Ed25519 verification follows Coz issue #16 (spec author's
  ruling): `[8]R = [8]([s]B - [k]A)`, reject `S >= L`, accept non-canonical
  point encodings and low-order points (low-order `A`, low-order `R`,
  `S = 0`). This is ZIP-215 verification, provided by `ed25519-zebra` 5.
  0.5.1's refusal of small-order and non-canonical Ed25519 keys is removed;
  `compute_thumbprint_for_alg` refuses an Ed25519 key only when the bytes
  decode to no curve point. Signatures and public keys that 0.5.x produced
  are unchanged.
- Breaking: Ed25519 moves from `ed25519-dalek` to `ed25519-zebra`, so the
  associated types of `key::ops::KeyOps` for `Ed25519` change.
- ECDSA keeps issue #16's rules, now pinned by tests: off-curve public keys
  are refused, low-S is required, and R or S at 0 or at or above n is
  rejected.
- Note: with low-order keys accepted, anyone can produce a signature that
  verifies under such a key for chosen messages. A relying party that must
  exclude them has to do so by key policy; the library no longer does.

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
