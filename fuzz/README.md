# `coz-rs` Fuzz Targets

Standalone [`cargo-fuzz`](https://rust-fuzz.github.io/book/cargo-fuzz.html) harnesses for
`coz-rs`, excluded from the root Cargo workspace so normal workspace builds remain unaffected.

## Targets

Each target mirrors the corresponding Go fuzzer in [`Cyphrme/Coz`](https://github.com/Cyphrme/Coz):

| Target | Mirrors (Go) | Properties Checked |
| --- | --- | --- |
| `fuzz_b64` | `FuzzB64` | Strict `b64ut` decode/encode bijectivity (`B64` & `NonEmptyB64`), JSON round-trip, raw encode/decode round-trip, canonical `ErrorCode` on errors. |
| `fuzz_timestamp` | `FuzzTimestamp` | `Timestamp::parse_json_bytes` & `Deserialize` range (`0..=2^53 - 1`), byte-identical re-serialization, `ErrorCode::Timestamp` on every rejection. |
| `fuzz_unmarshal` | `FuzzUnmarshal` | Panic-free parsing of `Coz`, `Pay`, and `Key` against `Registry::standard()`, canonical `ErrorCode` on errors, marshal -> unmarshal -> marshal stability, plus `Key::valid`, `Key::consistent`, `Key::refresh_thumbprint`, and `Coz::meta`. |
| `fuzz_verify` | `FuzzVerify` | Panic-free `(key_bytes, coz_bytes)` verification via `Key::verify_coz`, embedded `coz.key.verify_coz`, and `Coz::meta`; verified `Coz` messages still verify after JSON marshal -> unmarshal round-trip. |
| `fuzz_sign_verify` | `FuzzSignVerify` | Pre-generated keys for all 8 built-in signing algorithms (`ES256`, `ES384`, `ES512`, `ES256k`, `Ed25519`, `Ed25519ph`, `BLS12-381`, `MLDSA65-Ed25519`); signed messages verify `Ok(true)`, and mutating a byte of the serialized Coz does not verify `Ok(true)` if `pay` or `sig` changed. |

## Prerequisites

Coverage-guided fuzzing with `cargo-fuzz` requires a nightly Rust toolchain and `cargo-fuzz`:

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
```

## Running Targets

Run any target from the repository root:

```bash
cargo +nightly fuzz run fuzz_b64
cargo +nightly fuzz run fuzz_timestamp
cargo +nightly fuzz run fuzz_unmarshal
cargo +nightly fuzz run fuzz_verify
cargo +nightly fuzz run fuzz_sign_verify
```

Limit execution time or iterations with standard libFuzzer flags after `--`:

```bash
cargo +nightly fuzz run fuzz_unmarshal -- -max_total_time=60
```

## Seeding from Conformance Vectors

You can seed `fuzz_unmarshal` (and single-input parsers) from `coz-rs/tests/fixtures/vectors.json`:

```bash
mkdir -p fuzz/corpus/fuzz_unmarshal
python3 - <<'PY'
import base64, json, pathlib

vec = json.loads(pathlib.Path("coz-rs/tests/fixtures/vectors.json").read_text())
out = pathlib.Path("fuzz/corpus/fuzz_unmarshal")

for name, key in vec.get("keys", {}).items():
    (out / f"key_{name}.json").write_bytes(json.dumps(key, separators=(",", ":")).encode())

for idx, case in enumerate(vec.get("cases", [])):
    if "coz" in case:
        raw = case["coz"].encode()
    elif "coz_b64ut" in case:
        s = case["coz_b64ut"]
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    else:
        continue
    (out / f"case_{idx:03d}.json").write_bytes(raw)
PY
cargo +nightly fuzz run fuzz_unmarshal fuzz/corpus/fuzz_unmarshal
```

## Checking Without Nightly

All 5 targets can be type-checked and linted on the pinned stable toolchain (`rust-toolchain.toml`):

```bash
cargo check --manifest-path fuzz/Cargo.toml --bins
cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings
cargo fmt --manifest-path fuzz/Cargo.toml -- --check
```
