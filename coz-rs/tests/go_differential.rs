//! Live cross-implementation Go <-> Rust differential interoperability tests
//! against the reference `Cyphrme/Coz` Go implementation.
//!
//! Covers BOTH directions (`Rust -> Go` and `Go -> Rust`) across:
//! - All enabled built-in signing algorithms (`ES256`, `ES384`, `ES512`,
//!   `ES256k`, `Ed25519`, `Ed25519ph`, `Ed448`, `Ed448ph`, `BLS12-381`,
//!   `MLDSA65-Ed25519`)
//! - Symmetric HMAC signing algorithms (`HS256`, `HS512`) registered in both
//!   implementations
//! - All enabled Coz 1.0 hashes (`SHA-224`..`BLAKE3`, 11 total) via
//!   `ExternalDigest` (`<alg>:<b64ut>` and `coz:<alg>:<b64ut>`)
//! - Byte-for-byte parity between `tests/fixtures/{errors,vectors}.json` and
//!   the sibling Go repository's `test/{errors,vectors}.json`
//!
//! Cleanly skips with a notice on stderr ONLY when `go` or the sibling `Coz`
//! repository is genuinely absent from the environment. Never writes into the
//! sibling `Coz` repository: all temporary Go harness files live in
//! `std::env::temp_dir()` and are removed on drop.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use coz_rs::{
    Coz, ExternalDigest, Key, NonEmptyB64, Pay, REVOKE_PUB_MAX, Registry, Timestamp, b64,
    parse_digest,
};
use serde::{Deserialize, Serialize};

// ============================================================================
// Deterministic test CSPRNG & test-only HS256 / HS512 symmetric algorithms
// ============================================================================

struct DeterministicTestRng(u64);

impl DeterministicTestRng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_word(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl rand_core::TryRng for DeterministicTestRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.next_word() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.next_word())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let word = self.next_word().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for DeterministicTestRng {}

#[cfg(all(feature = "symmetric", feature = "sha2"))]
mod sym_algs {
    use coz_rs::alg::{AlgParams, FamAlg, GenAlg, HmacHashAlgorithm, SymmetricAlgorithm};
    use coz_rs::{Sha256, Sha512};

    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    pub struct Hs256;

    impl SymmetricAlgorithm for Hs256 {
        const PARAMS: AlgParams = AlgParams::symmetric(
            "HS256",
            GenAlg::Hmac,
            FamAlg::Symmetric,
            "SHA-256",
            32,
            32,
            32,
        );
        type Hash = Sha256;

        fn sign(prv: &[u8], cad: &[u8]) -> coz_rs::Result<Vec<u8>> {
            <Sha256 as HmacHashAlgorithm>::hmac(prv, cad)
        }

        fn verify(prv: &[u8], cad: &[u8], sig: &[u8]) -> bool {
            Self::sign(prv, cad).is_ok_and(|expected| ct_eq(&expected, sig))
        }
    }

    pub struct Hs512;

    impl SymmetricAlgorithm for Hs512 {
        const PARAMS: AlgParams = AlgParams::symmetric(
            "HS512",
            GenAlg::Hmac,
            FamAlg::Symmetric,
            "SHA-512",
            64,
            64,
            64,
        );
        type Hash = Sha512;

        fn sign(prv: &[u8], cad: &[u8]) -> coz_rs::Result<Vec<u8>> {
            <Sha512 as HmacHashAlgorithm>::hmac(prv, cad)
        }

        fn verify(prv: &[u8], cad: &[u8], sig: &[u8]) -> bool {
            Self::sign(prv, cad).is_ok_and(|expected| ct_eq(&expected, sig))
        }
    }
}

fn differential_registry() -> Registry {
    #[allow(unused_mut)]
    let mut reg = Registry::standard();
    #[cfg(all(feature = "symmetric", feature = "sha2"))]
    {
        reg.register_sym::<sym_algs::Hs256>()
            .expect("register HS256");
        reg.register_sym::<sym_algs::Hs512>()
            .expect("register HS512");
    }
    reg
}

fn enabled_signing_algs() -> Vec<&'static str> {
    #[allow(unused_mut)]
    let mut algs = Vec::new();
    #[cfg(feature = "ecdsa")]
    algs.extend_from_slice(&["ES256", "ES384", "ES512"]);
    #[cfg(feature = "es256k")]
    algs.push("ES256k");
    #[cfg(feature = "ed25519")]
    algs.extend_from_slice(&["Ed25519", "Ed25519ph"]);
    #[cfg(feature = "ed448")]
    algs.extend_from_slice(&["Ed448", "Ed448ph"]);
    #[cfg(feature = "bls12-381")]
    algs.push("BLS12-381");
    #[cfg(feature = "mldsa")]
    algs.push("MLDSA65-Ed25519");
    #[cfg(all(feature = "symmetric", feature = "sha2"))]
    algs.extend_from_slice(&["HS256", "HS512"]);
    algs
}

fn enabled_hash_algs() -> Vec<&'static str> {
    #[allow(unused_mut)]
    let mut algs = Vec::new();
    #[cfg(feature = "sha2")]
    algs.extend_from_slice(&["SHA-224", "SHA-256", "SHA-384", "SHA-512"]);
    #[cfg(feature = "sha3")]
    algs.extend_from_slice(&[
        "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256",
    ]);
    #[cfg(feature = "blake3")]
    algs.push("BLAKE3");
    algs
}

// ============================================================================
// Sibling Go repo discovery & RAII temporary Go harness
// ============================================================================

fn locate_go_coz_repo() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("COZ_GO_DIR") {
        let p = PathBuf::from(explicit);
        if p.join("go.mod").is_file() {
            return fs::canonicalize(p).ok();
        }
    }

    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for ancestor in manifest.ancestors() {
        let candidate = ancestor.join("Coz");
        if candidate.join("go.mod").is_file() {
            return fs::canonicalize(candidate).ok();
        }
    }
    None
}

fn go_is_available() -> bool {
    Command::new("go")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}-{pid}-{seq}"));
        if path.exists() {
            let _ = fs::remove_dir_all(&path);
        }
        fs::create_dir_all(&path).expect("create temp dir for Go differential harness");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Build a temporary Go module's `go.mod` referencing the sibling `Coz` repo
/// via `replace`, copying its `go` directive and `require` lines verbatim so
/// `go run` operates completely offline against the local Go module cache
/// without writing a single byte into `coz_dir`.
fn build_temp_go_mod(coz_dir: &Path) -> (String, String) {
    let raw = fs::read_to_string(coz_dir.join("go.mod")).expect("read sibling Coz/go.mod");
    let mut module_path = String::from("github.com/cyphrme/coz");
    let mut go_directive = String::from("go 1.25.0");
    let mut requires = Vec::new();
    let mut in_require_block = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("module ") {
            module_path = rest.trim().to_string();
        } else if trimmed.starts_with("go ") {
            go_directive = trimmed.to_string();
        } else if trimmed.starts_with("require (") {
            in_require_block = true;
        } else if in_require_block {
            if trimmed == ")" {
                in_require_block = false;
            } else if !trimmed.is_empty() && !trimmed.starts_with("//") {
                requires.push(trimmed.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("require ") {
            requires.push(rest.trim().to_string());
        }
    }

    let mut out = String::new();
    out.push_str("module cozdiff\n\n");
    out.push_str(&go_directive);
    out.push_str("\n\nrequire (\n");
    out.push_str(&format!("\t{module_path} v0.0.0\n"));
    for req in &requires {
        out.push_str(&format!("\t{req}\n"));
    }
    out.push_str(")\n\n");
    out.push_str(&format!("replace {module_path} => {}\n", coz_dir.display()));
    (module_path, out)
}

const GO_HELPER_TEMPLATE: &str = r#"package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"os"
	"slices"

	coz "__COZ_MODULE__"
)

type hmacImpl struct {
	newHash func() hash.Hash
}

func (h hmacImpl) Sign(prv, digest coz.B64) (coz.B64, error) {
	m := hmac.New(h.newHash, prv)
	m.Write(digest)
	return m.Sum(nil), nil
}

func (h hmacImpl) Verify(prv, digest, sig coz.B64) bool {
	s, err := h.Sign(prv, digest)
	if err != nil {
		return false
	}
	return hmac.Equal(s, sig)
}

func registerSymmetric() {
	coz.RegisterSymSigAlg("HS256", coz.SymSigAlgParams{
		Family:  "Symmetric",
		Genus:   "HMAC",
		Hash:    coz.SHA256,
		PrvSize: 32,
		SigSize: 32,
	}, hmacImpl{newHash: sha256.New})

	coz.RegisterSymSigAlg("HS512", coz.SymSigAlgParams{
		Family:  "Symmetric",
		Genus:   "HMAC",
		Hash:    coz.SHA512,
		PrvSize: 64,
		SigSize: 64,
	}, hmacImpl{newHash: sha512.New})
}

type SigningCase struct {
	Alg               string   `json:"alg"`
	IsSymmetric       bool     `json:"is_symmetric"`
	KeyJSON           string   `json:"key_json"`
	Tmb               string   `json:"tmb"`
	CozJSON           string   `json:"coz_json"`
	CozWithMetaJSON   string   `json:"coz_with_meta_json"`
	Cad               string   `json:"cad"`
	Czd               string   `json:"czd"`
	Can               []string `json:"can"`
	RevokeJSON        string   `json:"revoke_json"`
	RevokeWithKeyJSON string   `json:"revoke_with_key_json"`
}

type HashCase struct {
	Alg            string `json:"alg"`
	InputB64       string `json:"input_b64"`
	ExternalDigest string `json:"external_digest"`
}

type VerifyRustRequest struct {
	SigningCases []SigningCase `json:"signing_cases"`
	HashCases    []HashCase    `json:"hash_cases"`
}

type VerifyRustResponse struct {
	VerifiedSigning int `json:"verified_signing"`
	VerifiedHashes  int `json:"verified_hashes"`
}

type GenerateGoRequest struct {
	SigningAlgs []string   `json:"signing_algs"`
	HashCases   []HashCase `json:"hash_cases"`
}

type GenerateGoResponse struct {
	SigningCases []SigningCase `json:"signing_cases"`
	HashCases    []HashCase    `json:"hash_cases"`
}

func failf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func runVerifyRust(input []byte) {
	var req VerifyRustRequest
	if err := json.Unmarshal(input, &req); err != nil {
		failf("decode verify-rust request: %v", err)
	}

	for _, sc := range req.SigningCases {
		k := new(coz.Key)
		if err := k.UnmarshalJSON([]byte(sc.KeyJSON)); err != nil {
			failf("Rust->Go [%s]: Key.UnmarshalJSON failed: %v (key=%s)", sc.Alg, err, sc.KeyJSON)
		}
		if err := k.Consistent(); err != nil {
			failf("Rust->Go [%s]: Key.Consistent failed: %v", sc.Alg, err)
		}
		if k.Tmb.String() != sc.Tmb {
			failf("Rust->Go [%s]: tmb mismatch: go=%s rust=%s", sc.Alg, k.Tmb.String(), sc.Tmb)
		}

		// Verify raw Coz ({pay, sig}) and check Meta byte-for-byte.
		cz := new(coz.Coz)
		if err := cz.UnmarshalJSON([]byte(sc.CozJSON)); err != nil {
			failf("Rust->Go [%s]: Coz.UnmarshalJSON failed: %v", sc.Alg, err)
		}
		ok, err := k.VerifyCoz(cz)
		if err != nil || !ok {
			failf("Rust->Go [%s]: VerifyCoz failed: ok=%v err=%v", sc.Alg, ok, err)
		}

		if !sc.IsSymmetric {
			pubOnly := &coz.Key{Alg: k.Alg, Pub: k.Pub, Tmb: k.Tmb}
			if err := pubOnly.Consistent(); err != nil {
				failf("Rust->Go [%s]: public-only Consistent failed: %v", sc.Alg, err)
			}
			ok, err := pubOnly.VerifyCoz(cz)
			if err != nil || !ok {
				failf("Rust->Go [%s]: public-only VerifyCoz failed: ok=%v err=%v", sc.Alg, ok, err)
			}
		}

		if err := cz.Meta(); err != nil {
			failf("Rust->Go [%s]: Coz.Meta failed: %v", sc.Alg, err)
		}
		if cz.Cad.String() != sc.Cad {
			failf("Rust->Go [%s]: cad mismatch: go=%s rust=%s", sc.Alg, cz.Cad.String(), sc.Cad)
		}
		if cz.Czd.String() != sc.Czd {
			failf("Rust->Go [%s]: czd mismatch: go=%s rust=%s", sc.Alg, cz.Czd.String(), sc.Czd)
		}
		if !slices.Equal(cz.Can, sc.Can) {
			failf("Rust->Go [%s]: can mismatch: go=%v rust=%v", sc.Alg, cz.Can, sc.Can)
		}

		// Also verify Coz carrying pre-computed cad/czd/can from Rust.
		czMeta := new(coz.Coz)
		if err := czMeta.UnmarshalJSON([]byte(sc.CozWithMetaJSON)); err != nil {
			failf("Rust->Go [%s]: CozWithMeta UnmarshalJSON failed: %v", sc.Alg, err)
		}
		ok, err = k.VerifyCoz(czMeta)
		if err != nil || !ok {
			failf("Rust->Go [%s]: VerifyCoz(with meta) failed: ok=%v err=%v", sc.Alg, ok, err)
		}

		// Verify revoke Coz.
		rvk := new(coz.Coz)
		if err := rvk.UnmarshalJSON([]byte(sc.RevokeJSON)); err != nil {
			failf("Rust->Go [%s]: Revoke UnmarshalJSON failed: %v", sc.Alg, err)
		}
		ok, err = k.VerifyCoz(rvk)
		if err != nil || !ok {
			failf("Rust->Go [%s]: VerifyCoz(revoke) failed: ok=%v err=%v", sc.Alg, ok, err)
		}
		if err := rvk.Meta(); err != nil {
			failf("Rust->Go [%s]: revoke Meta failed: %v", sc.Alg, err)
		}
		wantPubInPay := !sc.IsSymmetric && len(k.Pub) <= 132
		hasPubInPay := bytes.Contains(rvk.Pay, []byte(`"pub":`))
		if hasPubInPay != wantPubInPay {
			failf("Rust->Go [%s]: revoke pay pub presence=%v want=%v (pay=%s)", sc.Alg, hasPubInPay, wantPubInPay, rvk.Pay)
		}

		// Verify revoke_with_key Coz (including via rvkKey.Key for asymmetric algs).
		rvkKey := new(coz.Coz)
		if err := rvkKey.UnmarshalJSON([]byte(sc.RevokeWithKeyJSON)); err != nil {
			failf("Rust->Go [%s]: RevokeWithKey UnmarshalJSON failed: %v", sc.Alg, err)
		}
		ok, err = k.VerifyCoz(rvkKey)
		if err != nil || !ok {
			failf("Rust->Go [%s]: VerifyCoz(revoke_with_key) failed: ok=%v err=%v", sc.Alg, ok, err)
		}
		if rvkKey.Key == nil {
			failf("Rust->Go [%s]: revoke_with_key missing coz.key", sc.Alg)
		}
		if len(rvkKey.Key.Prv) != 0 || rvkKey.Key.Rvk != 0 {
			failf("Rust->Go [%s]: revoke_with_key attached prv or rvk", sc.Alg)
		}
		if rvkKey.Key.Tmb.String() != sc.Tmb {
			failf("Rust->Go [%s]: revoke_with_key.key.tmb mismatch: go=%s rust=%s", sc.Alg, rvkKey.Key.Tmb.String(), sc.Tmb)
		}
		if sc.IsSymmetric {
			if len(rvkKey.Key.Pub) != 0 {
				failf("Rust->Go [%s]: symmetric revoke_with_key must not attach pub", sc.Alg)
			}
		} else {
			ok, err = rvkKey.Key.VerifyCoz(rvkKey)
			if err != nil || !ok {
				failf("Rust->Go [%s]: revoke_with_key.Key.VerifyCoz failed: ok=%v err=%v", sc.Alg, ok, err)
			}
		}
	}

	for _, hc := range req.HashCases {
		rawIn, err := coz.Decode(hc.InputB64)
		if err != nil {
			failf("Rust->Go hash [%s]: decode input_b64 failed: %v", hc.Alg, err)
		}
		d, err := coz.Hash(coz.HshAlg(hc.Alg), rawIn)
		if err != nil {
			failf("Rust->Go hash [%s]: coz.Hash failed: %v", hc.Alg, err)
		}
		got := fmt.Sprintf("%s:%s", hc.Alg, d.String())
		if got != hc.ExternalDigest {
			failf("Rust->Go hash [%s]: digest mismatch: go=%s rust=%s", hc.Alg, got, hc.ExternalDigest)
		}
		parsedAlg, parsedDig, err := coz.ParseDigest(hc.ExternalDigest)
		if err != nil || string(parsedAlg) != hc.Alg || !bytes.Equal(parsedDig, d) {
			failf("Rust->Go hash [%s]: ParseDigest(%q) got (%q, %s, %v)", hc.Alg, hc.ExternalDigest, parsedAlg, parsedDig, err)
		}
		parsedAlg2, parsedDig2, err := coz.ParseDigest("coz:" + hc.ExternalDigest)
		if err != nil || string(parsedAlg2) != hc.Alg || !bytes.Equal(parsedDig2, d) {
			failf("Rust->Go hash [%s]: ParseDigest(coz:...) got (%q, %s, %v)", hc.Alg, parsedAlg2, parsedDig2, err)
		}
	}

	out, err := json.Marshal(VerifyRustResponse{
		VerifiedSigning: len(req.SigningCases),
		VerifiedHashes:  len(req.HashCases),
	})
	if err != nil {
		failf("encode response: %v", err)
	}
	os.Stdout.Write(out)
}

func runGenerateGo(input []byte) {
	var req GenerateGoRequest
	if err := json.Unmarshal(input, &req); err != nil {
		failf("decode generate-go request: %v", err)
	}

	resp := GenerateGoResponse{}

	for _, alg := range req.SigningAlgs {
		k, err := coz.NewKey(coz.SEAlg(alg))
		if err != nil {
			failf("Go->Rust [%s]: NewKey failed: %v", alg, err)
		}
		keyJSON, err := coz.Marshal(k)
		if err != nil {
			failf("Go->Rust [%s]: Marshal(key) failed: %v", alg, err)
		}

		payJSON := fmt.Sprintf(
			`{"msg":"Hello Coz 1.0 — 🌍 <&>","alg":%q,"now":1700000000,"tmb":%q,"typ":"cyphr.me/diff/go","unicode":"日本語テスト","num":1.0,"exp":1e2,"nested":{"a":1,"b":"<&>"}}`,
			alg, k.Tmb.String(),
		)
		cz, err := k.SignPayJSON([]byte(payJSON))
		if err != nil {
			failf("Go->Rust [%s]: SignPayJSON failed: %v", alg, err)
		}
		rawCozJSON, err := coz.Marshal(cz)
		if err != nil {
			failf("Go->Rust [%s]: Marshal(coz) failed: %v", alg, err)
		}
		if err := cz.Meta(); err != nil {
			failf("Go->Rust [%s]: Meta failed: %v", alg, err)
		}
		withMetaJSON, err := coz.Marshal(cz)
		if err != nil {
			failf("Go->Rust [%s]: Marshal(cozWithMeta) failed: %v", alg, err)
		}

		k1 := *k
		rvk, err := k1.Revoke()
		if err != nil {
			failf("Go->Rust [%s]: Revoke failed: %v", alg, err)
		}
		rvkJSON, err := coz.Marshal(rvk)
		if err != nil {
			failf("Go->Rust [%s]: Marshal(rvk) failed: %v", alg, err)
		}

		k2 := *k
		rvkKey, err := k2.RevokeWithKey()
		if err != nil {
			failf("Go->Rust [%s]: RevokeWithKey failed: %v", alg, err)
		}
		rvkKeyJSON, err := coz.Marshal(rvkKey)
		if err != nil {
			failf("Go->Rust [%s]: Marshal(rvkKey) failed: %v", alg, err)
		}

		isSym := alg == "HS256" || alg == "HS512"
		resp.SigningCases = append(resp.SigningCases, SigningCase{
			Alg:               alg,
			IsSymmetric:       isSym,
			KeyJSON:           string(keyJSON),
			Tmb:               k.Tmb.String(),
			CozJSON:           string(rawCozJSON),
			CozWithMetaJSON:   string(withMetaJSON),
			Cad:               cz.Cad.String(),
			Czd:               cz.Czd.String(),
			Can:               cz.Can,
			RevokeJSON:        string(rvkJSON),
			RevokeWithKeyJSON: string(rvkKeyJSON),
		})
	}

	for _, hc := range req.HashCases {
		rawIn, err := coz.Decode(hc.InputB64)
		if err != nil {
			failf("Go->Rust hash [%s]: decode input_b64 failed: %v", hc.Alg, err)
		}
		d, err := coz.Hash(coz.HshAlg(hc.Alg), rawIn)
		if err != nil {
			failf("Go->Rust hash [%s]: coz.Hash failed: %v", hc.Alg, err)
		}
		resp.HashCases = append(resp.HashCases, HashCase{
			Alg:            hc.Alg,
			InputB64:       hc.InputB64,
			ExternalDigest: fmt.Sprintf("%s:%s", hc.Alg, d.String()),
		})
	}

	out, err := json.Marshal(resp)
	if err != nil {
		failf("encode generate-go response: %v", err)
	}
	os.Stdout.Write(out)
}

func main() {
	registerSymmetric()
	if len(os.Args) != 2 {
		failf("usage: cozdiff <verify-rust|generate-go>")
	}
	input, err := io.ReadAll(os.Stdin)
	if err != nil {
		failf("read stdin: %v", err)
	}
	switch os.Args[1] {
	case "verify-rust":
		runVerifyRust(input)
	case "generate-go":
		runGenerateGo(input)
	default:
		failf("unknown mode: %s", os.Args[1])
	}
}
"#;

struct GoHarness {
    _temp: TempDirGuard,
    dir: PathBuf,
}

impl GoHarness {
    fn setup(coz_dir: &Path) -> Self {
        let temp = TempDirGuard::create("coz-go-diff");
        let dir = temp.path().to_path_buf();

        let (module_path, go_mod) = build_temp_go_mod(coz_dir);
        fs::write(dir.join("go.mod"), go_mod).expect("write temp go.mod");
        let go_sum_src = coz_dir.join("go.sum");
        if go_sum_src.is_file() {
            fs::copy(&go_sum_src, dir.join("go.sum")).expect("copy go.sum");
        }
        let main_go = GO_HELPER_TEMPLATE.replace("__COZ_MODULE__", &module_path);
        fs::write(dir.join("main.go"), main_go).expect("write temp main.go");

        Self { _temp: temp, dir }
    }

    fn run_json<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
        &self,
        mode: &str,
        req: &Req,
    ) -> Resp {
        let payload = serde_json::to_vec(req).expect("serialize Go harness request");
        let mut child = Command::new("go")
            .args(["run", ".", mode])
            .current_dir(&self.dir)
            .env("GOPROXY", "off")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn `go run` for differential harness");

        {
            let stdin = child.stdin.as_mut().expect("child stdin");
            stdin
                .write_all(&payload)
                .expect("write JSON request to Go harness");
        }

        let output = child
            .wait_with_output()
            .expect("wait for Go differential harness");

        if !output.status.success() {
            panic!(
                "Go differential harness `{mode}` FAILED (status={:?}):\nSTDERR:\n{}\nSTDOUT:\n{}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr),
                String::from_utf8_lossy(&output.stdout),
            );
        }

        serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
            panic!(
                "failed to decode Go harness `{mode}` stdout as JSON: {e}\nSTDOUT:\n{}\nSTDERR:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            )
        })
    }
}

// ============================================================================
// Wire structs shared between Rust and Go differential harness
// ============================================================================

#[derive(Debug, Serialize, Deserialize)]
struct SigningCase {
    alg: String,
    is_symmetric: bool,
    key_json: String,
    tmb: String,
    coz_json: String,
    coz_with_meta_json: String,
    cad: String,
    czd: String,
    can: Vec<String>,
    revoke_json: String,
    revoke_with_key_json: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct HashCase {
    alg: String,
    input_b64: String,
    external_digest: String,
}

#[derive(Debug, Serialize)]
struct VerifyRustRequest {
    signing_cases: Vec<SigningCase>,
    hash_cases: Vec<HashCase>,
}

#[derive(Debug, Deserialize)]
struct VerifyRustResponse {
    verified_signing: usize,
    verified_hashes: usize,
}

#[derive(Debug, Serialize)]
struct GenerateGoRequest {
    signing_algs: Vec<String>,
    hash_cases: Vec<HashCase>,
}

#[derive(Debug, Deserialize)]
struct GenerateGoResponse {
    signing_cases: Vec<SigningCase>,
    hash_cases: Vec<HashCase>,
}

fn hash_test_inputs() -> Vec<Vec<u8>> {
    vec![
        Vec::new(),
        b"abc".to_vec(),
        "Coz 1.0 — 🌍 <&> 日本語".as_bytes().to_vec(),
        (0usize..1025).map(|i| (i % 251) as u8).collect(),
    ]
}

// ============================================================================
// Bidirectional Go <-> Rust differential interop test
// ============================================================================

#[test]
fn go_rust_bidirectional_differential_interop() {
    let Some(coz_dir) = locate_go_coz_repo() else {
        eprintln!(
            "skipping go_differential: sibling Coz repo (`Coz/go.mod`) not found (set COZ_GO_DIR to override)"
        );
        return;
    };
    if !go_is_available() {
        eprintln!("skipping go_differential: `go` toolchain not found on PATH");
        return;
    }

    let reg = differential_registry();
    let signing_algs = enabled_signing_algs();
    let hash_algs = enabled_hash_algs();
    if signing_algs.is_empty() && hash_algs.is_empty() {
        eprintln!("go_differential: no signing or hash features enabled; nothing to cross-verify");
        return;
    }

    let harness = GoHarness::setup(&coz_dir);
    let mut rng = DeterministicTestRng::new(0xC02_D1FF);
    let fixed_now = Timestamp::from_u64(1_700_000_000).expect("valid timestamp");

    // ------------------------------------------------------------------------
    // Direction 1: Rust -> Go
    // ------------------------------------------------------------------------
    let mut rust_signing_cases = Vec::with_capacity(signing_algs.len());
    for &alg in &signing_algs {
        let is_sym = reg.is_symmetric(alg);
        let key = Key::generate_with_rng(alg, Some(fixed_now), &reg, &mut rng)
            .unwrap_or_else(|e| panic!("Rust generate `{alg}` failed: {e}"));
        let tmb = key.tmb.as_ref().expect("generated key has tmb").to_b64();
        let key_json_bytes = key.to_json_bytes().expect("serialize Rust key");
        let key_json = core::str::from_utf8(&key_json_bytes)
            .expect("UTF-8 key JSON")
            .to_owned();

        // Payload with custom fields, Unicode, unescaped HTML (`<&>`), exact numbers, and `now`.
        let mut pay = Pay::new();
        pay.alg = Some(String::from(alg));
        pay.now = Some(fixed_now.as_i64());
        pay.tmb = key.tmb.clone();
        pay.typ = Some(String::from("cyphr.me/diff/rust"));
        pay.msg = Some(String::from("Hello Coz 1.0 — 🌍 <&>"));
        pay.set_custom_value("unicode", &"日本語テスト")
            .expect("set unicode");
        pay.set_custom_raw("num", b"1.0".to_vec()).expect("set num");
        pay.set_custom_raw("exp", b"1e2".to_vec()).expect("set exp");
        pay.set_custom_raw("nested", br#"{"a":1,"b":"<&>"}"#.to_vec())
            .expect("set nested");
        let pay_bytes = pay.to_json_bytes().expect("serialize Rust pay");

        let coz = key
            .sign_pay_json_with_rng(&pay_bytes, fixed_now, &reg, &mut rng)
            .unwrap_or_else(|e| panic!("Rust sign `{alg}` failed: {e}"));
        assert!(
            key.verify_coz(&coz, &reg).expect("Rust self-verify"),
            "Rust self-verify failed for `{alg}`"
        );

        let coz_json =
            String::from_utf8(coz.to_json_bytes().expect("serialize Rust coz")).expect("UTF-8");
        let meta = coz.meta(&reg).expect("Rust meta");
        let mut coz_with_meta = coz.clone();
        coz_with_meta.apply_meta(&reg).expect("Rust apply_meta");
        let coz_with_meta_json =
            String::from_utf8(coz_with_meta.to_json_bytes().expect("serialize meta coz"))
                .expect("UTF-8");

        let mut k_rvk = key.clone();
        let rvk = k_rvk
            .revoke_with_rng(fixed_now, &reg, &mut rng)
            .unwrap_or_else(|e| panic!("Rust revoke `{alg}` failed: {e}"));
        let revoke_json =
            String::from_utf8(rvk.to_json_bytes().expect("serialize revoke")).expect("UTF-8");

        let mut k_rvk_key = key.clone();
        let rvk_key = k_rvk_key
            .revoke_with_key_and_rng(fixed_now, &reg, &mut rng)
            .unwrap_or_else(|e| panic!("Rust revoke_with_key `{alg}` failed: {e}"));
        let revoke_with_key_json =
            String::from_utf8(rvk_key.to_json_bytes().expect("serialize revoke_with_key"))
                .expect("UTF-8");

        rust_signing_cases.push(SigningCase {
            alg: String::from(alg),
            is_symmetric: is_sym,
            key_json,
            tmb,
            coz_json,
            coz_with_meta_json,
            cad: meta.cad.to_b64(),
            czd: meta.czd.expect("signed coz has czd").to_b64(),
            can: meta.can,
            revoke_json,
            revoke_with_key_json,
        });
    }

    let hash_inputs = hash_test_inputs();
    let mut rust_hash_cases = Vec::with_capacity(hash_algs.len() * hash_inputs.len());
    for &alg in &hash_algs {
        let h = reg.hash(alg).expect("registered hash");
        for input in &hash_inputs {
            let digest = h.hash(input);
            let ne = NonEmptyB64::new(digest).expect("non-empty digest");
            let ext = ExternalDigest::labeled(alg, ne).expect("labeled ExternalDigest");
            rust_hash_cases.push(HashCase {
                alg: String::from(alg),
                input_b64: b64::encode(input),
                external_digest: ext.to_string(),
            });
        }
    }

    let verify_resp: VerifyRustResponse = harness.run_json(
        "verify-rust",
        &VerifyRustRequest {
            signing_cases: rust_signing_cases,
            hash_cases: rust_hash_cases,
        },
    );
    assert_eq!(verify_resp.verified_signing, signing_algs.len());
    assert_eq!(
        verify_resp.verified_hashes,
        hash_algs.len() * hash_inputs.len()
    );

    // ------------------------------------------------------------------------
    // Direction 2: Go -> Rust
    // ------------------------------------------------------------------------
    let go_hash_req: Vec<HashCase> = hash_algs
        .iter()
        .flat_map(|&alg| {
            hash_inputs.iter().map(move |input| HashCase {
                alg: String::from(alg),
                input_b64: b64::encode(input),
                external_digest: String::new(),
            })
        })
        .collect();

    let go_resp: GenerateGoResponse = harness.run_json(
        "generate-go",
        &GenerateGoRequest {
            signing_algs: signing_algs.iter().map(|&a| String::from(a)).collect(),
            hash_cases: go_hash_req,
        },
    );
    assert_eq!(go_resp.signing_cases.len(), signing_algs.len());
    assert_eq!(
        go_resp.hash_cases.len(),
        hash_algs.len() * hash_inputs.len()
    );

    for sc in &go_resp.signing_cases {
        let mut key = Key::from_json_bytes(sc.key_json.as_bytes(), &reg)
            .unwrap_or_else(|e| panic!("Go->Rust [{}]: Key::from_json_bytes failed: {e}", sc.alg));
        key.consistent(&reg)
            .unwrap_or_else(|e| panic!("Go->Rust [{}]: Key::consistent failed: {e}", sc.alg));
        let rust_tmb = key.tmb.as_ref().expect("consistent key has tmb").to_b64();
        assert_eq!(
            rust_tmb, sc.tmb,
            "Go->Rust [{}]: thumbprint mismatch",
            sc.alg
        );

        let coz = Coz::from_json_bytes(sc.coz_json.as_bytes(), &reg)
            .unwrap_or_else(|e| panic!("Go->Rust [{}]: Coz::from_json_bytes failed: {e}", sc.alg));
        assert!(
            key.verify_coz(&coz, &reg)
                .unwrap_or_else(|e| panic!("Go->Rust [{}]: Key::verify_coz errored: {e}", sc.alg)),
            "Go->Rust [{}]: Key::verify_coz returned false",
            sc.alg
        );

        if !sc.is_symmetric {
            let pub_only = key.public_only(&reg);
            assert!(
                pub_only.verify_coz(&coz, &reg).unwrap_or_else(|e| {
                    panic!("Go->Rust [{}]: public-only verify_coz errored: {e}", sc.alg)
                }),
                "Go->Rust [{}]: public-only verify_coz returned false",
                sc.alg
            );
        }

        let meta = coz
            .meta(&reg)
            .unwrap_or_else(|e| panic!("Go->Rust [{}]: Coz::meta failed: {e}", sc.alg));
        assert_eq!(
            meta.cad.to_b64(),
            sc.cad,
            "Go->Rust [{}]: cad mismatch",
            sc.alg
        );
        assert_eq!(
            meta.czd.as_ref().expect("meta czd").to_b64(),
            sc.czd,
            "Go->Rust [{}]: czd mismatch",
            sc.alg
        );
        assert_eq!(meta.can, sc.can, "Go->Rust [{}]: can mismatch", sc.alg);

        // Verify Go's Coz carrying pre-computed Meta fields too.
        let coz_with_meta = Coz::from_json_bytes(sc.coz_with_meta_json.as_bytes(), &reg)
            .unwrap_or_else(|e| {
                panic!(
                    "Go->Rust [{}]: Coz(with meta)::from_json_bytes failed: {e}",
                    sc.alg
                )
            });
        assert!(
            key.verify_coz(&coz_with_meta, &reg).unwrap_or_else(|e| {
                panic!("Go->Rust [{}]: verify_coz(with meta) errored: {e}", sc.alg)
            }),
            "Go->Rust [{}]: verify_coz(with meta) returned false",
            sc.alg
        );

        // Verify Go's revoke Coz.
        let rvk = Coz::from_json_bytes(sc.revoke_json.as_bytes(), &reg).unwrap_or_else(|e| {
            panic!(
                "Go->Rust [{}]: revoke Coz::from_json_bytes failed: {e}",
                sc.alg
            )
        });
        assert!(
            key.verify_coz(&rvk, &reg).unwrap_or_else(|e| {
                panic!("Go->Rust [{}]: verify_coz(revoke) errored: {e}", sc.alg)
            }),
            "Go->Rust [{}]: verify_coz(revoke) returned false",
            sc.alg
        );
        let rvk_pay = Pay::from_json_bytes(rvk.pay.as_deref().expect("revoke pay"))
            .expect("parse Go revoke pay");
        assert!(
            rvk_pay.is_revoke(),
            "Go->Rust [{}]: expected revoke pay",
            sc.alg
        );
        let want_pub_in_pay = !sc.is_symmetric
            && key
                .pub_key
                .as_ref()
                .is_some_and(|p| p.len() <= REVOKE_PUB_MAX);
        assert_eq!(
            rvk_pay.has_custom("pub"),
            want_pub_in_pay,
            "Go->Rust [{}]: revoke pay `pub` presence mismatch",
            sc.alg
        );

        // Verify Go's revoke_with_key Coz (including via `coz.key` for asymmetric keys).
        let rvk_key = Coz::from_json_bytes(sc.revoke_with_key_json.as_bytes(), &reg)
            .unwrap_or_else(|e| {
                panic!(
                    "Go->Rust [{}]: revoke_with_key Coz::from_json_bytes failed: {e}",
                    sc.alg
                )
            });
        assert!(
            key.verify_coz(&rvk_key, &reg).unwrap_or_else(|e| {
                panic!(
                    "Go->Rust [{}]: verify_coz(revoke_with_key) errored: {e}",
                    sc.alg
                )
            }),
            "Go->Rust [{}]: verify_coz(revoke_with_key) returned false",
            sc.alg
        );
        let embedded = rvk_key
            .key
            .as_ref()
            .unwrap_or_else(|| panic!("Go->Rust [{}]: revoke_with_key missing coz.key", sc.alg));
        assert!(
            embedded.prv.is_none() && embedded.rvk.is_none(),
            "Go->Rust [{}]: revoke_with_key attached prv or rvk",
            sc.alg
        );
        assert_eq!(
            embedded.tmb.as_ref().expect("embedded tmb").to_b64(),
            sc.tmb,
            "Go->Rust [{}]: embedded key tmb mismatch",
            sc.alg
        );
        if sc.is_symmetric {
            assert!(
                embedded.pub_key.is_none(),
                "Go->Rust [{}]: symmetric revoke_with_key must not attach pub",
                sc.alg
            );
        } else {
            assert!(
                embedded.verify_coz(&rvk_key, &reg).unwrap_or_else(|e| {
                    panic!(
                        "Go->Rust [{}]: embedded key verify_coz errored: {e}",
                        sc.alg
                    )
                }),
                "Go->Rust [{}]: embedded key verify_coz returned false",
                sc.alg
            );
        }
    }

    for hc in &go_resp.hash_cases {
        let raw_in = b64::decode(&hc.input_b64).expect("decode input_b64");
        let h = reg.hash(&hc.alg).expect("registered hash");
        let rust_digest = NonEmptyB64::new(h.hash(&raw_in)).expect("non-empty digest");
        let rust_ext = ExternalDigest::labeled(&hc.alg, rust_digest).expect("ExternalDigest");
        assert_eq!(
            rust_ext.to_string(),
            hc.external_digest,
            "Go->Rust hash [{}] mismatch for input len {}",
            hc.alg,
            raw_in.len()
        );
        let parsed = parse_digest(&hc.external_digest).expect("parse Go ExternalDigest");
        assert_eq!(parsed, rust_ext);
        let prefixed = format!("coz:{}", hc.external_digest);
        assert_eq!(
            parse_digest(&prefixed).expect("parse coz:-prefixed Go ExternalDigest"),
            rust_ext
        );
    }

    let asym_count = signing_algs
        .iter()
        .filter(|&&a| !reg.is_symmetric(a))
        .count();
    let sym_count = signing_algs.len() - asym_count;
    println!(
        "go_differential PASS (against {}): Rust<->Go verified {} asymmetric signing algs + {} symmetric algs ({:?}) and {} hashes x {} inputs = {} hash checks!",
        coz_dir.display(),
        asym_count,
        sym_count,
        signing_algs,
        hash_algs.len(),
        hash_inputs.len(),
        hash_algs.len() * hash_inputs.len()
    );
}

#[test]
fn upstream_conformance_fixtures_match_go_repo() {
    let Some(coz_dir) = locate_go_coz_repo() else {
        eprintln!(
            "skipping upstream fixture drift check: sibling Coz repo (`Coz/go.mod`) not found (set COZ_GO_DIR to override)"
        );
        return;
    };

    let fixtures_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for name in ["errors.json", "vectors.json"] {
        let local_path = fixtures_dir.join(name);
        let upstream_path = coz_dir.join("test").join(name);
        let local = fs::read(&local_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", local_path.display()));
        let upstream = fs::read(&upstream_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", upstream_path.display()));
        assert_eq!(
            local,
            upstream,
            "fixture drift detected: {} differs from upstream {}",
            local_path.display(),
            upstream_path.display()
        );
    }
}
