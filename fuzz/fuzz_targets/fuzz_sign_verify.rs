#![no_main]

use std::sync::OnceLock;

use coz_rs::{Coz, Error, ErrorCode, Key, Registry};
use libfuzzer_sys::fuzz_target;

const SIGNING_ALGS: [&str; 10] = [
    "ES256",
    "ES384",
    "ES512",
    "ES256k",
    "Ed25519",
    "Ed25519ph",
    "Ed448",
    "Ed448ph",
    "BLS12-381",
    "MLDSA65-Ed25519",
];

struct HarnessState {
    registry: Registry,
    keys: Vec<Key>,
}

static STATE: OnceLock<HarnessState> = OnceLock::new();

fn state() -> &'static HarnessState {
    STATE.get_or_init(|| {
        let registry = Registry::standard();
        let keys = SIGNING_ALGS
            .iter()
            .map(|alg| {
                Key::generate(alg, &registry)
                    .unwrap_or_else(|e| panic!("failed to generate {alg} key: {e}"))
            })
            .collect();
        HarnessState { registry, keys }
    })
}

fn assert_valid_error_code(err: &Error) {
    let code = err.code();
    assert!(
        ErrorCode::ALL.contains(&code) && !code.as_str().is_empty(),
        "error `{err}` returned non-canonical code {code:?}"
    );
}

fuzz_target!(|input: (u8, u16, u8, &[u8])| {
    let (alg_idx, pos, mask, pay) = input;
    let st = state();
    let key = &st.keys[usize::from(alg_idx) % st.keys.len()];

    let coz = match key.sign_pay_json(pay, &st.registry) {
        Ok(coz) => coz,
        Err(err) => {
            assert_valid_error_code(&err);
            return;
        },
    };

    let verified = key
        .verify_coz(&coz, &st.registry)
        .expect("signed Coz must not error during verification");
    assert!(
        verified,
        "signed Coz failed verification for alg {:?}",
        key.alg
    );

    let out = coz.to_json_bytes().expect("signed Coz must marshal");
    assert!(!out.is_empty(), "marshaled Coz must not be empty");

    let flip = if mask == 0 { 1 } else { mask };
    let mut mutated = out.clone();
    let idx = usize::from(pos) % mutated.len();
    mutated[idx] ^= flip;

    let Ok(mutated_coz) = Coz::from_json_bytes(&mutated, &st.registry) else {
        return;
    };

    if matches!(key.verify_coz(&mutated_coz, &st.registry), Ok(true))
        && (mutated_coz.pay != coz.pay || mutated_coz.sig != coz.sig)
    {
        panic!(
            "mutated Coz still verified for alg {:?}: {} -> {}",
            key.alg,
            String::from_utf8_lossy(&out),
            String::from_utf8_lossy(&mutated)
        );
    }
});
