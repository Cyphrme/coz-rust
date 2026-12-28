#![no_main]

use std::sync::OnceLock;

use coz_rs::{Coz, Error, ErrorCode, Key, Registry};
use libfuzzer_sys::fuzz_target;

static REGISTRY: OnceLock<Registry> = OnceLock::new();

fn registry() -> &'static Registry {
    REGISTRY.get_or_init(Registry::standard)
}

fn assert_valid_error_code(err: &Error) {
    let code = err.code();
    assert!(
        ErrorCode::ALL.contains(&code) && !code.as_str().is_empty(),
        "error `{err}` returned non-canonical code {code:?}"
    );
}

fuzz_target!(|input: (&[u8], &[u8])| {
    let (key_bytes, coz_bytes) = input;
    let reg = registry();

    let key = match Key::from_json_bytes(key_bytes, reg) {
        Ok(key) => key,
        Err(err) => {
            assert_valid_error_code(&err);
            Key::default()
        },
    };

    let coz = match Coz::from_json_bytes(coz_bytes, reg) {
        Ok(coz) => coz,
        Err(err) => {
            assert_valid_error_code(&err);
            return;
        },
    };

    let verified = match key.verify_coz(&coz, reg) {
        Ok(ok) => ok,
        Err(err) => {
            assert_valid_error_code(&err);
            false
        },
    };

    if let Some(ref embedded_key) = coz.key {
        if let Err(err) = embedded_key.verify_coz(&coz, reg) {
            assert_valid_error_code(&err);
        }
    }

    if let Err(err) = coz.meta(reg) {
        assert_valid_error_code(&err);
    }

    if !verified {
        return;
    }

    let out = coz.to_json_bytes().expect("verified Coz must marshal");
    let coz2 = Coz::from_json_bytes(&out, reg).expect("marshaled verified Coz must unmarshal");
    let ok = key
        .verify_coz(&coz2, reg)
        .expect("verified Coz must not error after marshal/unmarshal round-trip");
    assert!(
        ok,
        "verified Coz failed verification after marshal/unmarshal round-trip"
    );
});
