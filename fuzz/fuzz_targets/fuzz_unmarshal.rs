#![no_main]

use std::sync::OnceLock;

use coz_rs::{Coz, Error, ErrorCode, Key, Pay, Registry};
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

fuzz_target!(|data: &[u8]| {
    let reg = registry();

    match Coz::from_json_bytes(data, reg) {
        Ok(coz) => {
            let out = coz.to_json_bytes().expect("unmarshaled Coz must marshal");
            let coz2 = Coz::from_json_bytes(&out, reg).expect("marshaled Coz must unmarshal");
            let again = coz2
                .to_json_bytes()
                .expect("round-tripped Coz must marshal");
            assert_eq!(out, again, "Coz marshal -> unmarshal -> marshal not stable");

            if let Err(err) = coz.meta(reg) {
                assert_valid_error_code(&err);
            }
        },
        Err(err) => assert_valid_error_code(&err),
    }

    match Pay::from_json_bytes(data) {
        Ok(pay) => {
            let out = pay.to_json_bytes().expect("unmarshaled Pay must marshal");
            let pay2 = Pay::from_json_bytes(&out).expect("marshaled Pay must unmarshal");
            let again = pay2
                .to_json_bytes()
                .expect("round-tripped Pay must marshal");
            assert_eq!(out, again, "Pay marshal -> unmarshal -> marshal not stable");
        },
        Err(err) => assert_valid_error_code(&err),
    }

    match Key::from_json_bytes(data, reg) {
        Ok(mut key) => {
            let out = key.to_json_bytes().expect("unmarshaled Key must marshal");
            let key2 = Key::from_json_bytes(&out, reg).expect("marshaled Key must unmarshal");
            let again = key2
                .to_json_bytes()
                .expect("round-tripped Key must marshal");
            assert_eq!(out, again, "Key marshal -> unmarshal -> marshal not stable");

            let _ = key.valid(reg);
            if let Err(err) = key.consistent(reg) {
                assert_valid_error_code(&err);
            }
            if let Err(err) = key.refresh_thumbprint(reg) {
                assert_valid_error_code(&err);
            }
        },
        Err(err) => assert_valid_error_code(&err),
    }
});
