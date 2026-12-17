//! RSA-2048 PKCS#1 v1.5 SHA-256 verify, public exponent 65537 only.
//!
//! 65537 is 2^16 + 1, so the exponentiation uses 17 bits.

use crypto_bigint::modular::{MontyForm, MontyParams};
use crypto_bigint::{Odd, U2048, U64};

const DIGEST_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
];

pub fn pkcs1_sha256(modulus: &[u8; 256], signature: &[u8; 256], digest: &[u8; 32]) -> bool {
    let n = U2048::from_be_slice(modulus);
    let s = U2048::from_be_slice(signature);
    if s == U2048::ZERO || s >= n {
        return false;
    }
    let odd = Odd::new(n);
    if !bool::from(odd.is_some()) {
        return false;
    }
    let params = MontyParams::new(odd.unwrap());
    let base = MontyForm::new(&s, params);
    let encoded = base
        .pow_bounded_exp(&U64::from_u64(65537), 17)
        .retrieve()
        .to_be_bytes();
    encoded == expected_em(digest)
}

fn expected_em(digest: &[u8; 32]) -> [u8; 256] {
    let mut out = [0xffu8; 256];
    out[0] = 0x00;
    out[1] = 0x01;
    // 202 bytes of 0xff occupy indices 2..=203. The separator is index 204.
    out[204] = 0x00;
    out[205..224].copy_from_slice(&DIGEST_INFO);
    out[224..256].copy_from_slice(digest);
    out
}
