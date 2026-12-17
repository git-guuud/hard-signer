use crate::issuers::ISSUERS;

pub fn modulus_for(cn: &[u8]) -> Option<&'static [u8; 256]> {
    for issuer in ISSUERS {
        if issuer.cn == cn {
            return Some(&issuer.modulus);
        }
    }
    #[cfg(feature = "test-issuer")]
    if cn == b"Hard Signer Test Issuer" {
        return Some(include_bytes!("../fixtures/test-issuer.modulus.bin"));
    }
    None
}
