extern crate std;

use rand::SeedableRng;
use sha2::{Digest, Sha256};
use soroban_sdk::{Bytes, Env};
#[cfg(feature = "test-issuer")]
use soroban_sdk::{BytesN, IntoVal};

use crate::cbor::{self, Value};
use crate::der;
use crate::pin;
use crate::{Account, AccountClient};
#[cfg(feature = "test-issuer")]
use crate::{Error, PasskeySig};

const YUBIKEY_ATTESTATION: &[u8] = include_bytes!("../fixtures/yubikey5.attestation.bin");
const YUBIKEY_CLIENT: &[u8] = include_bytes!("../fixtures/yubikey5.client.json");
const YUBIKEY_PUB: &[u8] = include_bytes!("../fixtures/yubikey5.credential.pub.bin");

#[test]
fn pay_payload_matches_the_browser() {
    let env = Env::default();
    let token = soroban_sdk::Address::from_str(
        &env,
        "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
    );
    let to = soroban_sdk::Address::from_str(
        &env,
        "GAHENQ7FEDGRV7RHQCOG266NV5Y7QHIQYBXHB73APXUNII4FEAFKULNN",
    );
    let payer = soroban_sdk::Address::from_str(
        &env,
        "CBOGGCJAKUAG2HJP7H7PMEJD3SJ6FVXYYRTRXSW7M3C5CN6OCLUOVUSK",
    );
    let payload = crate::pay_payload(&env, &payer, 0, &token, &to, 10_000_000);
    assert_eq!(
        payload,
        [
            0xd3, 0x11, 0xaa, 0xfe, 0xcd, 0x2d, 0x56, 0xe3, 0x4c, 0x61, 0x3d, 0xcb, 0xc8, 0x0c, 0x37, 0x5b,
            0x62, 0x85, 0x3c, 0xff, 0xd1, 0x63, 0x37, 0xe9, 0x70, 0x66, 0xa5, 0xf2, 0x4a, 0x19, 0xb0, 0x51,
        ]
    );
}

#[test]
fn yubikey5_certificate_matches_the_pinned_root() {
    let parsed = cbor::decode(YUBIKEY_ATTESTATION).expect("cbor");
    let cert_bytes = match parsed
        .map_get(&Value::Text("attStmt"))
        .and_then(|stmt| stmt.map_get(&Value::Text("x5c")))
    {
        Some(Value::Array(chain)) => match &chain[0] {
            Value::Bytes(bytes) => *bytes,
            _ => panic!("cert"),
        },
        _ => panic!("x5c"),
    };
    let cert = der::parse_certificate(cert_bytes).expect("cert");
    assert_eq!(cert.issuer_cn, b"Yubico U2F Root CA Serial 457200631");
    let digest: [u8; 32] = Sha256::digest(cert.tbs).into();
    let modulus = pin::modulus_for(cert.issuer_cn).expect("pinned");
    assert!(crate::rsa::pkcs1_sha256(modulus, &cert.signature, &digest));
}

#[test]
fn yubikey5_registration_is_the_signer() {
    let env = Env::default();
    let address = env.register(
        Account,
        (
            Bytes::from_slice(&env, YUBIKEY_CLIENT),
            Bytes::from_slice(&env, YUBIKEY_ATTESTATION),
        ),
    );
    let signer = AccountClient::new(&env, &address).signer();
    assert_eq!(signer.to_array().as_slice(), YUBIKEY_PUB);
}

#[test]
#[should_panic(expected = "Error(Contract, #7)")]
fn forged_yubico_name_is_rejected() {
    let env = Env::default();
    let (client, attestation) = forged_registration(&env);
    env.register(Account, (client, attestation));
}

#[test]
#[should_panic(expected = "Error(Contract, #4)")]
fn icloud_registration_is_rejected() {
    let env = Env::default();
    let (client, attestation) = icloud_registration(&env);
    env.register(Account, (client, attestation));
}

#[cfg(feature = "test-issuer")]
#[test]
fn enrolled_key_authorizes_and_another_key_does_not() {
    let env = Env::default();
    let mut rng = rand::rngs::StdRng::seed_from_u64(11);
    let credential = p256::ecdsa::SigningKey::random(&mut rng);
    let (client, attestation) = registration(&env, &credential, 0x41, "https://example.com");
    let address = env.register(Account, (client, attestation));
    let payload = BytesN::from_array(&env, &[7u8; 32]);
    let signature = assertion(&env, &credential, &payload, "https://example.com");
    env.try_invoke_contract_check_auth::<Error>(&address, &payload, signature.into_val(&env), &soroban_sdk::vec![&env])
        .unwrap();

    let other = p256::ecdsa::SigningKey::random(&mut rng);
    let bad = assertion(&env, &other, &payload, "https://example.com");
    assert!(env
        .try_invoke_contract_check_auth::<Error>(&address, &payload, bad.into_val(&env), &soroban_sdk::vec![&env])
        .is_err());
}

#[cfg(feature = "test-issuer")]
#[test]
fn enrolled_key_moves_the_balance_and_cannot_replay() {
    use soroban_sdk::testutils::Address as _;
    use soroban_sdk::token::{StellarAssetClient, TokenClient};
    use soroban_sdk::Address;

    let env = Env::default();
    let mut rng = rand::rngs::StdRng::seed_from_u64(21);
    let credential = p256::ecdsa::SigningKey::random(&mut rng);
    let (client_data, attestation) = registration(&env, &credential, 0x41, "https://example.com");
    let address = env.register(Account, (client_data, attestation));
    let account = AccountClient::new(&env, &address);
    let admin = Address::generate(&env);
    let dest = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(admin);
    let token = sac.address();
    env.mock_all_auths();
    StellarAssetClient::new(&env, &token).mint(&address, &1_000);
    env.set_auths(&[]);

    let payload = crate::pay_payload(&env, &address, 0, &token, &dest, 400);
    let signature = assertion(&env, &credential, &BytesN::from_array(&env, &payload), "https://example.com");
    account.pay(
        &token,
        &dest,
        &400,
        &signature.authenticator_data,
        &signature.client_data_json,
        &signature.signature,
    );
    let balances = TokenClient::new(&env, &token);
    assert_eq!(balances.balance(&dest), 400);
    assert_eq!(balances.balance(&address), 600);

    let again = account.try_pay(
        &token,
        &dest,
        &400,
        &signature.authenticator_data,
        &signature.client_data_json,
        &signature.signature,
    );
    assert!(again.is_err());
    assert_eq!(balances.balance(&dest), 400);
    assert_eq!(account.nonce(), 1);
}

#[cfg(feature = "test-issuer")]
#[test]
fn a_signature_for_one_account_does_not_pay_another() {
    use soroban_sdk::testutils::Address as _;
    use soroban_sdk::token::{StellarAssetClient, TokenClient};
    use soroban_sdk::Address;

    let env = Env::default();
    let mut rng = rand::rngs::StdRng::seed_from_u64(31);
    let credential = p256::ecdsa::SigningKey::random(&mut rng);
    let (client_data, attestation) = registration(&env, &credential, 0x41, "https://example.com");
    let first = env.register(Account, (client_data.clone(), attestation.clone()));
    let second = env.register(Account, (client_data, attestation));
    let admin = Address::generate(&env);
    let dest = Address::generate(&env);
    let token = env.register_stellar_asset_contract_v2(admin).address();
    env.mock_all_auths();
    let asset = StellarAssetClient::new(&env, &token);
    asset.mint(&first, &1_000);
    asset.mint(&second, &1_000);
    env.set_auths(&[]);

    let payload = crate::pay_payload(&env, &first, 0, &token, &dest, 100);
    let signature = assertion(
        &env,
        &credential,
        &BytesN::from_array(&env, &payload),
        "https://example.com",
    );
    let rejected = AccountClient::new(&env, &second).try_pay(
        &token,
        &dest,
        &100,
        &signature.authenticator_data,
        &signature.client_data_json,
        &signature.signature,
    );
    assert!(rejected.is_err());
    let balances = TokenClient::new(&env, &token);
    assert_eq!(balances.balance(&second), 1_000);
    assert_eq!(balances.balance(&dest), 0);
    AccountClient::new(&env, &first).pay(
        &token,
        &dest,
        &100,
        &signature.authenticator_data,
        &signature.client_data_json,
        &signature.signature,
    );
    assert_eq!(balances.balance(&dest), 100);
    assert_eq!(balances.balance(&first), 900);
}

#[cfg(feature = "test-issuer")]
#[test]
#[should_panic(expected = "Error(Contract, #3)")]
fn backup_eligible_key_is_rejected() {
    let env = Env::default();
    let mut rng = rand::rngs::StdRng::seed_from_u64(12);
    let credential = p256::ecdsa::SigningKey::random(&mut rng);
    let (client, attestation) = registration(&env, &credential, 0x41 | 0x08, "https://example.com");
    env.register(Account, (client, attestation));
}

fn forged_registration(env: &Env) -> (Bytes, Bytes) {
    let mut rng = rand::rngs::StdRng::seed_from_u64(3);
    let credential = p256::ecdsa::SigningKey::random(&mut rng);
    let attestation_key = p256::ecdsa::SigningKey::random(&mut rng);
    let issuer = test_issuer();
    let cert = build_cert(
        "Yubico U2F Root CA Serial 457200631",
        &public_key(&attestation_key),
        &issuer,
    );
    let client = client_json("webauthn.create", &b64_32(&[9u8; 32]), "https://example.com");
    let auth = auth_data(b"example.com", 0x41, &public_key(&credential));
    let signature = sign_attestation(&attestation_key, &auth, &client);
    let packed = packed_attestation(&auth, &signature, &cert);
    (Bytes::from_slice(env, &client), Bytes::from_slice(env, &packed))
}

fn icloud_registration(env: &Env) -> (Bytes, Bytes) {
    let client = client_json("webauthn.create", &b64_32(&[4u8; 32]), "https://example.com");
    let auth = auth_data(b"example.com", 0x01 | 0x04 | 0x08 | 0x10 | 0x40, &[4u8; 65]);
    let mut object = cbor_map_prefix(3);
    cbor_text(&mut object, "fmt");
    cbor_text(&mut object, "none");
    cbor_text(&mut object, "attStmt");
    object.push(0xa0);
    cbor_text(&mut object, "authData");
    cbor_bytes(&mut object, &auth);
    (Bytes::from_slice(env, &client), Bytes::from_slice(env, &object))
}

#[cfg(feature = "test-issuer")]
fn registration(env: &Env, credential: &p256::ecdsa::SigningKey, flags: u8, origin: &str) -> (Bytes, Bytes) {
    let mut rng = rand::rngs::StdRng::seed_from_u64(9);
    let attestation_key = p256::ecdsa::SigningKey::random(&mut rng);
    let cert = build_cert("Hard Signer Test Issuer", &public_key(&attestation_key), &test_issuer());
    let client = client_json("webauthn.create", &b64_32(&[1u8; 32]), origin);
    let rp = origin.trim_start_matches("https://").trim_start_matches("http://");
    let auth = auth_data(rp.as_bytes(), flags, &public_key(credential));
    let signature = sign_attestation(&attestation_key, &auth, &client);
    let packed = packed_attestation(&auth, &signature, &cert);
    (Bytes::from_slice(env, &client), Bytes::from_slice(env, &packed))
}

#[cfg(feature = "test-issuer")]
fn assertion(env: &Env, credential: &p256::ecdsa::SigningKey, payload: &BytesN<32>, origin: &str) -> PasskeySig {
    let challenge = b64_32(&payload.to_array());
    let client = client_json("webauthn.get", &challenge, origin);
    let rp = origin.trim_start_matches("https://").trim_start_matches("http://");
    let mut auth = Sha256::digest(rp.as_bytes()).to_vec();
    auth.push(0x01);
    auth.extend_from_slice(&[0, 0, 0, 1]);
    let signature = sign_attestation(credential, &auth, &client);
    PasskeySig {
        authenticator_data: Bytes::from_slice(env, &auth),
        client_data_json: Bytes::from_slice(env, &client),
        signature: Bytes::from_slice(env, &signature),
    }
}

fn test_issuer() -> ::rsa::RsaPrivateKey {
    use ::rsa::pkcs1::DecodeRsaPrivateKey;
    ::rsa::RsaPrivateKey::from_pkcs1_der(include_bytes!("../fixtures/test-issuer.pkcs8")).unwrap()
}

fn public_key(key: &p256::ecdsa::SigningKey) -> [u8; 65] {
    let encoded = key.verifying_key().to_encoded_point(false);
    let mut out = [0u8; 65];
    out.copy_from_slice(encoded.as_bytes());
    out
}

fn sign_attestation(key: &p256::ecdsa::SigningKey, auth_data: &[u8], client: &[u8]) -> std::vec::Vec<u8> {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    let mut message = std::vec::Vec::from(auth_data);
    message.extend_from_slice(&Sha256::digest(client));
    let digest = Sha256::digest(&message);
    let signature: p256::ecdsa::Signature = key.sign_prehash(&digest).unwrap();
    signature.to_der().as_bytes().to_vec()
}

fn client_json(ty: &str, challenge: &str, origin: &str) -> std::vec::Vec<u8> {
    std::format!(r#"{{"type":"{ty}","challenge":"{challenge}","origin":"{origin}"}}"#).into_bytes()
}

fn b64_32(bytes: &[u8; 32]) -> std::string::String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = std::string::String::new();
    let mut i = 0;
    while i < 30 {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
        out.push(A[((n >> 18) & 63) as usize] as char);
        out.push(A[((n >> 12) & 63) as usize] as char);
        out.push(A[((n >> 6) & 63) as usize] as char);
        out.push(A[(n & 63) as usize] as char);
        i += 3;
    }
    let n = ((bytes[30] as u32) << 16) | ((bytes[31] as u32) << 8);
    out.push(A[((n >> 18) & 63) as usize] as char);
    out.push(A[((n >> 12) & 63) as usize] as char);
    out.push(A[((n >> 6) & 63) as usize] as char);
    out
}

fn auth_data(rp_id: &[u8], flags: u8, credential: &[u8; 65]) -> std::vec::Vec<u8> {
    let mut out = Sha256::digest(rp_id).to_vec();
    out.push(flags);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&16u16.to_be_bytes());
    out.extend_from_slice(&[9u8; 16]);
    out.push(0xa5);
    out.extend_from_slice(&[0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
    out.extend_from_slice(&credential[1..33]);
    out.extend_from_slice(&[0x22, 0x58, 0x20]);
    out.extend_from_slice(&credential[33..]);
    out
}

fn packed_attestation(auth: &[u8], signature: &[u8], cert: &[u8]) -> std::vec::Vec<u8> {
    let mut object = cbor_map_prefix(3);
    cbor_text(&mut object, "fmt");
    cbor_text(&mut object, "packed");
    cbor_text(&mut object, "attStmt");
    object.push(0xa3);
    cbor_text(&mut object, "alg");
    object.push(0x26);
    cbor_text(&mut object, "sig");
    cbor_bytes(&mut object, signature);
    cbor_text(&mut object, "x5c");
    object.push(0x81);
    cbor_bytes(&mut object, cert);
    cbor_text(&mut object, "authData");
    cbor_bytes(&mut object, auth);
    object
}

fn cbor_map_prefix(len: u8) -> std::vec::Vec<u8> {
    std::vec![0xa0 | len]
}

fn cbor_text(out: &mut std::vec::Vec<u8>, text: &str) {
    out.push(0x60 | text.len() as u8);
    out.extend_from_slice(text.as_bytes());
}

fn cbor_bytes(out: &mut std::vec::Vec<u8>, bytes: &[u8]) {
    if bytes.len() < 24 {
        out.push(0x40 | bytes.len() as u8);
    } else if bytes.len() < 256 {
        out.push(0x58);
        out.push(bytes.len() as u8);
    } else {
        out.push(0x59);
        out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(bytes);
}

fn build_cert(issuer_cn: &str, subject_key: &[u8; 65], issuer: &::rsa::RsaPrivateKey) -> std::vec::Vec<u8> {
    let tbs_body = {
        let mut body = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
        body.extend(der_tlv(0x02, &[0x01]));
        body.extend(sha256_rsa_alg());
        body.extend(name_cn(issuer_cn));
        body.extend(der_tlv(
            0x30,
            &concat(&[der_tlv(0x17, b"240101000000Z"), der_tlv(0x17, b"490101000000Z")]),
        ));
        body.extend(subject_name());
        body.extend(spki(subject_key));
        body
    };
    let tbs = der_tlv(0x30, &tbs_body);
    use ::rsa::pkcs1v15::SigningKey;
    use ::rsa::signature::{SignatureEncoding, Signer};
    let signing = SigningKey::<Sha256>::new(issuer.clone());
    let signature = signing.sign(&tbs);
    let mut bit = std::vec![0x00];
    bit.extend_from_slice(&signature.to_bytes());
    let mut cert_body = tbs;
    cert_body.extend(sha256_rsa_alg());
    cert_body.extend(der_tlv(0x03, &bit));
    der_tlv(0x30, &cert_body)
}

fn subject_name() -> std::vec::Vec<u8> {
    let mut rdns = rdn(&[0x55, 0x04, 0x0b], 0x0c, b"Authenticator Attestation");
    rdns.extend(rdn(&[0x55, 0x04, 0x03], 0x13, b"Test Batch"));
    der_tlv(0x30, &rdns)
}

fn name_cn(cn: &str) -> std::vec::Vec<u8> {
    der_tlv(0x30, &rdn(&[0x55, 0x04, 0x03], 0x13, cn.as_bytes()))
}

fn rdn(oid: &[u8], tag: u8, value: &[u8]) -> std::vec::Vec<u8> {
    der_tlv(0x31, &der_tlv(0x30, &concat(&[der_tlv(0x06, oid), der_tlv(tag, value)])))
}

fn spki(key: &[u8; 65]) -> std::vec::Vec<u8> {
    let alg = der_tlv(
        0x30,
        &concat(&[
            der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
            der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
        ]),
    );
    let mut point = std::vec![0x00];
    point.extend_from_slice(key);
    der_tlv(0x30, &concat(&[alg, der_tlv(0x03, &point)]))
}

fn sha256_rsa_alg() -> std::vec::Vec<u8> {
    der_tlv(
        0x30,
        &concat(&[
            der_tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]),
            der_tlv(0x05, &[]),
        ]),
    )
}

fn concat(parts: &[std::vec::Vec<u8>]) -> std::vec::Vec<u8> {
    let mut out = std::vec::Vec::new();
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

fn der_tlv(tag: u8, value: &[u8]) -> std::vec::Vec<u8> {
    let mut out = std::vec![tag];
    let len = value.len();
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(value);
    out
}
