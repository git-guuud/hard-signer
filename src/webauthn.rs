//! Registration checks the batch certificate, then the attestation signature.
//! Later assertions check the credential key that registration stored.

use soroban_sdk::{Bytes, BytesN, Env};

use crate::b64;
use crate::cbor::{self, Value};
use crate::der::{self, DerError};
use crate::json;
use crate::pin;
use crate::Error;

const UP: u8 = 0x01;
const BE: u8 = 0x08;
const BS: u8 = 0x10;
const AT: u8 = 0x40;
const ED: u8 = 0x80;

const P256_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];
const P256_HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

pub fn enroll(env: &Env, client_data_json: &Bytes, attestation_object: &Bytes) -> Result<[u8; 65], Error> {
    let client_raw = copy_bytes(client_data_json, 1024).map_err(|_| Error::BadClientData)?;
    let attestation_raw = copy_bytes(attestation_object, 4096).map_err(|_| Error::BadAttestation)?;
    let client = json::parse(&client_raw).map_err(|_| Error::BadClientData)?;
    if client.ty != b"webauthn.create" || client.challenge.is_empty() {
        return Err(Error::BadClientData);
    }
    if b64::decode(&client.challenge).is_none() {
        return Err(Error::BadClientData);
    }
    let rp_id = rp_id(&client.origin).ok_or(Error::BadOrigin)?;

    let attestation = cbor::decode(&attestation_raw).map_err(|_| Error::BadAttestation)?;
    let (fmt, alg, sig, cert, auth_data) = attestation_parts(&attestation).map_err(|_| Error::BadAttestation)?;
    if fmt != "packed" || alg != -7 {
        return Err(Error::BadAttestation);
    }
    let parsed = der::parse_certificate(cert).map_err(cert_error)?;
    let modulus = pin::modulus_for(parsed.issuer_cn).ok_or(Error::UnknownIssuer)?;
    let tbs_hash = sha256(env, parsed.tbs);
    if !crate::rsa::pkcs1_sha256(modulus, &parsed.signature, &tbs_hash) {
        return Err(Error::BadSignature);
    }

    let auth = parse_auth_data(auth_data, true).map_err(|_| Error::BadAuthenticatorData)?;
    if auth.rp_id_hash != sha256(env, rp_id.as_bytes()).as_slice() || !device_bound(auth.flags) {
        return Err(Error::BadFlags);
    }
    let credential = auth.credential_key.ok_or(Error::BadAuthenticatorData)?;
    verify_p256(env, &parsed.public_key, auth_data, &client_raw, sig)?;
    Ok(credential)
}

pub fn assert_signature(
    env: &Env,
    payload: &[u8; 32],
    public_key: &[u8; 65],
    authenticator_data: &Bytes,
    client_data_json: &Bytes,
    signature: &Bytes,
) -> Result<(), Error> {
    let client_raw = copy_bytes(client_data_json, 1024).map_err(|_| Error::BadClientData)?;
    let auth_raw = copy_bytes(authenticator_data, 1024).map_err(|_| Error::BadAuthenticatorData)?;
    let sig_raw = copy_bytes(signature, 128).map_err(|_| Error::BadSignature)?;
    let client = json::parse(&client_raw).map_err(|_| Error::BadClientData)?;
    if client.ty != b"webauthn.get" {
        return Err(Error::BadClientData);
    }
    let challenge = b64::decode(&client.challenge).ok_or(Error::BadClientData)?;
    if challenge.as_slice() != payload {
        return Err(Error::BadClientData);
    }
    let rp_id = rp_id(&client.origin).ok_or(Error::BadOrigin)?;
    let auth = parse_auth_data(&auth_raw, false).map_err(|_| Error::BadAuthenticatorData)?;
    if auth.rp_id_hash != sha256(env, rp_id.as_bytes()).as_slice() || !device_bound(auth.flags) || auth.flags & AT != 0
    {
        return Err(Error::BadFlags);
    }
    verify_p256(env, public_key, &auth_raw, &client_raw, &sig_raw)
}

fn verify_p256(env: &Env, public_key: &[u8; 65], auth_data: &[u8], client_raw: &[u8], signature: &[u8]) -> Result<(), Error> {
    let (r, mut s) = der::parse_ecdsa_signature(signature).map_err(|_| Error::BadSignature)?;
    low_s(&mut s);
    let mut message = alloc::vec::Vec::with_capacity(auth_data.len() + 32);
    message.extend_from_slice(auth_data);
    message.extend_from_slice(&sha256(env, client_raw));
    let digest = env.crypto().sha256(&Bytes::from_slice(env, &message));
    let mut raw = [0u8; 64];
    raw[..32].copy_from_slice(&r);
    raw[32..].copy_from_slice(&s);
    env.crypto().secp256r1_verify(
        &BytesN::from_array(env, public_key),
        &digest,
        &BytesN::from_array(env, &raw),
    );
    Ok(())
}

fn device_bound(flags: u8) -> bool {
    flags & UP != 0 && flags & BE == 0 && flags & BS == 0
}

fn attestation_parts<'a>(value: &'a Value<'a>) -> Result<(&'a str, i64, &'a [u8], &'a [u8], &'a [u8]), ()> {
    let fmt = text(value, "fmt")?;
    let auth_data = bytes(value, "authData")?;
    let stmt = value.map_get(&Value::Text("attStmt")).ok_or(())?;
    let alg = match stmt.map_get(&Value::Text("alg")).ok_or(())? {
        Value::Int(n) => *n,
        _ => return Err(()),
    };
    let sig = match stmt.map_get(&Value::Text("sig")).ok_or(())? {
        Value::Bytes(b) => *b,
        _ => return Err(()),
    };
    let chain = match stmt.map_get(&Value::Text("x5c")).ok_or(())? {
        Value::Array(items) => items,
        _ => return Err(()),
    };
    let cert = match chain.first().ok_or(())? {
        Value::Bytes(b) => *b,
        _ => return Err(()),
    };
    Ok((fmt, alg, sig, cert, auth_data))
}

struct AuthData<'a> {
    rp_id_hash: &'a [u8],
    flags: u8,
    credential_key: Option<[u8; 65]>,
}

fn parse_auth_data(data: &[u8], want_credential: bool) -> Result<AuthData<'_>, ()> {
    if data.len() < 37 {
        return Err(());
    }
    let flags = data[32];
    let mut i = 37;
    let credential_key = if flags & AT != 0 {
        if data.len() < i + 18 {
            return Err(());
        }
        let cred_len = u16::from_be_bytes([data[i + 16], data[i + 17]]) as usize;
        i += 18;
        if data.len() < i + cred_len {
            return Err(());
        }
        i += cred_len;
        let (cose, n) = cbor::decode_one(&data[i..])?;
        let key = cose_p256(&cose)?;
        i += n;
        Some(key)
    } else if want_credential {
        return Err(());
    } else {
        None
    };
    if flags & ED != 0 {
        let (_, n) = cbor::decode_one(&data[i..])?;
        i += n;
    }
    if i != data.len() {
        return Err(());
    }
    Ok(AuthData {
        rp_id_hash: &data[..32],
        flags,
        credential_key,
    })
}

fn cose_p256(value: &Value<'_>) -> Result<[u8; 65], ()> {
    match (
        value.map_get(&Value::Int(1)),
        value.map_get(&Value::Int(3)),
        value.map_get(&Value::Int(-1)),
        value.map_get(&Value::Int(-2)),
        value.map_get(&Value::Int(-3)),
    ) {
        (
            Some(Value::Int(2)),
            Some(Value::Int(-7)),
            Some(Value::Int(1)),
            Some(Value::Bytes(x)),
            Some(Value::Bytes(y)),
        ) if x.len() == 32 && y.len() == 32 => {
            let mut key = [0u8; 65];
            key[0] = 0x04;
            key[1..33].copy_from_slice(x);
            key[33..].copy_from_slice(y);
            Ok(key)
        }
        _ => Err(()),
    }
}

fn text<'a>(value: &'a Value<'a>, key: &'static str) -> Result<&'a str, ()> {
    match value.map_get(&Value::Text(key)).ok_or(())? {
        Value::Text(s) => Ok(s),
        _ => Err(()),
    }
}

fn bytes<'a>(value: &'a Value<'a>, key: &'static str) -> Result<&'a [u8], ()> {
    match value.map_get(&Value::Text(key)).ok_or(())? {
        Value::Bytes(b) => Ok(b),
        _ => Err(()),
    }
}

fn rp_id(origin: &[u8]) -> Option<&str> {
    let origin = core::str::from_utf8(origin).ok()?;
    let (secure, rest) = if let Some(rest) = origin.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = origin.strip_prefix("http://") {
        (false, rest)
    } else {
        return None;
    };
    let hostport = rest.split('/').next()?;
    if hostport.is_empty() || hostport.contains('@') {
        return None;
    }
    let host = hostport.split(':').next()?;
    if host.is_empty() || (!secure && host != "localhost") {
        return None;
    }
    Some(host)
}

fn copy_bytes(bytes: &Bytes, max: usize) -> Result<alloc::vec::Vec<u8>, ()> {
    let len = bytes.len() as usize;
    if len == 0 || len > max {
        return Err(());
    }
    let mut out = alloc::vec![0u8; len];
    bytes.copy_into_slice(&mut out);
    Ok(out)
}

fn sha256(env: &Env, data: &[u8]) -> [u8; 32] {
    env.crypto().sha256(&Bytes::from_slice(env, data)).to_array()
}

fn low_s(s: &mut [u8; 32]) {
    if cmp_be(s, &P256_HALF_N) == core::cmp::Ordering::Greater {
        sub_be(&P256_N, s);
    }
}

fn cmp_be(a: &[u8; 32], b: &[u8; 32]) -> core::cmp::Ordering {
    a.cmp(b)
}

fn sub_be(minuend: &[u8; 32], value: &mut [u8; 32]) {
    let mut borrow = 0i16;
    let mut i = 32;
    while i > 0 {
        i -= 1;
        let diff = minuend[i] as i16 - value[i] as i16 - borrow;
        if diff < 0 {
            value[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            value[i] = diff as u8;
            borrow = 0;
        }
    }
}

fn cert_error(error: DerError) -> Error {
    match error {
        DerError::Subject => Error::BadCertificate,
        _ => Error::BadCertificate,
    }
}
