#![no_std]

extern crate alloc;

mod b64;
mod cbor;
mod der;
mod issuers;
mod json;
mod pin;
mod rsa;
mod webauthn;

use soroban_sdk::auth::{Context, ContractContext, CustomAccountInterface, InvokerContractAuthEntry, SubContractInvocation};
use soroban_sdk::crypto::Hash;
use soroban_sdk::token::TokenClient;
use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, vec, Address, Bytes, BytesN, Env, IntoVal,
    MuxedAddress, Symbol, Vec,
};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    BadClientData = 1,
    BadOrigin = 2,
    BadFlags = 3,
    BadAttestation = 4,
    UnknownIssuer = 5,
    BadCertificate = 6,
    BadSignature = 7,
    BadAuthenticatorData = 8,
    BadAmount = 9,
}

#[contracttype]
#[derive(Clone)]
pub struct PasskeySig {
    pub authenticator_data: Bytes,
    pub client_data_json: Bytes,
    pub signature: Bytes,
}

#[contracttype]
enum DataKey {
    Signer,
    Nonce,
}

#[contract]
pub struct Account;

#[contractimpl]
impl Account {
    pub fn __constructor(env: Env, client_data_json: Bytes, attestation_object: Bytes) {
        let key = match webauthn::enroll(&env, &client_data_json, &attestation_object) {
            Ok(key) => key,
            Err(error) => soroban_sdk::panic_with_error!(&env, error),
        };
        env.storage()
            .instance()
            .set(&DataKey::Signer, &BytesN::from_array(&env, &key));
        env.storage().instance().set(&DataKey::Nonce, &0u64);
        env.storage().instance().extend_ttl(100_000, 518_400);
    }

    pub fn signer(env: Env) -> BytesN<65> {
        env.storage().instance().get(&DataKey::Signer).unwrap()
    }

    pub fn nonce(env: Env) -> u64 {
        env.storage().instance().get(&DataKey::Nonce).unwrap_or(0)
    }

    /// Move `amount` of `token` to `to`. The WebAuthn challenge is the hash of
    /// this account, the nonce, the amount, the token, and `to`.
    pub fn pay(
        env: Env,
        token: Address,
        to: Address,
        amount: i128,
        authenticator_data: Bytes,
        client_data_json: Bytes,
        signature: Bytes,
    ) {
        if amount <= 0 {
            soroban_sdk::panic_with_error!(&env, Error::BadAmount);
        }
        let nonce = Self::nonce(env.clone());
        let from = env.current_contract_address();
        let payload = pay_payload(&env, &from, nonce, &token, &to, amount);
        let public_key: BytesN<65> = env.storage().instance().get(&DataKey::Signer).unwrap();
        if let Err(error) = webauthn::assert_signature(
            &env,
            &payload,
            &public_key.to_array(),
            &authenticator_data,
            &client_data_json,
            &signature,
        ) {
            soroban_sdk::panic_with_error!(&env, error);
        }
        let to_muxed = MuxedAddress::from(to);
        env.authorize_as_current_contract(vec![
            &env,
            InvokerContractAuthEntry::Contract(SubContractInvocation {
                context: ContractContext {
                    contract: token.clone(),
                    fn_name: Symbol::new(&env, "transfer"),
                    args: vec![
                        &env,
                        from.into_val(&env),
                        to_muxed.clone().into_val(&env),
                        amount.into_val(&env),
                    ],
                },
                sub_invocations: vec![&env],
            }),
        ]);
        TokenClient::new(&env, &token).transfer(&from, &to_muxed, &amount);
        env.storage().instance().set(&DataKey::Nonce, &(nonce + 1));
    }
}

pub(crate) fn pay_payload(
    env: &Env,
    payer: &Address,
    nonce: u64,
    token: &Address,
    to: &Address,
    amount: i128,
) -> [u8; 32] {
    let mut message = Bytes::new(env);
    message.append(&Bytes::from_slice(env, b"pay"));
    message.append(&Bytes::from_slice(env, &nonce.to_be_bytes()));
    message.append(&Bytes::from_slice(env, &amount.to_be_bytes()));
    message.append(&payer.to_string().to_bytes());
    message.append(&token.to_string().to_bytes());
    message.append(&to.to_string().to_bytes());
    env.crypto().sha256(&message).to_array()
}

#[contractimpl(contracttrait)]
impl CustomAccountInterface for Account {
    type Signature = PasskeySig;
    type Error = Error;

    #[allow(non_snake_case)]
    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: PasskeySig,
        _auth_context: Vec<Context>,
    ) -> Result<(), Error> {
        let public_key: BytesN<65> = env
            .storage()
            .instance()
            .get(&DataKey::Signer)
            .ok_or(Error::BadAuthenticatorData)?;
        webauthn::assert_signature(
            &env,
            &signature_payload.to_array(),
            &public_key.to_array(),
            &signature.authenticator_data,
            &signature.client_data_json,
            &signature.signature,
        )
    }
}

#[cfg(test)]
mod test;
