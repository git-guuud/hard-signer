# Hardware signer

A Stellar account enrolls one passkey. The constructor takes a WebAuthn `create` ceremony. It keeps the credential's P-256 key and drops the certificate. Later `pay` and `__check_auth` check assertions from that key only.

The release wasm is 42,209 bytes. Enrolling the captured YubiKey 5 attestation costs 217,828,593 CPU instructions. Mainnet allows 131,072 bytes and 400,000,000 instructions.

## Enrollment

`webauthn::enroll` runs in the constructor. Failure panics with `Error` and the account is not created.

1. Parse `clientDataJSON`. `type` must be `webauthn.create`. `challenge` must be non-empty base64url. `origin` must be `https://` plus a host, or `http://localhost`. The rp id is that host, with no userinfo and no port.
2. Decode the attestation object as CBOR. `fmt` must be `packed`. `alg` must be `-7` (ES256). Take `attStmt.sig`, the first `x5c` certificate, and `authData`. `fido-u2f` is rejected.
3. Walk that one certificate. It must be SHA-256 with RSA, a P-256 subject key, and a CN. The signed body is the TBS sequence including its tag and length. Hash that body with SHA-256.
4. Look the CN up in `issuers`. Unknown CN is `UnknownIssuer`. The match is an RSA-2048 modulus, exponent 65537. `rsa::pkcs1_sha256` checks PKCS#1 v1.5: `sig^65537 mod n` equals `00 01 FF..FF 00` plus the SHA-256 DigestInfo plus the 32-byte hash. The exponent is 17 bits, so the pow is bounded. A forged certificate that only copies a YubiKey name fails here.
5. Parse authenticator data. The first 32 bytes must equal SHA-256 of the rp id. Flags must have user-present set and both backup bits clear. The attested-credential bit must be set. Skip the 16-byte AAGUID and the credential id. The COSE key must be P-256 (`kty=2`, `alg=-7`, `crv=1`) with 32-byte X and Y. Store it as an uncompressed key, `04 || X || Y`.
6. The attestation signature is DER ECDSA over `authData || SHA-256(clientDataJSON)`. Flip S to the low half of the P-256 order when it is above it. `secp256r1_verify` checks it against the P-256 key from the certificate, not against the credential key.

User-verified is not required. Yubico's published YubiKey 5 registration has that bit clear. Certificate dates are not checked. The chain above the batch certificate is not walked. The key does not send those intermediates. The pinned moduli are the keys that sign the batch certificate:

| CN | Firmware |
|---|---|
| `Yubico U2F Root CA Serial 457200631` | before 5.7.4 |
| `Yubico FIDO Attestation A 1` | 5.7.4 and later |
| `Yubico FIDO Attestation B 1` | 5.7.4 and later |
| `Yubico FIDO Attestation B2 1` | 5.7.4 and later |

`feature = "test-issuer"` also accepts CN `Hard Signer Test Issuer` and `fixtures/test-issuer.modulus.bin`. The release build does not turn that feature on. Spend tests do, so they can enroll a key this machine can sign.

## What is stored

Instance storage:

- `Signer`: the 65-byte credential key.
- `Nonce`: starts at 0, increments after a successful `pay`.

TTL is extended to between 100,000 and 518,400 ledgers at construction. The certificate, the AAGUID, and the credential id are not stored.

## Spending

`pay(token, to, amount, authenticator_data, client_data_json, signature)` requires `amount > 0`. The challenge must be the base64url of `pay_payload`: SHA-256 of

```text
"pay" || nonce_be64 || amount_be128 || this_account.to_string() || token.to_string() || to.to_string()
```

`assert_signature` then requires `type` `webauthn.get`, that challenge, the same origin rule, rp-id hash, user-present, both backup bits clear, and the attested-credential bit unset. The DER signature is low-S normalized and checked with `secp256r1_verify` against the stored key, over `authenticatorData || SHA-256(clientDataJSON)`.

On success the contract authorizes itself and calls `transfer` on the token from its own address to `to`. Then it stores `nonce + 1`.

`__check_auth` runs the same assertion check against the Soroban `signature_payload`. It does not move tokens and does not touch the nonce. `PasskeySig` is authenticator data, client data JSON, and the signature bytes.

## Modules

| File | Job |
|---|---|
| `src/lib.rs` | Account, `pay`, `__check_auth`, payload |
| `src/webauthn.rs` | CBOR attestation split, authenticator data, both verifies |
| `src/der.rs` | One certificate shape and one DER ECDSA signature. No general X.509 crate |
| `src/rsa.rs` | PKCS#1 v1.5 SHA-256, exponent 65537, via `crypto_bigint` Montgomery pow |
| `src/issuers.rs` | The four moduli |
| `src/pin.rs` | CN to modulus, plus the test issuer behind the feature |
| `src/cbor.rs`, `json.rs`, `b64.rs` | The slices of those formats this ceremony uses |

Input caps before parsing: client data 1024 bytes, attestation object 4096, authenticator data on assert 1024, signature 128.

## Tests and the deployed account

`./scripts/test.sh` runs the fixture tests, the spend tests, the release build, and `measure/`.

Fixtures, without the test issuer: the java-webauthn-server YubiKey 5 registration is accepted and becomes `signer()`. A certificate that reuses that name under another key is rejected. An iCloud registration is rejected.

The spend test enrolls under the test issuer, then `pay` moves a balance. A different key does not. That path is not in the release wasm.

Testnet contract `CBUJCRSWBTARSIN3IHPP4X6E6VEJGZB74ZEZSNMUU5QBOP4Y4UTTJUO5` was constructed with the published YubiKey 5 sample. `signer()` is that credential's public key. The sample has no private key here, so that deployment cannot sign a `pay`. Deploy `ba48ba83feaa6edd371e521b0b113c3a17e3a614c0383b0a869c69f81ea2ed68`. Wasm upload `a70a06027f820aba693ee20b833e9a29810b6fd6d6177d00ed047a234f66ab59`.

## Out

Other attestation formats. Android, Apple, TPM. Checking certificate expiry or a chain up to a self-signed root. Requiring the user-verified bit. Storing the certificate. A second signer.
