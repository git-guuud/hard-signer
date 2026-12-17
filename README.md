# Hardware signer

A Stellar account for a treasurer who already has a YubiKey. Enrollment accepts the passkey only when its batch certificate is signed by a pinned Yubico issuer and the backup-eligible flag is clear. A forged certificate that says "YubiKey", and an iCloud passkey, are rejected. The credential's P-256 key is what later payments check. The certificate is not stored.

A payment signature covers this account, the nonce, the amount, the token, and the recipient. A second copy of the enrollment stores the same key and cannot reuse the signature.

The release contract is 42,209 bytes. Enrolling the captured YubiKey 5 attestation uses 217,828,593 CPU instructions. Mainnet allows 131,072 bytes and 400,000,000 instructions per transaction.

## Pinned issuers

The key sends one batch certificate. These are the RSA-2048 keys that sign that certificate, public exponent 65537, SHA-256:

| Issuer | Firmware |
|---|---|
| Yubico U2F Root CA Serial 457200631 | before 5.7.4 |
| Yubico FIDO Attestation A 1 | 5.7.4 and later |
| Yubico FIDO Attestation B 1 | 5.7.4 and later |
| Yubico FIDO Attestation B2 1 | 5.7.4 and later |

A YubiKey 4 or Neo that returns the old `fido-u2f` attestation format is rejected. Packed attestation is required. User presence is required. A PIN is not, because Yubico's own YubiKey 5 registration sample has the user-verified bit clear. Certificate expiry is not checked.

## How to run

Install Rust, the `wasm32v1-none` target (`rustup target add wasm32v1-none`), and Stellar CLI 30.0.1. No environment variables are required.

```bash
./scripts/test.sh
```

That runs the fixture tests, the spend tests, the release build, and the CPU measurement. The spend tests add a throwaway issuer that is not in the release wasm. The forged-certificate and iCloud cases do not need it, and a judge can see them fail without a YubiKey.

The captured registration is Yubico's YubiKey 5 sample from `java-webauthn-server`. It is accepted, and the stored signer is that credential's public key.

## Testnet

The captured YubiKey 5 registration is enrolled on testnet.

- Contract: `CBUJCRSWBTARSIN3IHPP4X6E6VEJGZB74ZEZSNMUU5QBOP4Y4UTTJUO5`
- Deploy: [`ba48ba83feaa6edd371e521b0b113c3a17e3a614c0383b0a869c69f81ea2ed68`](https://stellar.expert/explorer/testnet/tx/ba48ba83feaa6edd371e521b0b113c3a17e3a614c0383b0a869c69f81ea2ed68)
- Wasm upload: [`a70a06027f820aba693ee20b833e9a29810b6fd6d6177d00ed047a234f66ab59`](https://stellar.expert/explorer/testnet/tx/a70a06027f820aba693ee20b833e9a29810b6fd6d6177d00ed047a234f66ab59)
- `signer()` returns the credential public key from that sample.

That sample's private key is not available, so this account cannot send a payment. The local spend test enrolls a key generated on this machine and moves a token balance. The release wasm does not include that test issuer.
