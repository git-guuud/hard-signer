# What you need to do

Nothing. You do not need a YubiKey.

The release contract is on testnet, enrolled with Yubico's published YubiKey 5 registration, as `CBUJCRSWBTARSIN3IHPP4X6E6VEJGZB74ZEZSNMUU5QBOP4Y4UTTJUO5`. That sample's private key is not available, so that account cannot send a payment. A later payment is covered by the local test, which enrolls a key this machine can sign and moves a balance. The release wasm does not trust that test key.
