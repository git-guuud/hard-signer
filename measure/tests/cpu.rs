use soroban_sdk::testutils::{Address as _, Deployer};
use soroban_sdk::{Address, Bytes, BytesN, Env};

const WASM: &[u8] = include_bytes!("../../target/wasm32v1-none/release/hard_signer.wasm");
const CLIENT: &[u8] = include_bytes!("../../fixtures/yubikey5.client.json");
const ATTESTATION: &[u8] = include_bytes!("../../fixtures/yubikey5.attestation.bin");

#[test]
fn yubikey_enrollment_fits_mainnet_limits() {
    assert!(
        WASM.len() <= 131_072,
        "wasm is {} bytes, the contract limit is 131072",
        WASM.len()
    );
    let env = Env::default();
    env.mock_all_auths();
    let wasm_hash = env.deployer().upload_contract_wasm(WASM);
    env.budget().reset_tracker();
    let deployer = Address::generate(&env);
    let salt = BytesN::from_array(&env, &[1; 32]);
    env.deployer().with_address(deployer, salt).deploy_v2(
        wasm_hash,
        (
            Bytes::from_slice(&env, CLIENT),
            Bytes::from_slice(&env, ATTESTATION),
        ),
    );
    let cpu = env.budget().cpu_instruction_cost();
    println!("enrollment cpu instructions: {cpu}");
    println!("wasm bytes: {}", WASM.len());
    assert!(
        cpu < 400_000_000,
        "enrollment used {cpu} cpu instructions, the transaction limit is 400000000"
    );
}
