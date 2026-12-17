#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="${HOME}/.local/bin:${PATH}"
cargo test --lib
cargo test --lib --features test-issuer
stellar contract build
cargo test --manifest-path measure/Cargo.toml -- --nocapture
