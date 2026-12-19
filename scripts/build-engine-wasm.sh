#!/usr/bin/env bash
# Builds the rule engine for the extension's offline check (engine-wasm/, the server's own rule
# code) and puts it at extension/engine.wasm. Needs: rustup target add wasm32-unknown-unknown.
# Usage: bash scripts/build-engine-wasm.sh
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --release --locked --target wasm32-unknown-unknown --manifest-path engine-wasm/Cargo.toml
cp engine-wasm/target/wasm32-unknown-unknown/release/persona_guard_engine_wasm.wasm extension/engine.wasm
ls -l extension/engine.wasm
