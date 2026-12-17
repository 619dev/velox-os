#!/bin/sh
set -eu
cd /work
cp -r /src/Cargo.toml /src/Cargo.lock /src/services /src/tests .
cargo fmt --all --check
cargo clippy --workspace --all-targets --frozen -- -D warnings
cargo test --workspace --frozen
cargo build --release --frozen -p velox-session
