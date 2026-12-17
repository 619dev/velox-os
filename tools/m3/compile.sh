#!/bin/sh
set -eu
cd /work
cp -r /src/Cargo.toml /src/Cargo.lock /src/services /src/tests /src/shell .
mkdir -p .cargo
cp /src/tools/m3/cargo.toml .cargo/config.toml
cargo fmt --all --check
cargo clippy --workspace --all-targets --frozen -- -D warnings
cargo test --workspace --frozen
cargo build --release --frozen -p velox-session -p velox-shell
