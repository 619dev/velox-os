#!/bin/sh
set -eu
cd /work
cp -r /src/Cargo.toml /src/Cargo.lock /src/services /src/tests .
# Earlier milestones only contain local crates. Exclude the later graphics workspace.
sed -i 's/, "shell"//' Cargo.toml
cargo generate-lockfile --offline
cargo fmt --all --check
cargo clippy --workspace --all-targets --frozen -- -D warnings
cargo test --workspace --frozen
cargo build --release --frozen -p velox-session
