#!/usr/bin/env bash
# Portable static musl release builder for kuroshio-console (macOS & Linux, x86_64 & aarch64).
set -euo pipefail

TARGET="${1:-x86_64-unknown-linux-musl}"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

SYSROOT="$(rustc --print sysroot)"
HOST="$(rustc -vV | awk '/^host:/ {print $2}')"
RUST_LLD="${SYSROOT}/lib/rustlib/${HOST}/bin/rust-lld"

if [ ! -x "$RUST_LLD" ]; then
    if command -v rust-lld >/dev/null 2>&1; then
        RUST_LLD="$(command -v rust-lld)"
    else
        echo "ERROR: rust-lld not found under ${SYSROOT}/lib/rustlib/${HOST}/bin or PATH" >&2
        exit 1
    fi
fi

if ! rustup target list --installed | grep -qx "$TARGET"; then
    echo "Installing rustup target: ${TARGET}..."
    rustup target add "$TARGET"
fi

TARGET_ENV_KEY="$(printf '%s' "$TARGET" | tr 'a-z-' 'A-Z_')"
export "CARGO_TARGET_${TARGET_ENV_KEY}_LINKER=${RUST_LLD}"
export RUSTFLAGS="-C linker-flavor=ld.lld -C link-self-contained=yes -C target-feature=+crt-static"

echo "Building kuroshio-console (${TARGET}) using ${RUST_LLD}..."
cd "${REPO_ROOT}/console-rs"
cargo build --release --target "$TARGET"

OUT_BIN="${REPO_ROOT}/console-rs/target/${TARGET}/release/kuroshio-console"
ls -lh "$OUT_BIN"
