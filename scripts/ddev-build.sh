#!/bin/bash
# Build the c2pa PHP extension inside mediad8 ddev (never on the Mac host).
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

if ! command -v cargo >/dev/null 2>&1 && [ ! -x /root/.cargo/bin/cargo ]; then
  echo "Installing rustup into /root/.cargo ..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
fi

if ! command -v php-config8.5 >/dev/null 2>&1; then
  apt-get update -qq
  apt-get install -y -qq php8.5-dev libclang-19-dev
fi

export PATH="/root/.cargo/bin:${PATH}"
export CARGO_HOME=/root/.cargo
export RUSTUP_HOME=/root/.rustup
export PHP_CONFIG=/usr/bin/php-config8.5
export LIBCLANG_PATH=/usr/lib/llvm-19/lib
export CARGO_BUILD_JOBS=1

cd /var/www/html/c2pa-php
cargo build --release -j 1
ls -la target/release/libc2pa.so
