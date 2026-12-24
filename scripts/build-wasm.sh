#!/usr/bin/env bash
# Compiles wasm/ to src/wasm. Needs ../cawg-viewer-diff and ../c2pa-rs-utopia-verifier beside this repo,
# wasm-pack, and on macOS Homebrew's LLVM (Xcode's clang has no wasm32 target).
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "$(uname)" == "Darwin" && -z "${CC:-}" ]]; then
  LLVM="$(brew --prefix llvm)"
  export CC="$LLVM/bin/clang" AR="$LLVM/bin/llvm-ar"
fi
# The built file is published: keep this computer's folder names out of it.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$(cd .. && pwd)=/src --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup"
(cd wasm && wasm-pack build . --release --target web --out-dir ../src/wasm --out-name verifier)
rm -f src/wasm/.gitignore src/wasm/package.json
