#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EBPF_DIR="${ROOT_DIR}/crates/wgscope-ebpf"
OUT_PATH="${ROOT_DIR}/crates/wgscoped/assets/wgscope-ebpf.o"

cd "${EBPF_DIR}"
cargo +nightly build --release --target bpfel-unknown-none -Z build-std=core
cp "${EBPF_DIR}/target/bpfel-unknown-none/release/wgscope-ebpf" "${OUT_PATH}"
echo "Built eBPF object: ${OUT_PATH}"
