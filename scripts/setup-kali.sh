#!/usr/bin/env bash
# setup-kali.sh -- RopeDoped setup for Kali Linux
# run as root or with sudo

set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "[err] run as root: sudo bash setup-kali.sh"
    exit 1
fi

DISTRO=$(grep -oP '(?<=^ID=).+' /etc/os-release | tr -d '"')
if [[ "$DISTRO" != "kali" ]]; then
    echo "[warn] this script targets Kali Linux. detected: $DISTRO"
fi

echo "[*] updating apt..."
apt-get update -q

echo "[*] installing system dependencies..."
apt-get install -y --no-install-recommends \
    build-essential \
    rustup \
    clang \
    llvm \
    libpcap-dev \
    libelf-dev \
    libbpf-dev \
    linux-headers-$(uname -r) \
    python3 \
    python3-pip \
    python3-venv \
    libsqlite3-dev \
    git \
    libcapstone-dev \
    wireshark \
    tcpdump \
    tshark

# install just (task runner) via cargo
if ! command -v just &>/dev/null; then
    echo "[*] installing just via cargo..."
    cargo install just
fi

# rustup stable if not already
rustup default stable 2>/dev/null || true

echo "[*] installing Python dependencies..."
pip3 install --break-system-packages \
    capstone \
    pyelftools \
    scapy \
    pwntools \
    networkx \
    numpy \
    scikit-learn \
    rich

echo "[*] building BPF object..."
if [[ -f bpf/xdp_filter.bpf.c ]]; then
    ARCH=$(uname -m)
    clang -O2 -g \
        -target bpf \
        -D__TARGET_ARCH_${ARCH} \
        -I/usr/include \
        -c bpf/xdp_filter.bpf.c \
        -o bpf/xdp_filter.bpf.o && echo "  BPF object built: bpf/xdp_filter.bpf.o"
else
    echo "  [skip] bpf/xdp_filter.bpf.c not found"
fi

echo "[*] building Rust workspace..."
cargo build --release

echo ""
echo "[ok] Kali Linux setup complete."
echo "     run: sudo ./target/release/ropedoped --help"
