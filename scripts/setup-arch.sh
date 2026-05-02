#!/usr/bin/env bash
# setup-arch.sh -- RopeDoped setup for Arch Linux
# run as root or with sudo

set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "[err] run as root: sudo bash setup-arch.sh"
    exit 1
fi

DISTRO=$(grep -oP '(?<=^ID=).+' /etc/os-release | tr -d '"')
if [[ "$DISTRO" != "arch" && "$DISTRO" != "archarm" && "$DISTRO" != "endeavouros" && "$DISTRO" != "manjaro" ]]; then
    echo "[warn] this script targets Arch Linux. detected: $DISTRO"
fi

echo "[*] updating pacman..."
pacman -Sy --noconfirm

echo "[*] installing system dependencies..."
pacman -S --noconfirm --needed \
    base-devel \
    rust \
    clang \
    llvm \
    libpcap \
    libelf \
    libbpf \
    linux-headers \
    python \
    python-pip \
    sqlite \
    git \
    just \
    capstone \
    wireshark-cli \
    tcpdump

echo "[*] installing Python dependencies..."
pip install --break-system-packages \
    capstone \
    pyelftools \
    scapy \
    pwntools \
    networkx \
    numpy \
    scikit-learn \
    rich

echo "[*] setting up CAP_NET_RAW for pcap without sudo (optional)..."
if command -v setcap &>/dev/null; then
    RUST_BIN="$(cargo metadata --no-deps --format-version 1 2>/dev/null \
        | python3 -c "import sys,json; m=json.load(sys.stdin); print(m['target_directory'])" 2>/dev/null || echo 'target')"
    echo "  [note] after building, run:"
    echo "    setcap cap_net_raw,cap_net_admin=eip ${RUST_BIN}/release/ropedoped"
fi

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
    echo "  [skip] bpf/xdp_filter.bpf.c not found, skipping BPF build"
fi

echo "[*] building Rust workspace..."
cargo build --release

echo ""
echo "[ok] Arch Linux setup complete."
echo "     run: sudo ./target/release/ropedoped --help"
