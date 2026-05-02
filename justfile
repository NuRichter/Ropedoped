# RopeDoped justfile
# https://github.com/casey/just
# install: cargo install just  or  pacman -S just

default:
    @just --list

# build release binaries
build:
    cargo build --release

# build debug
dev:
    cargo build

# build BPF object (requires clang + linux-headers)
bpf:
    clang -O2 -g \
        -target bpf \
        -D__TARGET_ARCH_x86 \
        -I/usr/include \
        -c bpf/xdp_filter.bpf.c \
        -o bpf/xdp_filter.bpf.o
    @echo "BPF object: bpf/xdp_filter.bpf.o"

# run tests
test:
    cargo test --workspace

# run clippy (strict)
lint:
    cargo clippy --workspace -- \
        -D warnings \
        -W clippy::pedantic \
        -A clippy::module_name_repetitions

# scan a binary and build gadget DB
scan binary db="ropedoped.db":
    python3 py/gadget_db.py scan {{binary}} --db {{db}}

# live watch on interface (needs root)
watch iface="eth0" db="ropedoped.db":
    sudo ./target/release/ropedoped \
        --interface {{iface}} \
        --database {{db}} \
        watch

# replay a pcap file
replay pcap db="ropedoped.db":
    sudo ./target/release/ropedoped \
        --database {{db}} \
        replay {{pcap}}

# search gadget DB
search query arch="x86_64" db="ropedoped.db":
    python3 py/gadget_db.py search {{query}} --arch {{arch}} --db {{db}}

# print DB stats
stats db="ropedoped.db":
    python3 py/gadget_db.py stats --db {{db}}

# clean build artifacts
clean:
    cargo clean
    rm -f bpf/*.o ropedoped.db

# format code
fmt:
    cargo fmt --all
    black py/ --quiet

# setup Arch Linux
setup-arch:
    sudo bash scripts/setup-arch.sh

# setup Kali Linux
setup-kali:
    sudo bash scripts/setup-kali.sh
