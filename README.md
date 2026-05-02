# RopeDoped

> **ROP chain detection engine over live network traffic**
> built for Arch Linux and Kali Linux, tuned for ICPC-grade problem complexity

```
  scanning live streams for gadget fingerprints since 2026
  written by someone who breaks things to understand them ^^
```

---

## what is this

RopeDoped watches TCP streams in real time and hunts for ROP (Return-Oriented Programming) chain delivery attempts. it disassembles bytes flying across your network, matches them against a gadget database, runs a clustering and chain-scoring pass, and yells at you when something suspicious shows up.

the name? ROP + Doped. as in, the network is doped with gadget bytes that do not belong there.

this is not a toy IDS signature scanner. the detection pipeline runs:

1. **XDP pre-filter** -- eBPF/XDP kernel hook drops or marks packets from blacklisted sources before they ever reach userspace
2. **TCP stream reassembler** -- handles out-of-order segments, SACK gaps, flow eviction by LRU. because real traffic is messy.
3. **BMH gadget scanner** -- Boyer-Moore-Horspool multi-pattern scan over the reassembled stream. O(n/m) average case per pattern.
4. **Scoring pipeline** -- gadget density + spatial clustering (two-pointer, O(n log n)) + chain connectivity + Shannon entropy check. produces a confidence score in [0, 1].
5. **CUSUM anomaly detector** -- Page's cumulative sum test with online Welford mean/variance. detects sudden onset of gadget delivery without a pre-trained baseline.
6. **Isolation Forest** -- lightweight online reservoir + periodic retrain. five-feature vector per observation. flags multivariate outliers.

---

## stack

| layer | tech |
|---|---|
| packet capture | Rust + `pcap` + `pnet` |
| async runtime | `tokio` with per-worker reassemblers |
| kernel filter | eBPF XDP (`clang -target bpf`, `libbpf`) |
| gadget DB | SQLite (WAL mode) |
| disassembly | `capstone` (Rust bindings + Python bindings) |
| ELF parsing | `pyelftools` |
| chain reconstruction | `networkx` DAG + path enumeration |
| anomaly detection | CUSUM (hand-rolled) + `scikit-learn` Isolation Forest |
| CLI | `clap` v4 |
| task runner | `just` |

---

## requirements

**OS: Arch Linux or Kali Linux only.** this repo will refuse to run anywhere else. not Debian, not Ubuntu, not macOS, not WSL. boot correctly.

the code uses raw sockets, eBPF program loading, and Linux-specific syscalls. it needs root (or CAP_NET_RAW + CAP_NET_ADMIN) at runtime.

---

## quick start

### Arch Linux

```bash
git clone https://github.com/NuRichter/RopeDoped
cd RopeDoped
sudo bash scripts/setup-arch.sh
```

### Kali Linux

```bash
git clone https://github.com/NuRichter/RopeDoped
cd RopeDoped
sudo bash scripts/setup-kali.sh
```

both scripts install deps, compile the BPF object, and build the Rust workspace.

---

## usage

### scan a binary for gadgets

feed it something juicy. libc is always a good choice.

```bash
# Arch
just scan /usr/lib/libc.so.6

# Kali
just scan /lib/x86_64-linux-gnu/libc.so.6
```

### watch live traffic

```bash
just watch eth0
```

or with more control:

```bash
sudo ./target/release/ropedoped \
  --interface eth0 \
  --database ropedoped.db \
  --workers 8 \
  watch --alert-threshold 0.80
```

### replay a pcap

```bash
just replay capture.pcap
```

### search the gadget DB

```bash
just search "pop rdi"
just search "xchg rsp" x86_64
```

### reconstruct chains from a raw payload

```bash
python3 py/chain_reconstructor.py payload.bin --min-length 4 --top 5
```

### DB stats

```bash
just stats
```

---

## architecture

```
            network interface
                  |
        [ XDP eBPF pre-filter ]  <-- blacklist map (LRU_HASH)
                  |                    ring buffer -> userspace alerts
          (XDP_PASS / XDP_DROP)
                  |
          [ pcap raw capture ]   <-- CaptureConfig: promisc, BPF filter
                  |
     [ crossbeam-channel queue ] <-- 16384 packet ring
                  |
     +------------+------------+
     |            |            |
  worker 0    worker 1   worker N
     |
  [ TcpReassembler ]    per-flow seq tracking, OOO buffer, LRU eviction
     |
  [ GadgetEngine::scan_buffer ]   BMH multi-pattern matching
     |
  [ analyze::score_hits ]         density + cluster + chain + entropy
     |
  score >= threshold?
     yes -> tracing warn! alert
     no  -> CusumDetector::update
              -> anomaly? -> alert
```

---

## algorithm notes

### gadget extraction

from each executable section, we slide backwards from every `ret` (0xC3 / 0xC2) candidate, disassemble with capstone, and accept the shortest valid prefix that:
- forms a contiguous legal instruction sequence
- does not contain intermediate `call`, `jmp`, `syscall`, or `int`
- ends in a ret-class mnemonic

gadget weight is a heuristic over instruction utility. `pop rdi ; ret` is worth more than `nop ; ret`.

### stream scanning (BMH)

for each pattern of length m, precompute an alphabet-indexed shift table in O(m) time. scan in O(n * |patterns|) worst case, O(n/m) average per pattern. the engine compiles all patterns on startup and rebuilds when new gadgets are ingested.

### CUSUM

$$S^+_i = \max(0, S^+_{i-1} + z_i - k)$$

where $z_i = (x_i - \hat\mu) / \hat\sigma$ is the normalized observation and $\hat\mu$, $\hat\sigma$ are the online Welford estimates. alert when $S^+ > h$. no pre-training needed.

### clustering (two-pointer)

given sorted gadget hit offsets, find the maximum number of hits within any 512-byte window in O(n) time with a two-pointer scan.

### chain reconstruction (DAG)

resolved gadget references from a payload form nodes. edges connect adjacent pointer-slot positions (8-byte aligned). we enumerate all simple source-to-sink paths in the DAG (bounded depth) and score each by connectivity, length, and asm pattern matching for common exploit primitives.

---

## crate layout

```
RopeDoped/
├── Cargo.toml                 workspace manifest
├── justfile                   task runner
├── pyproject.toml             Python tooling config
├── bpf/
│   └── xdp_filter.bpf.c      XDP pre-filter (clang -target bpf)
├── crates/
│   ├── ropedoped-core/        main binary: capture, reassembly, scan, alert
│   │   └── src/
│   │       ├── main.rs        CLI + async main
│   │       ├── capture/       pcap + pnet packet parsing
│   │       ├── stream/        TCP reassembler (OOO, LRU)
│   │       ├── gadget/        BMH engine + SQLite gadget DB + capstone extractor
│   │       └── analyze/       scoring, CUSUM, entropy
│   ├── ropedoped-ebpf/        eBPF userspace loader (aya)
│   └── ropedoped-cli/         optional standalone CLI subcommands
├── py/
│   ├── gadget_db.py           scan ELFs, manage gadget SQLite DB
│   ├── chain_reconstructor.py DAG-based chain reconstruction
│   └── anomaly.py             CUSUM + Isolation Forest
└── scripts/
    ├── setup-arch.sh
    └── setup-kali.sh
```

---

## license

MIT. do what you want with it. attribution is nice but not required.

---

```
NuRichter Workspace · EST. 2020
Richterize The Infinity
```
