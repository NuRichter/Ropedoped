#!/usr/bin/env python3
"""
chain_reconstructor.py  --  RopeDoped ROP chain reconstruction engine.

Given a raw payload buffer (from network capture or PCAP replay),
attempts to reconstruct candidate ROP chains using a DAG model.

Arch: Arch Linux / Kali Linux only.
deps: capstone, networkx, rich
      pip install capstone networkx rich
"""

from __future__ import annotations

import struct
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional

import capstone
import networkx as nx

# platform guard (reuse pattern from gadget_db.py)
if sys.platform != "linux":
    raise SystemExit("chain_reconstructor.py: Arch Linux / Kali Linux only.")

# ----------------------------------------------------------------- types ----

POINTER_SIZE = 8  # x86_64 default


@dataclass
class GadgetRef:
    """A single resolved gadget reference found in a payload."""
    address: int
    raw:     bytes
    asm:     str
    offset_in_payload: int


@dataclass
class ChainCandidate:
    """A reconstructed ROP chain candidate."""
    gadgets: list[GadgetRef]
    score:   float
    stack_delta: int          # net RSP delta if chain executes

    def pretty(self) -> str:
        lines = [f"  score={self.score:.3f}  stack_delta={self.stack_delta:+d}"]
        for i, g in enumerate(self.gadgets):
            lines.append(f"  [{i:02d}] @{g.address:#018x}  {g.asm}")
        return "\n".join(lines)


# -------------------------------------------------- address resolver --------

class AddressResolver:
    """
    Resolves 64-bit little-endian values in a payload buffer to known gadgets.
    Uses a simple linear scan over 8-byte aligned words.
    """

    def __init__(self, gadget_map: dict[int, tuple[bytes, str]]) -> None:
        # gadget_map: { address -> (raw_bytes, asm_string) }
        self.gadget_map = gadget_map

    def resolve_payload(self, payload: bytes) -> list[GadgetRef]:
        refs = []
        for i in range(0, len(payload) - POINTER_SIZE + 1, POINTER_SIZE):
            val = struct.unpack_from("<Q", payload, i)[0]
            if val in self.gadget_map:
                raw, asm = self.gadget_map[val]
                refs.append(GadgetRef(
                    address=val,
                    raw=raw,
                    asm=asm,
                    offset_in_payload=i,
                ))
        return refs


# --------------------------------------------------- chain graph model ------

class ChainGraph:
    """
    Models a ROP chain as a directed acyclic graph.

    Nodes: gadget references.
    Edges: temporal adjacency in the payload (consecutive pointer slots).

    We enumerate paths in the DAG and score them.
    """

    def __init__(self, refs: list[GadgetRef]) -> None:
        self.refs = refs
        self.G = nx.DiGraph()
        self._build()

    def _build(self) -> None:
        for ref in self.refs:
            self.G.add_node(ref.offset_in_payload, ref=ref)

        # edges: connect adjacent (consecutive pointer-sized slots)
        offset_to_ref = {r.offset_in_payload: r for r in self.refs}
        offsets = sorted(offset_to_ref.keys())

        for i in range(len(offsets) - 1):
            a = offsets[i]
            b = offsets[i + 1]
            if b - a == POINTER_SIZE:
                # adjacent -- direct chain edge
                self.G.add_edge(a, b, weight=1.0)
            elif b - a <= POINTER_SIZE * 4:
                # small gap -- possible stack alignment / data slot
                self.G.add_edge(a, b, weight=0.5)

    def reconstruct(self, min_length: int = 3) -> list[ChainCandidate]:
        if len(self.G.nodes) < min_length:
            return []

        sources = [n for n in self.G.nodes if self.G.in_degree(n) == 0]
        sinks   = [n for n in self.G.nodes if self.G.out_degree(n) == 0]

        candidates: list[ChainCandidate] = []

        for src in sources:
            for sink in sinks:
                try:
                    paths = list(nx.all_simple_paths(self.G, src, sink, cutoff=32))
                except nx.NetworkXError:
                    continue

                for path in paths:
                    if len(path) < min_length:
                        continue
                    gadgets = [self.G.nodes[n]["ref"] for n in path]
                    score   = self._score_path(path, gadgets)
                    delta   = self._stack_delta(gadgets)
                    candidates.append(ChainCandidate(
                        gadgets=gadgets,
                        score=score,
                        stack_delta=delta,
                    ))

        # deduplicate by gadget sequence, keep highest score
        seen: dict[tuple[int, ...], ChainCandidate] = {}
        for c in candidates:
            key = tuple(g.address for g in c.gadgets)
            if key not in seen or seen[key].score < c.score:
                seen[key] = c

        result = sorted(seen.values(), key=lambda c: c.score, reverse=True)
        return result[:16]   # top 16 candidates

    def _score_path(self, path: list[int], gadgets: list[GadgetRef]) -> float:
        if not gadgets:
            return 0.0

        edge_weights = []
        for i in range(len(path) - 1):
            d = self.G.get_edge_data(path[i], path[i + 1], {})
            edge_weights.append(d.get("weight", 0.0))

        connectivity = sum(edge_weights) / max(len(edge_weights), 1)
        length_score = min(len(gadgets) / 8.0, 1.0)

        asm_score = self._asm_chain_score(gadgets)

        return 0.4 * connectivity + 0.3 * length_score + 0.3 * asm_score

    def _asm_chain_score(self, gadgets: list[GadgetRef]) -> float:
        """Heuristic: does this sequence look like a useful exploit chain?"""
        score = 0.0
        asms  = [g.asm.lower() for g in gadgets]

        # common exploit patterns
        patterns = [
            (["pop rdi", "ret"],         0.8, "arg0 setup"),
            (["pop rsi", "ret"],         0.7, "arg1 setup"),
            (["pop rdx", "ret"],         0.7, "arg2 setup"),
            (["xchg rsp", "ret"],        1.0, "stack pivot"),
            (["pop rsp", "ret"],         1.0, "stack pivot"),
            (["syscall"],                0.9, "syscall"),
            (["int 0x80"],               0.9, "syscall x86"),
            (["mov qword ptr", "ret"],   0.6, "mem write"),
        ]

        full = " | ".join(asms)
        for pattern_parts, weight, _label in patterns:
            if all(p in full for p in pattern_parts):
                score += weight

        return min(score / 3.0, 1.0)

    def _stack_delta(self, gadgets: list[GadgetRef]) -> int:
        """Estimate net RSP change if the chain executes (x86_64, approximate)."""
        delta = 0
        for g in gadgets:
            asm = g.asm.lower()
            # each ret pops 8 bytes
            if "ret" in asm:
                delta += 8
            # pops
            import re
            pops = len(re.findall(r"\bpop\b", asm))
            delta += pops * 8
            # pushes
            pushes = len(re.findall(r"\bpush\b", asm))
            delta -= pushes * 8
        return delta


# --------------------------------------------------------- main API ---------

def reconstruct_from_payload(
    payload: bytes,
    gadget_map: dict[int, tuple[bytes, str]],
    min_chain_length: int = 3,
) -> list[ChainCandidate]:
    resolver = AddressResolver(gadget_map)
    refs = resolver.resolve_payload(payload)

    if len(refs) < min_chain_length:
        return []

    graph = ChainGraph(refs)
    return graph.reconstruct(min_length=min_chain_length)


# ----------------------------------------------------------------- CLI ------

def _main() -> None:
    import argparse

    p = argparse.ArgumentParser(description="RopeDoped chain reconstructor")
    p.add_argument("payload", help="raw payload file or hex string prefixed with 0x")
    p.add_argument("--db", default="ropedoped.db", help="gadget SQLite database")
    p.add_argument("--min-length", type=int, default=3)
    p.add_argument("--top", type=int, default=5)
    args = p.parse_args()

    # load payload
    if args.payload.startswith("0x"):
        data = bytes.fromhex(args.payload[2:])
    else:
        data = Path(args.payload).read_bytes()

    # load gadget map from SQLite
    import sqlite3
    conn = sqlite3.connect(args.db)
    rows = conn.execute("SELECT bytes, asm FROM gadgets").fetchall()
    conn.close()

    # for reconstruction we need address -> gadget mapping.
    # since these are patterns not fixed addresses, we simulate by treating
    # the first 8 bytes of each gadget as a "pseudo address" for demo purposes.
    gadget_map: dict[int, tuple[bytes, str]] = {}
    for raw, asm in rows:
        if len(raw) >= 8:
            addr = struct.unpack_from("<Q", raw[:8])[0]
            gadget_map[addr] = (raw, asm)

    candidates = reconstruct_from_payload(data, gadget_map, min_chain_length=args.min_length)

    if not candidates:
        print("no ROP chain candidates found.")
        return

    print(f"found {len(candidates)} candidate chains (showing top {args.top}):\n")
    for i, c in enumerate(candidates[: args.top]):
        print(f"chain #{i + 1}:")
        print(c.pretty())
        print()


if __name__ == "__main__":
    _main()
