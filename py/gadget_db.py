#!/usr/bin/env python3
"""
gadget_db.py  --  RopeDoped gadget database management tool.

Scan ELF binaries, extract ROP gadgets via capstone, store in SQLite.
Works on Arch Linux and Kali Linux only.

deps: capstone, pwntools, pyelftools
      pip install capstone pwntools pyelftools
"""

from __future__ import annotations

import hashlib
import platform
import sqlite3
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Generator, Iterable

import capstone
from elftools.elf.elffile import ELFFile

# ---------------------------------------------------------- platform guard ---

_OS = platform.system()
_SUPPORTED_DISTROS = {"arch", "kali"}


def _check_platform() -> None:
    if _OS != "Linux":
        raise SystemExit("RopeDoped only runs on Arch Linux or Kali Linux.")
    try:
        distro_id = Path("/etc/os-release").read_text()
        if not any(d in distro_id.lower() for d in _SUPPORTED_DISTROS):
            print("[warn] unrecognized distro -- proceed at your own risk", file=sys.stderr)
    except FileNotFoundError:
        pass


_check_platform()

# ----------------------------------------------------------------- schema ---

_SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS gadgets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT    UNIQUE NOT NULL,
    bytes       BLOB    NOT NULL,
    asm         TEXT    NOT NULL,
    arch        TEXT    NOT NULL,
    weight      REAL    NOT NULL DEFAULT 1.0,
    source_bin  TEXT,
    created_at  INTEGER NOT NULL DEFAULT (strftime('%s','now'))
);

CREATE INDEX IF NOT EXISTS idx_gadgets_arch   ON gadgets(arch);
CREATE INDEX IF NOT EXISTS idx_gadgets_weight ON gadgets(weight DESC);

CREATE TABLE IF NOT EXISTS binary_scans (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    path       TEXT    NOT NULL,
    sha256     TEXT    NOT NULL,
    arch       TEXT    NOT NULL,
    gadgets    INTEGER NOT NULL,
    scanned_at INTEGER NOT NULL DEFAULT (strftime('%s','now'))
);
"""

# ----------------------------------------------------------------- types ----

@dataclass
class Gadget:
    raw:    bytes
    asm:    str
    arch:   str
    weight: float = 1.0
    source: str   = ""

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.raw).hexdigest()[:16]


# ------------------------------------------------------- arch mapping -------

_CS_ARCH_MAP = {
    "x86_64":  (capstone.CS_ARCH_X86,  capstone.CS_MODE_64),
    "amd64":   (capstone.CS_ARCH_X86,  capstone.CS_MODE_64),
    "x86":     (capstone.CS_ARCH_X86,  capstone.CS_MODE_32),
    "i386":    (capstone.CS_ARCH_X86,  capstone.CS_MODE_32),
    "arm64":   (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM),
    "aarch64": (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM),
    "arm":     (capstone.CS_ARCH_ARM,  capstone.CS_MODE_ARM),
    "mips":    (capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS32 | capstone.CS_MODE_BIG_ENDIAN),
}

_RET_MNEMONICS = {"ret", "retn", "retf", "retq", "ret.n", "bx lr"}
_BAD_MNEMONICS = {"int", "syscall", "sysenter", "invalid"}
_CALL_MNEMONICS = {"call", "jmp", "b", "bl", "blx"}

MAX_GADGET_INSNS = 6
MAX_GADGET_BYTES = 32


# --------------------------------------------------- gadget extraction ------

def _gadget_weight(insns: list) -> float:
    w = 1.0
    for insn in insns:
        mnem = insn.mnemonic.lower()
        ops  = insn.op_str.lower()
        if mnem == "pop" and any(r in ops for r in ("rdi", "rsi", "rdx", "rcx", "r8", "r9")):
            w += 2.5
        if mnem == "pop" and "rsp" in ops:
            w += 3.5   # stack pivot
        if mnem == "xchg" and "rsp" in ops:
            w += 3.5
        if mnem in ("syscall", "int") and "0x80" in ops:
            w += 2.0
        if mnem == "mov" and "[" in ops:
            w += 1.5
    n = len(insns)
    w *= 1.0 / max(n ** 0.5, 1.0)
    return round(min(max(w, 0.1), 10.0), 4)


def extract_gadgets(data: bytes, arch: str, source: str = "") -> Generator[Gadget, None, None]:
    if arch not in _CS_ARCH_MAP:
        raise ValueError(f"unsupported arch: {arch!r}")

    cs_arch, cs_mode = _CS_ARCH_MAP[arch]
    md = capstone.Cs(cs_arch, cs_mode)
    md.detail = True

    seen: set[bytes] = set()

    for end_idx in range(len(data)):
        byte = data[end_idx]
        # quick x86-64 ret filter: 0xC3, 0xC2
        if arch in ("x86_64", "amd64", "x86", "i386") and byte not in (0xC3, 0xC2):
            continue
        # ARM64 ret is 0xD65F03C0 little-endian
        if arch in ("arm64", "aarch64") and end_idx < 3:
            continue

        for prefix_len in range(1, MAX_GADGET_BYTES + 1):
            if end_idx < prefix_len - 1:
                break
            start = end_idx + 1 - prefix_len
            chunk = data[start : end_idx + 1]

            try:
                insns = list(md.disasm(chunk, start))
            except Exception:
                continue

            if not insns:
                continue

            # last insn must be ret-class
            last = insns[-1]
            if last.mnemonic.lower() not in _RET_MNEMONICS:
                continue

            # no bad intermediate instructions
            for insn in insns[:-1]:
                m = insn.mnemonic.lower()
                if m in _BAD_MNEMONICS or m in _CALL_MNEMONICS:
                    break
            else:
                if len(insns) > MAX_GADGET_INSNS:
                    continue

                # rebuild the exact bytes from capstone
                raw = b"".join(bytes(i.bytes) for i in insns)
                if raw in seen:
                    break
                seen.add(raw)

                asm = " ; ".join(f"{i.mnemonic} {i.op_str}".strip() for i in insns)
                w   = _gadget_weight(insns)

                yield Gadget(raw=raw, asm=asm, arch=arch, weight=w, source=source)
                break  # shortest prefix wins


# ------------------------------------------------------------------ DB ------

class GadgetDB:
    def __init__(self, path: str | Path = "ropedoped.db") -> None:
        self.path = str(path)
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    def insert_gadgets(self, gadgets: Iterable[Gadget]) -> int:
        cur = self.conn.cursor()
        inserted = 0
        for g in gadgets:
            try:
                cur.execute(
                    """INSERT OR IGNORE INTO gadgets
                       (fingerprint, bytes, asm, arch, weight, source_bin)
                       VALUES (?,?,?,?,?,?)""",
                    (g.fingerprint, g.raw, g.asm, g.arch, g.weight, g.source),
                )
                inserted += cur.rowcount
            except sqlite3.IntegrityError:
                pass
        self.conn.commit()
        return inserted

    def scan_elf(self, path: str | Path) -> int:
        path = Path(path)
        raw = path.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()

        # deduplicate scans
        exists = self.conn.execute(
            "SELECT id FROM binary_scans WHERE sha256=?", (sha,)
        ).fetchone()
        if exists:
            print(f"[skip] {path.name} already scanned")
            return 0

        arch = _detect_elf_arch(path)
        if arch is None:
            raise ValueError(f"cannot detect arch from ELF: {path}")

        print(f"[scan] {path.name} ({arch}) ...", end=" ", flush=True)

        # only scan executable sections
        exec_data = _extract_exec_sections(path)
        gadgets = list(extract_gadgets(exec_data, arch, source=str(path)))

        inserted = self.insert_gadgets(gadgets)

        self.conn.execute(
            "INSERT INTO binary_scans (path,sha256,arch,gadgets) VALUES (?,?,?,?)",
            (str(path), sha, arch, inserted),
        )
        self.conn.commit()

        print(f"found {len(gadgets)} gadgets, inserted {inserted} new")
        return inserted

    def search(self, query: str, arch: str = "x86_64", limit: int = 20) -> list[dict]:
        cur = self.conn.execute(
            """SELECT id, fingerprint, asm, arch, weight
               FROM gadgets
               WHERE arch=? AND asm LIKE ?
               ORDER BY weight DESC
               LIMIT ?""",
            (arch, f"%{query}%", limit),
        )
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def stats(self) -> dict:
        total = self.conn.execute("SELECT COUNT(*) FROM gadgets").fetchone()[0]
        by_arch = self.conn.execute(
            "SELECT arch, COUNT(*) FROM gadgets GROUP BY arch"
        ).fetchall()
        return {"total": total, "by_arch": dict(by_arch)}

    def close(self) -> None:
        self.conn.close()


# -------------------------------------------------------- ELF utilities -----

def _detect_elf_arch(path: Path) -> str | None:
    _MACHINE_MAP = {
        "EM_X86_64": "x86_64",
        "EM_386":    "x86",
        "EM_AARCH64": "arm64",
        "EM_ARM":    "arm",
        "EM_MIPS":   "mips",
    }
    try:
        with path.open("rb") as f:
            elf = ELFFile(f)
            return _MACHINE_MAP.get(elf.header.e_machine)
    except Exception:
        return None


def _extract_exec_sections(path: Path) -> bytes:
    SHF_EXECINSTR = 0x4
    buf = bytearray()
    try:
        with path.open("rb") as f:
            elf = ELFFile(f)
            for section in elf.iter_sections():
                flags = section["sh_flags"]
                if flags & SHF_EXECINSTR:
                    buf.extend(section.data())
    except Exception:
        buf = path.read_bytes()
    return bytes(buf)


# ----------------------------------------------------------------- CLI ------

def _main() -> None:
    import argparse

    p = argparse.ArgumentParser(description="RopeDoped gadget database tool")
    sub = p.add_subparsers(dest="cmd", required=True)

    scan_p = sub.add_parser("scan", help="scan an ELF binary for ROP gadgets")
    scan_p.add_argument("binary", nargs="+")
    scan_p.add_argument("--db", default="ropedoped.db")

    search_p = sub.add_parser("search", help="search gadgets by asm pattern")
    search_p.add_argument("query")
    search_p.add_argument("--arch", default="x86_64")
    search_p.add_argument("--limit", type=int, default=20)
    search_p.add_argument("--db", default="ropedoped.db")

    stats_p = sub.add_parser("stats", help="print database statistics")
    stats_p.add_argument("--db", default="ropedoped.db")

    args = p.parse_args()
    db = GadgetDB(args.db)

    if args.cmd == "scan":
        total = 0
        for b in args.binary:
            try:
                total += db.scan_elf(b)
            except Exception as e:
                print(f"[err] {b}: {e}", file=sys.stderr)
        print(f"\ntotal new gadgets: {total}")

    elif args.cmd == "search":
        results = db.search(args.query, arch=args.arch, limit=args.limit)
        for r in results:
            print(f"[{r['fingerprint']}] w={r['weight']:.2f}  {r['asm']}")
        print(f"\n{len(results)} results")

    elif args.cmd == "stats":
        s = db.stats()
        print(f"total gadgets: {s['total']}")
        for arch, cnt in s["by_arch"].items():
            print(f"  {arch}: {cnt}")

    db.close()


if __name__ == "__main__":
    _main()
