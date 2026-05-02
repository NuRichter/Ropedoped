use anyhow::Result;
use arrayvec::ArrayVec;
use bytes::Bytes;
use capstone::prelude::*;
use parking_lot::RwLock;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tracing::{debug, info};

const MAX_GADGET_LEN: usize = 32;
const BMH_ALPHABET: usize = 256;

/// A single ROP gadget ending in a ret-class instruction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Gadget {
    pub id: i64,
    pub bytes: Vec<u8>,
    pub asm: String,
    pub arch: String,
    pub fingerprint: String,
    pub weight: f64,
}

/// A hit found in a stream buffer.
#[derive(Debug, Clone)]
pub struct GadgetHit {
    pub gadget: Arc<Gadget>,
    pub offset: usize,
}

/// Boyer-Moore-Horspool shift table for a single pattern.
struct BmhPattern {
    pattern: Vec<u8>,
    shift: [usize; BMH_ALPHABET],
    gadget: Arc<Gadget>,
}

impl BmhPattern {
    fn new(gadget: Arc<Gadget>) -> Self {
        let pattern = gadget.bytes.clone();
        let m = pattern.len();
        let mut shift = [m; BMH_ALPHABET];
        for i in 0..m.saturating_sub(1) {
            shift[pattern[i] as usize] = m - 1 - i;
        }
        BmhPattern { pattern, shift, gadget }
    }

    fn search<'a>(&self, haystack: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
        let m = self.pattern.len();
        let pattern = self.pattern.clone();
        let shift = self.shift;

        let mut matches = Vec::new();
        if m == 0 || haystack.len() < m {
            return matches.into_iter();
        }

        let n = haystack.len();
        let mut i = m - 1;

        while i < n {
            let mut j = m - 1;
            let mut k = i;
            while j < m && haystack[k] == pattern[j] {
                if j == 0 { break; }
                j -= 1;
                k -= 1;
            }
            if j == 0 && haystack[k] == pattern[0] {
                matches.push(k);
            }
            i += shift[haystack[i] as usize];
        }

        matches.into_iter()
    }
}

/// The gadget detection engine. Holds a compiled set of patterns and a SQLite gadget DB.
pub struct GadgetEngine {
    patterns: RwLock<Vec<BmhPattern>>,
    db: Arc<RwLock<Connection>>,
    stats: Arc<parking_lot::Mutex<Stats>>,
}

#[derive(Default)]
struct Stats {
    scanned_bytes: u64,
    total_hits: u64,
    alerts: u64,
}

impl GadgetEngine {
    pub async fn new(db_path: &str) -> Result<Self> {
        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS gadgets (
                 id          INTEGER PRIMARY KEY AUTOINCREMENT,
                 fingerprint TEXT UNIQUE NOT NULL,
                 bytes       BLOB NOT NULL,
                 asm         TEXT NOT NULL,
                 arch        TEXT NOT NULL,
                 weight      REAL NOT NULL DEFAULT 1.0,
                 created_at  INTEGER NOT NULL DEFAULT (strftime('%s','now'))
             );
             CREATE INDEX IF NOT EXISTS idx_gadgets_arch ON gadgets(arch);",
        )?;

        let engine = GadgetEngine {
            patterns: RwLock::new(Vec::new()),
            db: Arc::new(RwLock::new(conn)),
            stats: Arc::new(parking_lot::Mutex::new(Stats::default())),
        };

        let count = engine.load_patterns_from_db()?;
        info!("loaded {} gadget patterns from db", count);

        Ok(engine)
    }

    fn load_patterns_from_db(&self) -> Result<usize> {
        let db = self.db.read();
        let mut stmt = db.prepare(
            "SELECT id, fingerprint, bytes, asm, arch, weight FROM gadgets",
        )?;

        let gadgets: Vec<Arc<Gadget>> = stmt
            .query_map([], |row| {
                Ok(Gadget {
                    id:          row.get(0)?,
                    fingerprint: row.get(1)?,
                    bytes:       row.get(2)?,
                    asm:         row.get(3)?,
                    arch:        row.get(4)?,
                    weight:      row.get(5)?,
                })
            })?
            .filter_map(|r| r.ok())
            .map(Arc::new)
            .collect();

        let count = gadgets.len();
        let mut patterns = self.patterns.write();
        *patterns = gadgets.into_iter().map(BmhPattern::new).collect();

        Ok(count)
    }

    pub async fn scan_buffer(&self, buf: &Bytes) -> Vec<GadgetHit> {
        let patterns = self.patterns.read();
        let mut hits = Vec::new();

        for pat in patterns.iter() {
            for offset in pat.search(buf) {
                hits.push(GadgetHit {
                    gadget: Arc::clone(&pat.gadget),
                    offset,
                });
            }
        }

        {
            let mut s = self.stats.lock();
            s.scanned_bytes += buf.len() as u64;
            s.total_hits += hits.len() as u64;
        }

        debug!("scan: {} bytes, {} hits", buf.len(), hits.len());
        hits
    }

    /// Disassemble a binary and extract gadgets ending in ret/jmp-reg/call-reg.
    pub async fn ingest_binary(&self, data: &[u8], arch: &str) -> Result<usize> {
        let gadgets = disassemble_gadgets(data, arch)?;
        let mut inserted = 0usize;

        let db = self.db.write();
        for g in &gadgets {
            let fp = fingerprint(&g.bytes);
            let result = db.execute(
                "INSERT OR IGNORE INTO gadgets (fingerprint, bytes, asm, arch, weight)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![fp, g.bytes, g.asm, arch, g.weight],
            );
            if result? > 0 {
                inserted += 1;
            }
        }
        drop(db);

        self.load_patterns_from_db()?;
        Ok(inserted)
    }

    pub async fn print_stats(&self) {
        let s = self.stats.lock();
        let db = self.db.read();
        let gadget_count: i64 = db
            .query_row("SELECT COUNT(*) FROM gadgets", [], |r| r.get(0))
            .unwrap_or(0);
        drop(db);
        info!(
            "stats | gadgets={} scanned_bytes={} total_hits={} alerts={}",
            gadget_count, s.scanned_bytes, s.total_hits, s.alerts
        );
    }
}

fn fingerprint(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(&h.finalize()[..8])
}

struct RawGadget {
    bytes: Vec<u8>,
    asm:   String,
    weight: f64,
}

/// A ret-class instruction ends a ROP gadget.
fn is_ret_class(mnemonic: &str) -> bool {
    matches!(
        mnemonic,
        "ret" | "retn" | "retf" | "retq"
    )
}

fn is_indirect_branch(mnemonic: &str) -> bool {
    matches!(mnemonic, "call" | "jmp")
}

fn disassemble_gadgets(data: &[u8], arch: &str) -> Result<Vec<RawGadget>> {
    let cs = match arch {
        "x86_64" | "amd64" => Capstone::new()
            .x86()
            .mode(arch::x86::ArchMode::Mode64)
            .detail(true)
            .build()?,
        "x86" | "i386" => Capstone::new()
            .x86()
            .mode(arch::x86::ArchMode::Mode32)
            .detail(true)
            .build()?,
        "arm64" | "aarch64" => Capstone::new()
            .arm64()
            .mode(arch::arm64::ArchMode::Arm)
            .detail(true)
            .build()?,
        "arm" => Capstone::new()
            .arm()
            .mode(arch::arm::ArchMode::Arm)
            .detail(true)
            .build()?,
        other => anyhow::bail!("unsupported arch: {}", other),
    };

    let mut gadgets = Vec::new();

    // slide a window backwards from each ret instruction
    for (idx, &byte) in data.iter().enumerate() {
        // quick filter: 0xC3 (ret x86), 0xC2 (retn x86), 0xD65F03C0 (br x30 arm64)
        let is_candidate = matches!(byte, 0xC3 | 0xC2 | 0xC9);
        if !is_candidate {
            continue;
        }

        for prefix_len in 1..=MAX_GADGET_LEN {
            if idx < prefix_len - 1 {
                break;
            }
            let start = idx + 1 - prefix_len;
            let slice = &data[start..=idx];

            let insns = match cs.disasm_all(slice, start as u64) {
                Ok(i) => i,
                Err(_) => continue,
            };

            let insn_vec: ArrayVec<_, 16> = insns.iter().collect();
            if insn_vec.is_empty() {
                continue;
            }

            // the last instruction must be a ret-class
            let last = insn_vec.last().unwrap();
            let mnemonic = last.mnemonic().unwrap_or("");
            if !is_ret_class(mnemonic) {
                continue;
            }

            // make sure none of the intermediate insns are bad ops
            let has_bad_insn = insn_vec.iter().rev().skip(1).any(|i| {
                let m = i.mnemonic().unwrap_or("");
                is_indirect_branch(m)
                    || m.starts_with("int")
                    || m == "syscall"
                    || m == "sysenter"
                    || m == "invalid"
            });

            if has_bad_insn {
                continue;
            }

            // build asm string
            let asm: String = insn_vec
                .iter()
                .map(|i| {
                    format!(
                        "{} {}",
                        i.mnemonic().unwrap_or(""),
                        i.op_str().unwrap_or("")
                    )
                    .trim()
                    .to_string()
                })
                .collect::<Vec<_>>()
                .join(" ; ");

            let insn_count = insn_vec.len();
            let weight = gadget_weight(insn_count, &asm);

            gadgets.push(RawGadget {
                bytes: slice.to_vec(),
                asm,
                weight,
            });

            break; // take shortest prefix that forms valid gadget
        }
    }

    gadgets.dedup_by(|a, b| a.bytes == b.bytes);
    Ok(gadgets)
}

/// Heuristic weight based on gadget utility for ROP chains.
/// Higher = more dangerous / more commonly used in exploits.
fn gadget_weight(insn_count: usize, asm: &str) -> f64 {
    let mut w = 1.0_f64;

    // gadgets with useful register pops are high value
    if asm.contains("pop rdi") || asm.contains("pop rsi") || asm.contains("pop rdx") {
        w += 2.5;
    }
    if asm.contains("pop rsp") || asm.contains("xchg rsp") {
        w += 3.0; // stack pivot
    }
    if asm.contains("syscall") || asm.contains("int 0x80") {
        w += 2.0;
    }
    if asm.contains("mov") && asm.contains("[") {
        w += 1.5; // memory write gadget
    }

    // prefer shorter gadgets (fewer side effects)
    w *= 1.0 / (insn_count as f64).max(1.0).sqrt();

    w.clamp(0.1, 10.0)
}
