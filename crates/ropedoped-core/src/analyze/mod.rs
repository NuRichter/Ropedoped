use crate::gadget::GadgetHit;
use bytes::Bytes;

/// Scores a collection of gadget hits in a stream buffer.
/// Returns a confidence score in [0.0, 1.0] that this is a ROP chain delivery.
///
/// Algorithm:
///   1. Weighted gadget density (hits/KB).
///   2. Spatial clustering: gadget hits concentrated in a small window raise score.
///   3. Chain connectivity: sequences of plausible gadget addresses raise score.
///   4. Entropy: low-entropy regions mixed with gadget patterns flag shellcode loaders.
pub fn score_hits(hits: &[GadgetHit], buf: &Bytes) -> f64 {
    if hits.is_empty() {
        return 0.0;
    }

    let buf_len = buf.len().max(1);
    let density_score = density(hits, buf_len);
    let cluster_score = cluster(hits, buf_len);
    let chain_score   = chain_connectivity(hits, buf);
    let entropy_score = entropy_anomaly(buf, hits);

    // weighted sum, clamped
    let raw = 0.30 * density_score
            + 0.25 * cluster_score
            + 0.30 * chain_score
            + 0.15 * entropy_score;

    raw.clamp(0.0, 1.0)
}

/// Gadget hits per kilobyte, normalized against an empirical "suspicious" rate.
/// Above ~8 hits/KB in a TCP stream is strongly anomalous.
fn density(hits: &[GadgetHit], buf_len: usize) -> f64 {
    let hits_per_kb = hits.len() as f64 / (buf_len as f64 / 1024.0).max(0.001);
    // sigmoid-ish normalization
    (hits_per_kb / 8.0).min(1.0)
}

/// Cluster score: what fraction of hits fall within the tightest 512-byte window?
fn cluster(hits: &[GadgetHit], _buf_len: usize) -> f64 {
    if hits.len() < 2 {
        return hits.len() as f64;
    }
    const WINDOW: usize = 512;
    let mut offsets: Vec<usize> = hits.iter().map(|h| h.offset).collect();
    offsets.sort_unstable();

    let mut max_in_window = 1usize;
    let mut right = 0usize;

    for left in 0..offsets.len() {
        while right + 1 < offsets.len() && offsets[right + 1] - offsets[left] <= WINDOW {
            right += 1;
        }
        max_in_window = max_in_window.max(right - left + 1);
    }

    (max_in_window as f64 / hits.len() as f64).min(1.0)
}

/// Checks if offsets in the buffer look like a sequence of 8-byte-aligned addresses
/// (common in ROP payloads where each gadget address is a 64-bit pointer).
fn chain_connectivity(hits: &[GadgetHit], buf: &Bytes) -> f64 {
    if buf.len() < 16 {
        return 0.0;
    }

    // scan buffer for sequences of pointer-sized values that match known gadget byte patterns
    let mut consecutive = 0usize;
    let mut best = 0usize;

    let gadget_offsets: std::collections::HashSet<usize> =
        hits.iter().map(|h| h.offset).collect();

    let mut i = 0;
    while i + 8 <= buf.len() {
        if gadget_offsets.contains(&i) {
            consecutive += 1;
            best = best.max(consecutive);
        } else {
            consecutive = 0;
        }
        i += 8;
    }

    (best as f64 / 4.0).min(1.0)
}

/// Shannon entropy over the high-hit region. ROP payloads often have abnormal
/// entropy: very low (NOP sleds) or high (encoded payloads) mixed with gadget bytes.
fn entropy_anomaly(buf: &Bytes, hits: &[GadgetHit]) -> f64 {
    if hits.is_empty() || buf.len() < 64 {
        return 0.0;
    }

    // take up to 512 bytes centered around the median hit offset
    let mut offsets: Vec<usize> = hits.iter().map(|h| h.offset).collect();
    offsets.sort_unstable();
    let mid = offsets[offsets.len() / 2];
    let start = mid.saturating_sub(256).min(buf.len().saturating_sub(512));
    let end = (start + 512).min(buf.len());
    let region = &buf[start..end];

    let h = shannon_entropy(region);

    // exploit payloads tend to be either very low (<1.5 bits) or very high (>7.2 bits)
    if h < 1.5 || h > 7.2 {
        0.8
    } else if h < 2.5 || h > 6.5 {
        0.4
    } else {
        0.0
    }
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0u32; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let len = data.len() as f64;
    freq.iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// CUSUM (Cumulative Sum) anomaly detector for a stream of hit-rate observations.
/// Used to detect sudden increases in gadget detection rate (onset of ROP delivery).
pub struct CusumDetector {
    k: f64,   // allowance (half the shift to detect)
    h: f64,   // threshold
    s_pos: f64,
    s_neg: f64,
    mean: f64,
    variance: f64,
    n: u64,
}

impl CusumDetector {
    pub fn new(k: f64, h: f64) -> Self {
        CusumDetector { k, h, s_pos: 0.0, s_neg: 0.0, mean: 0.0, variance: 1.0, n: 0 }
    }

    /// Feed a new observation. Returns true if an anomaly is detected.
    pub fn update(&mut self, x: f64) -> bool {
        // Welford online mean/variance update
        self.n += 1;
        let delta = x - self.mean;
        self.mean += delta / self.n as f64;
        let delta2 = x - self.mean;
        self.variance += delta * delta2;

        let std = if self.n > 1 {
            (self.variance / (self.n - 1) as f64).sqrt().max(1e-6)
        } else {
            1.0
        };

        let z = (x - self.mean) / std;

        self.s_pos = (self.s_pos + z - self.k).max(0.0);
        self.s_neg = (self.s_neg - z - self.k).max(0.0);

        if self.s_pos > self.h || self.s_neg > self.h {
            self.s_pos = 0.0;
            self.s_neg = 0.0;
            return true;
        }

        false
    }
}
