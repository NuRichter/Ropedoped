use crate::capture::RawPacket;
use ahash::AHashMap;
use bytes::{BufMut, Bytes, BytesMut};
use std::collections::BTreeMap;
use std::net::IpAddr;

const FLUSH_THRESHOLD: usize = 65536;
const MAX_OOO_SEGMENTS: usize = 64;
const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKey {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
}

impl FlowKey {
    pub fn from_packet(pkt: &RawPacket) -> Self {
        let (src_ip, dst_ip, src_port, dst_port) = if (pkt.src_ip, pkt.src_port) < (pkt.dst_ip, pkt.dst_port) {
            (pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port)
        } else {
            (pkt.dst_ip, pkt.src_ip, pkt.dst_port, pkt.src_port)
        };
        FlowKey { src_ip, dst_ip, src_port, dst_port }
    }
}

struct TcpFlow {
    next_seq: u32,
    buf: BytesMut,
    ooo: BTreeMap<u32, Bytes>,
    ooo_count: usize,
    last_ts: i64,
    closed: bool,
}

impl TcpFlow {
    fn new(isn: u32) -> Self {
        TcpFlow {
            next_seq: isn.wrapping_add(1),
            buf: BytesMut::with_capacity(4096),
            ooo: BTreeMap::new(),
            ooo_count: 0,
            last_ts: 0,
            closed: false,
        }
    }

    fn feed(&mut self, seq: u32, data: &Bytes) -> Option<Bytes> {
        if data.is_empty() {
            return None;
        }

        let end_seq = seq.wrapping_add(data.len() as u32);

        if seq == self.next_seq {
            self.buf.put_slice(data);
            self.next_seq = end_seq;
            self.drain_ooo();
        } else if seq.wrapping_sub(self.next_seq) < (1 << 31) {
            // future segment - store out-of-order
            if self.ooo_count < MAX_OOO_SEGMENTS {
                self.ooo.entry(seq).or_insert_with(|| data.clone());
                self.ooo_count += 1;
            }
            return None;
        }
        // else: duplicate or old segment, drop

        if self.buf.len() >= FLUSH_THRESHOLD {
            return Some(self.buf.split().freeze());
        }

        None
    }

    fn drain_ooo(&mut self) {
        loop {
            let key = match self.ooo.keys().next().copied() {
                Some(k) => k,
                None => break,
            };
            if key == self.next_seq {
                let seg = self.ooo.remove(&key).unwrap();
                self.ooo_count -= 1;
                self.buf.put_slice(&seg);
                self.next_seq = self.next_seq.wrapping_add(seg.len() as u32);
            } else if key.wrapping_sub(self.next_seq) >= (1 << 31) {
                // old ooo segment, discard
                self.ooo.remove(&key);
                self.ooo_count -= 1;
            } else {
                break;
            }
        }
    }

    fn flush(&mut self) -> Option<Bytes> {
        if self.buf.is_empty() {
            return None;
        }
        Some(self.buf.split().freeze())
    }
}

pub struct TcpReassembler {
    flows: AHashMap<FlowKey, TcpFlow>,
    capacity: usize,
}

impl TcpReassembler {
    pub fn new(capacity: usize) -> Self {
        TcpReassembler {
            flows: AHashMap::with_capacity(capacity),
            capacity,
        }
    }

    pub fn process(&mut self, pkt: &RawPacket) -> Option<Bytes> {
        let key = FlowKey::from_packet(pkt);

        if pkt.flags & TCP_RST != 0 {
            if let Some(mut flow) = self.flows.remove(&key) {
                return flow.flush();
            }
            return None;
        }

        if pkt.flags & TCP_SYN != 0 && pkt.flags & 0x10 == 0 {
            // SYN (not SYN-ACK): new flow
            self.maybe_evict();
            self.flows.insert(key.clone(), TcpFlow::new(pkt.seq));
            return None;
        }

        let flow = self.flows.get_mut(&key)?;
        flow.last_ts = pkt.ts_us;

        let result = if !pkt.payload.is_empty() {
            flow.feed(pkt.seq, &pkt.payload)
        } else {
            None
        };

        if pkt.flags & TCP_FIN != 0 {
            flow.closed = true;
            let flushed = flow.flush();
            self.flows.remove(&key);
            return flushed.or(result);
        }

        result
    }

    fn maybe_evict(&mut self) {
        if self.flows.len() < self.capacity {
            return;
        }
        // evict the oldest flow by last_ts
        let oldest_key = self.flows
            .iter()
            .min_by_key(|(_, f)| f.last_ts)
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest_key {
            self.flows.remove(&k);
        }
    }
}
