use anyhow::Result;
use bytes::Bytes;
use crossbeam_channel::Sender;
use pnet::packet::{
    ethernet::{EtherTypes, EthernetPacket},
    ip::IpNextHeaderProtocols,
    ipv4::Ipv4Packet,
    ipv6::Ipv6Packet,
    tcp::TcpPacket,
    Packet,
};
use std::net::IpAddr;
use tracing::{debug, error};

pub struct CaptureConfig {
    pub interface: String,
    pub snaplen: i32,
    pub bpf_filter: String,
    pub promisc: bool,
    pub timeout_ms: i32,
}

#[derive(Debug, Clone)]
pub struct RawPacket {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub flags: u8,
    pub payload: Bytes,
    pub ts_us: i64,
}

impl RawPacket {
    pub fn src_str(&self) -> String {
        format!("{}:{}", self.src_ip, self.src_port)
    }
    pub fn dst_str(&self) -> String {
        format!("{}:{}", self.dst_ip, self.dst_port)
    }

    pub fn from_pcap_packet(pkt: &pcap::Packet<'_>) -> Self {
        let ts_us = pkt.header.ts.tv_sec as i64 * 1_000_000 + pkt.header.ts.tv_usec as i64;
        parse_ethernet(pkt.data, ts_us).unwrap_or(Self {
            src_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            dst_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            src_port: 0,
            dst_port: 0,
            seq: 0,
            flags: 0,
            payload: Bytes::new(),
            ts_us,
        })
    }
}

fn parse_ethernet(data: &[u8], ts_us: i64) -> Option<RawPacket> {
    let eth = EthernetPacket::new(data)?;
    match eth.get_ethertype() {
        EtherTypes::Ipv4 => parse_ipv4(eth.payload(), ts_us),
        EtherTypes::Ipv6 => parse_ipv6(eth.payload(), ts_us),
        _ => None,
    }
}

fn parse_ipv4(data: &[u8], ts_us: i64) -> Option<RawPacket> {
    let ip = Ipv4Packet::new(data)?;
    if ip.get_next_level_protocol() != IpNextHeaderProtocols::Tcp {
        return None;
    }
    let src_ip = IpAddr::V4(ip.get_source());
    let dst_ip = IpAddr::V4(ip.get_destination());
    parse_tcp(ip.payload(), src_ip, dst_ip, ts_us)
}

fn parse_ipv6(data: &[u8], ts_us: i64) -> Option<RawPacket> {
    let ip = Ipv6Packet::new(data)?;
    if ip.get_next_header() != IpNextHeaderProtocols::Tcp {
        return None;
    }
    let src_ip = IpAddr::V6(ip.get_source());
    let dst_ip = IpAddr::V6(ip.get_destination());
    parse_tcp(ip.payload(), src_ip, dst_ip, ts_us)
}

fn parse_tcp(data: &[u8], src_ip: IpAddr, dst_ip: IpAddr, ts_us: i64) -> Option<RawPacket> {
    let tcp = TcpPacket::new(data)?;
    let payload = Bytes::copy_from_slice(tcp.payload());
    if payload.is_empty() {
        return None;
    }
    Some(RawPacket {
        src_ip,
        dst_ip,
        src_port: tcp.get_source(),
        dst_port: tcp.get_destination(),
        seq: tcp.get_sequence(),
        flags: tcp.get_flags() as u8,
        payload,
        ts_us,
    })
}

pub fn run_capture(config: CaptureConfig, tx: Sender<RawPacket>) -> Result<()> {
    let mut cap = pcap::Capture::from_device(config.interface.as_str())?
        .promisc(config.promisc)
        .snaplen(config.snaplen)
        .timeout(config.timeout_ms)
        .open()?;

    cap.filter(&config.bpf_filter, true)?;

    debug!("capture active on {}", config.interface);

    loop {
        match cap.next_packet() {
            Ok(pkt) => {
                let raw = RawPacket::from_pcap_packet(&pkt);
                if !raw.payload.is_empty() {
                    if tx.send(raw).is_err() {
                        break;
                    }
                }
            }
            Err(pcap::Error::TimeoutExpired) => continue,
            Err(e) => {
                error!("capture error: {}", e);
                break;
            }
        }
    }

    Ok(())
}
