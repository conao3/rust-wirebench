//! Zero-dependency Ethernet / ARP / IPv4 / TCP / UDP / ICMP parsing, ICMP PMTUD synthesis,
//! MAC translation helpers, and Wireshark-compatible PCAPng capture.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

pub const ETH_HDR_LEN: usize = 14;
pub const ETH_IP: u16 = 0x0800;
pub const ETH_ARP: u16 = 0x0806;
pub const ETH_IPV6: u16 = 0x86dd;

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

const MAX_PCAP_OPT_BYTES: usize = 4096;

/// Parsed IPv4 + L4 header summary for packet inspection callbacks (`on_packet`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ipv4Summary {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub protocol: u8,
    pub ttl: u8,
    pub total_len: u16,
    pub ihl_bytes: usize,
    pub dont_fragment: bool,
    /// IPv4 MF flag: more fragments of this datagram follow.
    pub more_fragments: bool,
    /// IPv4 fragment offset in 8-byte units (`0` for unfragmented datagrams and first fragments).
    pub fragment_offset: u16,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: Option<u8>,
}

impl Ipv4Summary {
    /// `true` for any fragment of a fragmented datagram (first, middle, or last).
    pub fn is_fragment(&self) -> bool {
        self.more_fragments || self.fragment_offset != 0
    }

    pub fn is_tcp(&self) -> bool {
        self.protocol == PROTO_TCP
    }

    pub fn is_udp(&self) -> bool {
        self.protocol == PROTO_UDP
    }

    pub fn is_icmp(&self) -> bool {
        self.protocol == PROTO_ICMP
    }

    pub fn is_tcp_syn(&self) -> bool {
        self.tcp_flags.is_some_and(|f| (f & TCP_SYN) != 0)
    }

    pub fn is_tcp_ack(&self) -> bool {
        self.tcp_flags.is_some_and(|f| (f & TCP_ACK) != 0)
    }

    pub fn is_tcp_fin(&self) -> bool {
        self.tcp_flags.is_some_and(|f| (f & TCP_FIN) != 0)
    }

    pub fn is_tcp_rst(&self) -> bool {
        self.tcp_flags.is_some_and(|f| (f & TCP_RST) != 0)
    }
}

/// Parsed IPv4-over-Ethernet ARP packet summary.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ArpSummary {
    pub opcode: u16,
    pub sender_mac: [u8; 6],
    pub sender_ip: Ipv4Addr,
    pub target_mac: [u8; 6],
    pub target_ip: Ipv4Addr,
}

/// Extract Ethernet header fields `(dst_mac, src_mac, ethertype)`.
pub fn parse_ethernet(frame: &[u8]) -> Option<([u8; 6], [u8; 6], u16)> {
    if frame.len() < ETH_HDR_LEN {
        return None;
    }
    let mut dst = [0u8; 6];
    let mut src = [0u8; 6];
    dst.copy_from_slice(&frame[0..6]);
    src.copy_from_slice(&frame[6..12]);
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    Some((dst, src, ethertype))
}

/// Parse IPv4 (and TCP/UDP ports + TCP flags) from an Ethernet frame.
pub fn parse_ipv4(frame: &[u8]) -> Option<Ipv4Summary> {
    let (_, _, ethertype) = parse_ethernet(frame)?;
    if ethertype != ETH_IP || frame.len() < ETH_HDR_LEN + 20 {
        return None;
    }
    let ip = &frame[ETH_HDR_LEN..];
    if (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl_bytes = ((ip[0] & 0x0f) as usize) * 4;
    if ihl_bytes < 20 || ip.len() < ihl_bytes {
        return None;
    }
    let total_len = u16::from_be_bytes([ip[2], ip[3]]);
    let total_len_usize = total_len as usize;
    if total_len_usize < ihl_bytes || ip.len() < total_len_usize {
        return None;
    }
    let flags_frag = u16::from_be_bytes([ip[6], ip[7]]);
    let dont_fragment = (flags_frag & 0x4000) != 0;
    let more_fragments = (flags_frag & 0x2000) != 0;
    let frag_offset = flags_frag & 0x1fff;
    let ttl = ip[8];
    let protocol = ip[9];
    let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
    let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);

    let l4 = &ip[ihl_bytes..total_len_usize];
    let (src_port, dst_port, tcp_flags) = if frag_offset != 0 {
        (None, None, None)
    } else {
        match protocol {
            PROTO_TCP if l4.len() >= 14 => (
                Some(u16::from_be_bytes([l4[0], l4[1]])),
                Some(u16::from_be_bytes([l4[2], l4[3]])),
                Some(l4[13]),
            ),
            PROTO_UDP if l4.len() >= 4 => (
                Some(u16::from_be_bytes([l4[0], l4[1]])),
                Some(u16::from_be_bytes([l4[2], l4[3]])),
                None,
            ),
            _ => (None, None, None),
        }
    };

    Some(Ipv4Summary {
        src_ip,
        dst_ip,
        protocol,
        ttl,
        total_len,
        ihl_bytes,
        dont_fragment,
        more_fragments,
        fragment_offset: frag_offset,
        src_port,
        dst_port,
        tcp_flags,
    })
}

/// Parse an ARP-over-Ethernet packet.
pub fn parse_arp(frame: &[u8]) -> Option<ArpSummary> {
    let (_, _, ethertype) = parse_ethernet(frame)?;
    if ethertype != ETH_ARP || frame.len() < ETH_HDR_LEN + 28 {
        return None;
    }
    let arp = &frame[ETH_HDR_LEN..];
    let htype = u16::from_be_bytes([arp[0], arp[1]]);
    let ptype = u16::from_be_bytes([arp[2], arp[3]]);
    if htype != 1 || ptype != ETH_IP || arp[4] != 6 || arp[5] != 4 {
        return None;
    }
    let opcode = u16::from_be_bytes([arp[6], arp[7]]);
    let mut sender_mac = [0u8; 6];
    let mut target_mac = [0u8; 6];
    sender_mac.copy_from_slice(&arp[8..14]);
    let sender_ip = Ipv4Addr::new(arp[14], arp[15], arp[16], arp[17]);
    target_mac.copy_from_slice(&arp[18..24]);
    let target_ip = Ipv4Addr::new(arp[24], arp[25], arp[26], arp[27]);
    Some(ArpSummary {
        opcode,
        sender_mac,
        sender_ip,
        target_mac,
        target_ip,
    })
}

/// Compute RFC 1071 16-bit Internet checksum.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    if let Some(&last) = remainder.first() {
        sum += (last as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub(crate) fn is_icmp_error_type(icmp_type: u8) -> bool {
    matches!(icmp_type, 3 | 4 | 5 | 11 | 12)
}

/// Synthesize an RFC 1191 ICMPv4 Type 3 Code 4 ("Fragmentation Needed and DF Set") frame
/// directed back to the sender of `orig_frame`, allowing real Linux Path MTU Discovery (PMTUD).
pub(crate) fn build_icmp_frag_needed(
    orig_frame: &[u8],
    responder_mac: [u8; 6],
    responder_ip: Ipv4Addr,
    next_hop_mtu: u16,
) -> Option<Vec<u8>> {
    let (orig_dst_mac, orig_src_mac, ethertype) = parse_ethernet(orig_frame)?;
    if ethertype != ETH_IP || orig_frame.len() < ETH_HDR_LEN + 20 {
        return None;
    }
    // RFC 1812: never generate ICMP errors for L2 broadcast or multicast frames.
    if (orig_dst_mac[0] & 1) != 0 || (orig_src_mac[0] & 1) != 0 {
        return None;
    }
    let orig_ip = &orig_frame[ETH_HDR_LEN..];
    if (orig_ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((orig_ip[0] & 0x0f) as usize) * 4;
    let total_len = u16::from_be_bytes([orig_ip[2], orig_ip[3]]) as usize;
    if ihl < 20 || total_len < ihl || orig_ip.len() < total_len {
        return None;
    }

    let orig_src_ip = Ipv4Addr::new(orig_ip[12], orig_ip[13], orig_ip[14], orig_ip[15]);
    let orig_dst_ip = Ipv4Addr::new(orig_ip[16], orig_ip[17], orig_ip[18], orig_ip[19]);
    if orig_dst_ip.is_broadcast()
        || orig_dst_ip.is_multicast()
        || orig_src_ip.is_broadcast()
        || orig_src_ip.is_multicast()
        || orig_src_ip.is_unspecified()
    {
        return None;
    }

    let orig_flags_frag = u16::from_be_bytes([orig_ip[6], orig_ip[7]]);
    if (orig_flags_frag & 0x1fff) != 0 {
        // RFC 1812: only fragment zero may elicit an ICMP error.
        return None;
    }

    if orig_ip[9] == PROTO_ICMP {
        let orig_l4 = &orig_ip[ihl..total_len];
        if orig_l4.is_empty() || is_icmp_error_type(orig_l4[0]) {
            return None;
        }
    }

    // Quote original IP header + up to 8 bytes of L4 payload bounded by IPv4 total_len (RFC 792)
    let quote_len = total_len.min(ihl + 8);
    let icmp_len = 8 + quote_len;
    let ip_total_len = (20 + icmp_len) as u16;

    let mut out = Vec::with_capacity(ETH_HDR_LEN + ip_total_len as usize);
    // Ethernet header
    out.extend_from_slice(&orig_src_mac);
    out.extend_from_slice(&responder_mac);
    out.extend_from_slice(&ETH_IP.to_be_bytes());

    // IPv4 header
    let ip_start = out.len();
    out.push(0x45); // v4, IHL=5
    out.push(0x00); // DSCP/ECN
    out.extend_from_slice(&ip_total_len.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // Identification
    out.extend_from_slice(&0u16.to_be_bytes()); // Flags/Frag
    out.push(64); // TTL
    out.push(PROTO_ICMP);
    out.extend_from_slice(&0u16.to_be_bytes()); // Checksum placeholder
    out.extend_from_slice(&responder_ip.octets());
    out.extend_from_slice(&orig_src_ip.octets()); // dst = original src

    let ip_cksum = internet_checksum(&out[ip_start..ip_start + 20]);
    out[ip_start + 10..ip_start + 12].copy_from_slice(&ip_cksum.to_be_bytes());

    // ICMP Type 3 (Destination Unreachable), Code 4 (Fragmentation Needed)
    let icmp_start = out.len();
    out.push(3);
    out.push(4);
    out.extend_from_slice(&0u16.to_be_bytes()); // Checksum placeholder
    out.extend_from_slice(&0u16.to_be_bytes()); // Unused
    out.extend_from_slice(&next_hop_mtu.to_be_bytes()); // Next-Hop MTU
    out.extend_from_slice(&orig_ip[..quote_len]);

    let icmp_cksum = internet_checksum(&out[icmp_start..]);
    out[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_cksum.to_be_bytes());
    Some(out)
}

/// Rewrite source/ARP sender MAC from `from_mac` to `to_mac` on TX frames if the guest's
/// `eth0` kept a snapshot MAC different from its logical node MAC.
pub(crate) fn rewrite_tx_mac(frame: &[u8], from_mac: [u8; 6], to_mac: [u8; 6]) -> Vec<u8> {
    let mut out = frame.to_vec();
    if from_mac == to_mac || out.len() < ETH_HDR_LEN {
        return out;
    }
    if out[6..12] == from_mac {
        out[6..12].copy_from_slice(&to_mac);
    }
    let ethertype = u16::from_be_bytes([out[12], out[13]]);
    if ethertype == ETH_ARP
        && out.len() >= ETH_HDR_LEN + 28
        && out[ETH_HDR_LEN + 8..ETH_HDR_LEN + 14] == from_mac
    {
        out[ETH_HDR_LEN + 8..ETH_HDR_LEN + 14].copy_from_slice(&to_mac);
    }
    out
}

/// Rewrite destination/ARP target MAC from `from_mac` to `to_mac` on RX frames when the guest's
/// `eth0` kept a snapshot MAC different from its logical node MAC.
pub(crate) fn rewrite_rx_mac(frame: &[u8], from_mac: [u8; 6], to_mac: [u8; 6]) -> Vec<u8> {
    let mut out = frame.to_vec();
    if from_mac == to_mac || out.len() < ETH_HDR_LEN {
        return out;
    }
    if out[0..6] == from_mac {
        out[0..6].copy_from_slice(&to_mac);
    }
    let ethertype = u16::from_be_bytes([out[12], out[13]]);
    if ethertype == ETH_ARP
        && out.len() >= ETH_HDR_LEN + 28
        && out[ETH_HDR_LEN + 18..ETH_HDR_LEN + 24] == from_mac
    {
        out[ETH_HDR_LEN + 18..ETH_HDR_LEN + 24].copy_from_slice(&to_mac);
    }
    out
}

pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn truncate_utf8(value: &str, max_bytes: usize) -> &str {
    &value[..value.floor_char_boundary(max_bytes)]
}

/// Zero-dependency Wireshark-compatible PCAPng writer (SHB + Ethernet IDB + EPB).
///
/// The first write or flush failure stops the capture; [`Self::flush`] keeps reporting it.
pub(crate) struct PcapNgWriter {
    file: BufWriter<File>,
    error: Option<std::io::Error>,
}

impl PcapNgWriter {
    pub fn new(file: File, iface_name: &str) -> std::io::Result<Self> {
        let mut file = BufWriter::new(file);

        // Section Header Block (SHB)
        let mut shb = Vec::with_capacity(28);
        shb.extend_from_slice(&0x0a0d_0d0au32.to_le_bytes());
        shb.extend_from_slice(&28u32.to_le_bytes());
        shb.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
        shb.extend_from_slice(&1u16.to_le_bytes());
        shb.extend_from_slice(&0u16.to_le_bytes());
        shb.extend_from_slice(&(-1i64).to_le_bytes());
        shb.extend_from_slice(&28u32.to_le_bytes());
        file.write_all(&shb)?;

        // Interface Description Block (IDB, LINKTYPE_ETHERNET = 1)
        let iface_name = truncate_utf8(iface_name, MAX_PCAP_OPT_BYTES);
        let name_bytes = iface_name.as_bytes();
        let name_pad = (4 - (name_bytes.len() % 4)) % 4;
        let opts_len = 4 + name_bytes.len() + name_pad + 4;
        let idb_len = (20 + opts_len) as u32;
        let mut idb = Vec::with_capacity(idb_len as usize);
        idb.extend_from_slice(&0x0000_0001u32.to_le_bytes());
        idb.extend_from_slice(&idb_len.to_le_bytes());
        idb.extend_from_slice(&1u16.to_le_bytes());
        idb.extend_from_slice(&0u16.to_le_bytes());
        idb.extend_from_slice(&65535u32.to_le_bytes());
        idb.extend_from_slice(&2u16.to_le_bytes());
        idb.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        idb.extend_from_slice(name_bytes);
        idb.resize(idb.len() + name_pad, 0);
        idb.extend_from_slice(&0u32.to_le_bytes());
        idb.extend_from_slice(&idb_len.to_le_bytes());
        file.write_all(&idb)?;
        file.flush()?;
        Ok(Self { file, error: None })
    }

    pub fn write_packet(&mut self, frame: &[u8], comment: &str) {
        if self.error.is_some() {
            return;
        }
        let now_us = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0);
        let ts_high = (now_us >> 32) as u32;
        let ts_low = (now_us & 0xffff_ffff) as u32;

        let cap_len = frame.len().min(65535);
        let frame_pad = (4 - (cap_len % 4)) % 4;

        let comment = truncate_utf8(comment, MAX_PCAP_OPT_BYTES);
        let comment_bytes = comment.as_bytes();
        let comment_pad = (4 - (comment_bytes.len() % 4)) % 4;
        let opts_len = if !comment_bytes.is_empty() {
            4 + comment_bytes.len() + comment_pad + 4
        } else {
            0
        };

        let epb_len = (32 + cap_len + frame_pad + opts_len) as u32;
        let mut epb = Vec::with_capacity(epb_len as usize);
        epb.extend_from_slice(&0x0000_0006u32.to_le_bytes());
        epb.extend_from_slice(&epb_len.to_le_bytes());
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&ts_high.to_le_bytes());
        epb.extend_from_slice(&ts_low.to_le_bytes());
        epb.extend_from_slice(&(cap_len as u32).to_le_bytes());
        epb.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        epb.extend_from_slice(&frame[..cap_len]);
        epb.resize(epb.len() + frame_pad, 0);

        if !comment_bytes.is_empty() {
            epb.extend_from_slice(&1u16.to_le_bytes());
            epb.extend_from_slice(&(comment_bytes.len() as u16).to_le_bytes());
            epb.extend_from_slice(comment_bytes);
            epb.resize(epb.len() + comment_pad, 0);
            epb.extend_from_slice(&0u32.to_le_bytes());
        }

        epb.extend_from_slice(&epb_len.to_le_bytes());
        if let Err(error) = self.file.write_all(&epb) {
            self.error = Some(error);
        }
    }

    pub fn flush(&mut self) -> std::io::Result<()> {
        if self.error.is_none()
            && let Err(error) = self.file.flush()
        {
            self.error = Some(error);
        }
        match &self.error {
            Some(error) => Err(std::io::Error::new(error.kind(), error.to_string())),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icmp_frag_needed_has_valid_checksums_and_mtu() {
        let mut orig = vec![0u8; ETH_HDR_LEN + 20 + 20];
        orig[0..6].copy_from_slice(&[0x52, 0x54, 0x00, 0x10, 0x00, 0x02]);
        orig[6..12].copy_from_slice(&[0x52, 0x54, 0x00, 0x10, 0x00, 0x01]);
        orig[12..14].copy_from_slice(&ETH_IP.to_be_bytes());
        orig[14] = 0x45;
        orig[16..18].copy_from_slice(&40u16.to_be_bytes());
        orig[20..22].copy_from_slice(&0x4000u16.to_be_bytes()); // DF=1
        orig[22] = 64;
        orig[23] = PROTO_TCP;
        orig[26..30].copy_from_slice(&[10, 0, 0, 1]);
        orig[30..34].copy_from_slice(&[10, 0, 0, 2]);

        let icmp = build_icmp_frag_needed(
            &orig,
            [0x52, 0x54, 0x00, 0x10, 0x00, 0x02],
            Ipv4Addr::new(10, 0, 0, 2),
            700,
        )
        .expect("build icmp frag needed");

        let parsed = parse_ipv4(&icmp).expect("parse ipv4");
        assert!(parsed.is_icmp());
        assert_eq!(parsed.src_ip, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(parsed.dst_ip, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(internet_checksum(&icmp[ETH_HDR_LEN..ETH_HDR_LEN + 20]), 0);
        assert_eq!(internet_checksum(&icmp[ETH_HDR_LEN + 20..]), 0);
        let icmp_hdr = &icmp[ETH_HDR_LEN + 20..];
        assert_eq!(icmp_hdr[0], 3);
        assert_eq!(icmp_hdr[1], 4);
        assert_eq!(u16::from_be_bytes([icmp_hdr[6], icmp_hdr[7]]), 700);

        // RFC 1812: never respond to an ICMP error with another ICMP error
        assert!(
            build_icmp_frag_needed(
                &icmp,
                [0x52, 0x54, 0x00, 0x10, 0x00, 0x01],
                Ipv4Addr::new(10, 0, 0, 1),
                600,
            )
            .is_none()
        );

        // RFC 1812: never respond to L2 broadcast or L3 multicast
        let mut l2_bcast = orig.clone();
        l2_bcast[0..6].fill(0xff);
        assert!(
            build_icmp_frag_needed(
                &l2_bcast,
                [0x52, 0x54, 0x00, 0x10, 0x00, 0x02],
                Ipv4Addr::new(10, 0, 0, 2),
                700,
            )
            .is_none()
        );
    }

    #[test]
    fn mac_rewrite_roundtrip_updates_eth_and_arp() {
        let base_mac = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];
        let node_mac = [0x52, 0x54, 0x00, 0x10, 0x00, 0x09];
        let mut arp = vec![0u8; ETH_HDR_LEN + 28];
        arp[0..6].copy_from_slice(&[0xff; 6]);
        arp[6..12].copy_from_slice(&base_mac);
        arp[12..14].copy_from_slice(&ETH_ARP.to_be_bytes());
        arp[14..16].copy_from_slice(&1u16.to_be_bytes());
        arp[16..18].copy_from_slice(&ETH_IP.to_be_bytes());
        arp[18] = 6;
        arp[19] = 4;
        arp[20..22].copy_from_slice(&1u16.to_be_bytes());
        arp[22..28].copy_from_slice(&base_mac);

        let tx = rewrite_tx_mac(&arp, base_mac, node_mac);
        assert_eq!(&tx[6..12], &node_mac);
        assert_eq!(parse_arp(&tx).unwrap().sender_mac, node_mac);
    }

    #[test]
    fn parse_ipv4_handles_l2_padding_ip_options_truncation_and_fragments() {
        // 1. 60-byte L2 padded frame holding a 24-byte IPv4 header (IHL=6) + 8-byte UDP datagram (total_len = 32)
        let mut frame = vec![0xffu8; 60];
        frame[0..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        frame[12..14].copy_from_slice(&ETH_IP.to_be_bytes());
        frame[14] = 0x46; // v4, IHL=6 (24 bytes)
        frame[15] = 0;
        frame[16..18].copy_from_slice(&32u16.to_be_bytes());
        frame[20..22].copy_from_slice(&0x4000u16.to_be_bytes());
        frame[22] = 64;
        frame[23] = PROTO_UDP;
        frame[26..30].copy_from_slice(&[192, 0, 2, 1]);
        frame[30..34].copy_from_slice(&[192, 0, 2, 2]);
        frame[34..38].fill(0x01); // NOP IP options
        // UDP header at offset 14 + 24 = 38
        frame[38..40].copy_from_slice(&1234u16.to_be_bytes());
        frame[40..42].copy_from_slice(&5678u16.to_be_bytes());
        frame[42..44].copy_from_slice(&8u16.to_be_bytes());
        frame[44..46].copy_from_slice(&0u16.to_be_bytes());

        let parsed = parse_ipv4(&frame).unwrap();
        assert_eq!(parsed.ihl_bytes, 24);
        assert_eq!(parsed.total_len, 32);
        assert_eq!(parsed.src_port, Some(1234));
        assert_eq!(parsed.dst_port, Some(5678));

        // 2. If total_len = 26 (only 2 bytes of L4 despite 60-byte L2 padding), L4 ports must NOT be read from L2 pad!
        let mut short_l4 = frame.clone();
        short_l4[16..18].copy_from_slice(&26u16.to_be_bytes());
        let parsed_short = parse_ipv4(&short_l4).unwrap();
        assert_eq!(parsed_short.src_port, None);
        assert_eq!(parsed_short.dst_port, None);

        // 3. Non-initial fragment (frag_offset = 1) suppresses L4 port extraction
        let mut non_init_frag = frame.clone();
        non_init_frag[20..22].copy_from_slice(&0x0001u16.to_be_bytes());
        let parsed_frag = parse_ipv4(&non_init_frag).unwrap();
        assert_eq!(parsed_frag.src_port, None);
        assert_eq!(parsed_frag.dst_port, None);
        assert_eq!(parsed_frag.fragment_offset, 1);
        assert!(!parsed_frag.more_fragments && parsed_frag.is_fragment());
        assert!(!parsed.is_fragment() && parsed.dont_fragment);

        // First fragment (MF=1, offset 0) keeps its L4 header and reports the MF flag
        let mut first_frag = frame.clone();
        first_frag[20..22].copy_from_slice(&0x2000u16.to_be_bytes());
        let parsed_first = parse_ipv4(&first_frag).unwrap();
        assert!(parsed_first.more_fragments && parsed_first.is_fragment());
        assert_eq!(parsed_first.fragment_offset, 0);
        assert_eq!(parsed_first.src_port, Some(1234));

        // 4. Truncated frame (ip.len() < total_len) is rejected
        let mut truncated = frame[..ETH_HDR_LEN + 30].to_vec();
        truncated[16..18].copy_from_slice(&32u16.to_be_bytes());
        assert!(parse_ipv4(&truncated).is_none());
    }

    #[test]
    fn deterministic_fuzz_parsers_never_panic_and_checksum_self_verifies() {
        let mut state = 0x5749_5245_4245_4e43u64;
        let mut next_u8 = || -> u8 {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
        };

        for step in 0..2048usize {
            let len = step % 200;
            let mut buf: Vec<u8> = (0..len).map(|_| next_u8()).collect();
            if step % 3 == 0 && buf.len() >= ETH_HDR_LEN {
                buf[12..14].copy_from_slice(&ETH_IP.to_be_bytes());
            } else if step % 5 == 0 && buf.len() >= ETH_HDR_LEN {
                buf[12..14].copy_from_slice(&ETH_ARP.to_be_bytes());
            }
            let _ = parse_ethernet(&buf);
            let _ = parse_ipv4(&buf);
            let _ = parse_arp(&buf);
            let _ =
                build_icmp_frag_needed(&buf, [2, 0, 0, 0, 0, 1], Ipv4Addr::new(10, 0, 0, 1), 576);
            let _ = rewrite_tx_mac(&buf, [2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
            let _ = rewrite_rx_mac(&buf, [2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 1]);

            if !buf.is_empty() && buf.len().is_multiple_of(2) {
                let ck = internet_checksum(&buf);
                let mut verified = buf;
                verified.extend_from_slice(&ck.to_be_bytes());
                assert_eq!(internet_checksum(&verified), 0);
            }
        }
    }

    #[test]
    fn pcapng_writer_preserves_block_framing_for_long_utf8_and_all_alignments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("framing.pcapng");
        let long_utf8 = "あ".repeat(2000); // 6000 UTF-8 bytes -> truncated safely on 3-byte boundary <= 4096
        let file = File::create(&path).unwrap();
        let mut writer = PcapNgWriter::new(file, &long_utf8).unwrap();

        for len in 14..=19usize {
            let pkt = vec![0x42u8; len];
            writer.write_packet(&pkt, &long_utf8);
        }
        writer.flush().unwrap();

        let bytes = std::fs::read(&path).unwrap();
        let mut pos = 0usize;
        let mut block_types = Vec::new();
        while pos < bytes.len() {
            assert!(pos + 12 <= bytes.len());
            let btype = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
            let blen = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap()) as usize;
            assert!(blen >= 12 && blen.is_multiple_of(4));
            assert!(pos + blen <= bytes.len());
            let trailer =
                u32::from_le_bytes(bytes[pos + blen - 4..pos + blen].try_into().unwrap()) as usize;
            assert_eq!(blen, trailer);
            block_types.push(btype);
            pos += blen;
        }
        assert_eq!(block_types, vec![0x0a0d_0d0a, 1, 6, 6, 6, 6, 6, 6]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pcapng_writer_keeps_reporting_the_first_write_error() {
        let full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
        // The header fits in the buffer but cannot reach the device.
        assert!(PcapNgWriter::new(full, "wirebench0").is_err());

        let dir = tempfile::tempdir().unwrap();
        let file = File::create(dir.path().join("ok.pcapng")).unwrap();
        let mut writer = PcapNgWriter::new(file, "wirebench0").unwrap();
        writer.flush().unwrap();
        writer.error = Some(std::io::Error::other("disk full"));
        writer.write_packet(&[0u8; 60], "ignored");
        let first = writer.flush().unwrap_err();
        assert_eq!(first.to_string(), "disk full");
        assert_eq!(writer.flush().unwrap_err().to_string(), "disk full");
    }

    mod properties {
        use super::*;
        use proptest::prelude::*;

        fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
            proptest::collection::vec(any::<u8>(), 0..max)
        }

        /// RFC 1071 by definition: the one's complement of the one's complement sum.
        fn reference_checksum(data: &[u8]) -> u16 {
            let mut sum = 0u64;
            for pair in data.chunks(2) {
                sum += (u64::from(pair[0]) << 8) | u64::from(*pair.get(1).unwrap_or(&0));
            }
            let folded = match sum % 0xffff {
                0 if sum != 0 => 0xffff,
                rest => rest,
            };
            !(folded as u16)
        }

        proptest! {
            #[test]
            fn parsers_and_builders_accept_arbitrary_bytes(
                mut frame in bytes(256),
                ethertype in prop_oneof![Just(None), Just(Some(ETH_IP)), Just(Some(ETH_ARP))],
                mtu in any::<u16>(),
            ) {
                if let Some(ethertype) = ethertype
                    && frame.len() >= ETH_HDR_LEN
                {
                    frame[12..14].copy_from_slice(&ethertype.to_be_bytes());
                }
                let mac_a = [2, 0, 0, 0, 0, 1];
                let mac_b = [2, 0, 0, 0, 0, 2];
                prop_assert_eq!(parse_ethernet(&frame).is_some(), frame.len() >= ETH_HDR_LEN);
                if let Some(ip) = parse_ipv4(&frame) {
                    prop_assert!(ip.ihl_bytes >= 20 && ip.ihl_bytes <= ip.total_len as usize);
                    prop_assert!(ETH_HDR_LEN + ip.total_len as usize <= frame.len());
                    prop_assert!(ip.fragment_offset < 0x2000);
                    if ip.fragment_offset != 0 {
                        prop_assert!(ip.src_port.is_none() && ip.tcp_flags.is_none());
                    }
                }
                let _ = parse_arp(&frame);
                prop_assert_eq!(rewrite_tx_mac(&frame, mac_a, mac_b).len(), frame.len());
                prop_assert_eq!(rewrite_rx_mac(&frame, mac_a, mac_b).len(), frame.len());
                prop_assert_eq!(rewrite_tx_mac(&frame, mac_a, mac_a), frame.clone());
                if let Some(icmp) =
                    build_icmp_frag_needed(&frame, mac_a, Ipv4Addr::new(10, 0, 0, 1), mtu)
                {
                    let reply = parse_ipv4(&icmp).expect("synthesized ICMP error parses");
                    prop_assert!(reply.is_icmp() && !reply.is_fragment());
                    prop_assert_eq!(reply.dst_ip, parse_ipv4(&frame).unwrap().src_ip);
                    prop_assert_eq!(internet_checksum(&icmp[ETH_HDR_LEN..ETH_HDR_LEN + 20]), 0);
                    prop_assert_eq!(internet_checksum(&icmp[ETH_HDR_LEN + 20..]), 0);
                    prop_assert_eq!(&icmp[ETH_HDR_LEN + 26..ETH_HDR_LEN + 28], &mtu.to_be_bytes());
                    prop_assert!(icmp.len() <= ETH_HDR_LEN + 576);
                }
            }

            #[test]
            fn checksum_matches_the_rfc_1071_definition(data in bytes(200)) {
                prop_assert_eq!(internet_checksum(&data), reference_checksum(&data));
            }

            #[test]
            fn data_followed_by_its_checksum_sums_to_zero(
                words in proptest::collection::vec(any::<u16>(), 0..100),
            ) {
                let mut data: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
                let checksum = internet_checksum(&data);
                data.extend_from_slice(&checksum.to_be_bytes());
                prop_assert_eq!(internet_checksum(&data), 0);
            }

            #[test]
            fn checksum_is_independent_of_16_bit_word_order(
                words in proptest::collection::vec(any::<u16>(), 0..64),
            ) {
                let forward: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
                let reverse: Vec<u8> = words.iter().rev().flat_map(|w| w.to_be_bytes()).collect();
                prop_assert_eq!(internet_checksum(&forward), internet_checksum(&reverse));
            }

            #[test]
            fn parse_ipv4_reads_back_every_generated_header_field(
                src in any::<u32>(),
                dst in any::<u32>(),
                ttl in any::<u8>(),
                udp in any::<bool>(),
                flags in 0u16..4,
                fragment_offset in 0u16..0x2000,
                option_words in 0usize..=10,
                ports in any::<(u16, u16)>(),
                payload in bytes(64),
                l2_padding in 0usize..32,
            ) {
                let ihl = 20 + option_words * 4;
                let mut l4 = Vec::new();
                l4.extend_from_slice(&ports.0.to_be_bytes());
                l4.extend_from_slice(&ports.1.to_be_bytes());
                l4.extend_from_slice(&[0; 9]);
                l4.push(TCP_SYN | TCP_ACK);
                l4.extend_from_slice(&payload);
                let total_len = (ihl + l4.len()) as u16;
                let flags_frag = ((flags & 0b11) << 13) | fragment_offset;

                let mut frame = vec![0u8; ETH_HDR_LEN];
                frame[12..14].copy_from_slice(&ETH_IP.to_be_bytes());
                frame.push(0x40 | (ihl / 4) as u8);
                frame.push(0);
                frame.extend_from_slice(&total_len.to_be_bytes());
                frame.extend_from_slice(&[0, 0]);
                frame.extend_from_slice(&flags_frag.to_be_bytes());
                frame.push(ttl);
                frame.push(if udp { PROTO_UDP } else { PROTO_TCP });
                frame.extend_from_slice(&[0, 0]);
                frame.extend_from_slice(&src.to_be_bytes());
                frame.extend_from_slice(&dst.to_be_bytes());
                frame.resize(ETH_HDR_LEN + ihl, 1);
                frame.extend_from_slice(&l4);
                frame.resize(frame.len() + l2_padding, 0xee);

                let parsed = parse_ipv4(&frame).expect("well-formed IPv4 frame parses");
                prop_assert_eq!(parsed.src_ip, Ipv4Addr::from(src));
                prop_assert_eq!(parsed.dst_ip, Ipv4Addr::from(dst));
                prop_assert_eq!((parsed.ttl, parsed.total_len, parsed.ihl_bytes), (ttl, total_len, ihl));
                prop_assert_eq!(parsed.dont_fragment, flags & 0b10 != 0);
                prop_assert_eq!(parsed.more_fragments, flags & 0b01 != 0);
                prop_assert_eq!(parsed.fragment_offset, fragment_offset);
                prop_assert_eq!(parsed.is_udp(), udp);
                if fragment_offset == 0 {
                    prop_assert_eq!((parsed.src_port, parsed.dst_port), (Some(ports.0), Some(ports.1)));
                    prop_assert_eq!(parsed.is_tcp_syn() && parsed.is_tcp_ack(), !udp);
                } else {
                    prop_assert_eq!((parsed.src_port, parsed.dst_port, parsed.tcp_flags), (None, None, None));
                }
                // Cutting the frame anywhere inside the datagram must reject it.
                let cut = ETH_HDR_LEN + (total_len as usize) - 1;
                prop_assert!(parse_ipv4(&frame[..cut]).is_none());
            }
        }
    }
}
