//! Minimal in-process PXE server (`WireBackend`) speaking ARP, DHCP, TFTP and
//! ICMP echo so UEFI / firmware PXE boot paths can be validated end-to-end without host networking.

use std::collections::VecDeque;

use crate::wire::WireBackend;

const ETH_TYPE_IPV4: u16 = 0x0800;
const ETH_TYPE_ARP: u16 = 0x0806;
const IP_PROTO_ICMP: u8 = 1;
const IP_PROTO_UDP: u8 = 17;
const DHCP_SERVER_PORT: u16 = 67;
const DHCP_CLIENT_PORT: u16 = 68;
const TFTP_PORT: u16 = 69;
const TFTP_TID: u16 = 40069;
const DHCP_MAGIC: [u8; 4] = [99, 130, 83, 99];

/// Configuration for [`PxeWire`].
#[derive(Debug, Clone)]
pub struct PxeConfig {
    pub server_mac: [u8; 6],
    pub server_ip: [u8; 4],
    pub client_ip: [u8; 4],
    pub netmask: [u8; 4],
    pub bootfile: String,
    pub payload: Vec<u8>,
}

impl PxeConfig {
    pub fn new(bootfile: impl Into<String>, payload: Vec<u8>) -> Self {
        Self {
            server_mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x02],
            server_ip: [10, 0, 2, 2],
            client_ip: [10, 0, 2, 15],
            netmask: [255, 255, 255, 0],
            bootfile: bootfile.into(),
            payload,
        }
    }
}

/// Active TFTP download session.
struct TftpSession {
    client_mac: [u8; 6],
    client_ip: [u8; 4],
    client_port: u16,
    blksize: usize,
    next_block: u64,
    total_blocks: u64,
}

/// Virtual Ethernet wire implementing an in-process ARP + DHCP + TFTP PXE server.
pub struct PxeWire {
    cfg: PxeConfig,
    link: bool,
    rx: VecDeque<Vec<u8>>,
    ip_id: u16,
    tftp: Option<TftpSession>,
    pub dhcp_offers: u64,
    pub dhcp_acks: u64,
    pub tftp_downloads_started: u64,
    pub tftp_downloads_completed: u64,
}

impl PxeWire {
    pub fn new(cfg: PxeConfig) -> Self {
        Self {
            cfg,
            link: true,
            rx: VecDeque::new(),
            ip_id: 1,
            tftp: None,
            dhcp_offers: 0,
            dhcp_acks: 0,
            tftp_downloads_started: 0,
            tftp_downloads_completed: 0,
        }
    }

    fn next_ip_id(&mut self) -> u16 {
        let id = self.ip_id;
        self.ip_id = self.ip_id.wrapping_add(1);
        id
    }

    fn push_ipv4_udp(
        &mut self,
        dst_mac: [u8; 6],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        udp_payload: &[u8],
    ) {
        let udp_len = (8 + udp_payload.len()) as u16;
        let ip_len = 20 + udp_len;
        let mut frame = Vec::with_capacity(14 + ip_len as usize);

        // Ethernet header
        frame.extend_from_slice(&dst_mac);
        frame.extend_from_slice(&self.cfg.server_mac);
        frame.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes());

        // IPv4 header
        let ip_start = frame.len();
        frame.push(0x45); // version 4, IHL 5
        frame.push(0x00); // DSCP/ECN
        frame.extend_from_slice(&ip_len.to_be_bytes());
        frame.extend_from_slice(&self.next_ip_id().to_be_bytes());
        frame.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
        frame.push(64); // TTL
        frame.push(IP_PROTO_UDP);
        frame.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
        frame.extend_from_slice(&self.cfg.server_ip);
        frame.extend_from_slice(&dst_ip);
        let ip_csum = ipv4_checksum(&frame[ip_start..ip_start + 20]);
        frame[ip_start + 10..ip_start + 12].copy_from_slice(&ip_csum.to_be_bytes());

        // UDP header (checksum 0 = optional in IPv4)
        frame.extend_from_slice(&src_port.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(&udp_len.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(udp_payload);

        if frame.len() < 60 {
            frame.resize(60, 0);
        }
        self.rx.push_back(frame);
    }

    fn handle_arp(&mut self, frame: &[u8]) {
        if frame.len() < 42 {
            return;
        }
        let arp = &frame[14..42];
        let oper = u16::from_be_bytes([arp[6], arp[7]]);
        if oper != 1 {
            return;
        }
        let target_ip: [u8; 4] = arp[24..28].try_into().unwrap();
        if target_ip != self.cfg.server_ip {
            return;
        }
        let sender_mac: [u8; 6] = arp[8..14].try_into().unwrap();
        let sender_ip: [u8; 4] = arp[14..18].try_into().unwrap();

        let mut reply = Vec::with_capacity(60);
        reply.extend_from_slice(&sender_mac);
        reply.extend_from_slice(&self.cfg.server_mac);
        reply.extend_from_slice(&ETH_TYPE_ARP.to_be_bytes());
        reply.extend_from_slice(&[0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x02]);
        reply.extend_from_slice(&self.cfg.server_mac);
        reply.extend_from_slice(&self.cfg.server_ip);
        reply.extend_from_slice(&sender_mac);
        reply.extend_from_slice(&sender_ip);
        reply.resize(60, 0);
        self.rx.push_back(reply);
    }

    /// Answers an ICMP echo request to the server address with the reply a
    /// host would send: same identifier, sequence and data. Requests with a
    /// bad checksum are dropped, as a host drops them.
    fn handle_icmp_echo(&mut self, src_mac: [u8; 6], ip: &[u8], ihl: usize) {
        let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
        if total < ihl + 8 || total > ip.len() || ip[16..20] != self.cfg.server_ip {
            return;
        }
        if ipv4_checksum(&ip[..ihl]) != 0 {
            return;
        }
        let icmp = &ip[ihl..total];
        if icmp[0] != 8 || icmp[1] != 0 || ipv4_checksum(icmp) != 0 {
            return;
        }
        let mut reply = Vec::with_capacity(14 + total);
        reply.extend_from_slice(&src_mac);
        reply.extend_from_slice(&self.cfg.server_mac);
        reply.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
        let ip_start = reply.len();
        reply.push(0x45);
        reply.push(0x00);
        reply.extend_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
        reply.extend_from_slice(&self.next_ip_id().to_be_bytes());
        reply.extend_from_slice(&0x4000u16.to_be_bytes());
        reply.push(64);
        reply.push(IP_PROTO_ICMP);
        reply.extend_from_slice(&0u16.to_be_bytes());
        reply.extend_from_slice(&self.cfg.server_ip);
        reply.extend_from_slice(&ip[12..16]);
        let ip_csum = ipv4_checksum(&reply[ip_start..ip_start + 20]);
        reply[ip_start + 10..ip_start + 12].copy_from_slice(&ip_csum.to_be_bytes());
        let icmp_start = reply.len();
        reply.extend_from_slice(icmp);
        reply[icmp_start] = 0;
        reply[icmp_start + 2..icmp_start + 4].copy_from_slice(&0u16.to_be_bytes());
        let icmp_csum = ipv4_checksum(&reply[icmp_start..]);
        reply[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_csum.to_be_bytes());
        if reply.len() < 60 {
            reply.resize(60, 0);
        }
        self.rx.push_back(reply);
    }

    fn handle_dhcp(&mut self, src_mac: [u8; 6], payload: &[u8]) {
        if payload.len() < 240 || payload[0] != 1 || payload[236..240] != DHCP_MAGIC {
            return;
        }
        let xid = &payload[4..8];
        let flags = u16::from_be_bytes([payload[10], payload[11]]);
        let chaddr = &payload[28..44];

        // Parse option 53 (DHCP Message Type)
        let mut msg_type = None;
        let mut i = 240;
        while i < payload.len() {
            let opt = payload[i];
            if opt == 255 {
                break;
            }
            if opt == 0 {
                i += 1;
                continue;
            }
            if i + 1 >= payload.len() {
                break;
            }
            let len = usize::from(payload[i + 1]);
            if i + 2 + len > payload.len() {
                break;
            }
            if opt == 53 && len == 1 {
                msg_type = Some(payload[i + 2]);
            }
            i += 2 + len;
        }

        let reply_type = match msg_type {
            Some(1) => {
                self.dhcp_offers += 1;
                eprintln!(
                    "[pxe] DHCP DISCOVER -> OFFER ({:?}, file={})",
                    self.cfg.client_ip, self.cfg.bootfile
                );
                2u8 // OFFER
            }
            Some(3) => {
                self.dhcp_acks += 1;
                eprintln!(
                    "[pxe] DHCP REQUEST -> ACK ({:?}, file={})",
                    self.cfg.client_ip, self.cfg.bootfile
                );
                5u8 // ACK
            }
            _ => return,
        };

        let mut resp = vec![0u8; 240];
        resp[0] = 2; // BOOTREPLY
        resp[1] = 1; // Ethernet
        resp[2] = 6; // MAC len
        resp[4..8].copy_from_slice(xid);
        resp[10..12].copy_from_slice(&flags.to_be_bytes());
        resp[16..20].copy_from_slice(&self.cfg.client_ip); // yiaddr
        resp[20..24].copy_from_slice(&self.cfg.server_ip); // siaddr (next-server / TFTP)
        resp[28..44].copy_from_slice(chaddr);
        // sname (offset 44..108)
        let sname = b"femu-pxe";
        resp[44..44 + sname.len()].copy_from_slice(sname);
        // file (offset 108..236)
        let bf = self.cfg.bootfile.as_bytes();
        let bf_len = bf.len().min(127);
        resp[108..108 + bf_len].copy_from_slice(&bf[..bf_len]);
        resp[236..240].copy_from_slice(&DHCP_MAGIC);

        // DHCP options
        resp.extend_from_slice(&[53, 1, reply_type]); // Message type
        resp.push(54);
        resp.push(4);
        resp.extend_from_slice(&self.cfg.server_ip); // Server identifier
        resp.extend_from_slice(&[51, 4, 0x00, 0x01, 0x51, 0x80]); // Lease time 86400s
        resp.push(1);
        resp.push(4);
        resp.extend_from_slice(&self.cfg.netmask); // Subnet mask
        resp.push(3);
        resp.push(4);
        resp.extend_from_slice(&self.cfg.server_ip); // Router
        let tftp_ip = format!(
            "{}.{}.{}.{}",
            self.cfg.server_ip[0],
            self.cfg.server_ip[1],
            self.cfg.server_ip[2],
            self.cfg.server_ip[3]
        );
        resp.push(66);
        resp.push(tftp_ip.len() as u8);
        resp.extend_from_slice(tftp_ip.as_bytes());
        if bf_len > 0 {
            resp.push(67);
            resp.push(bf_len as u8);
            resp.extend_from_slice(&bf[..bf_len]);
        }
        let vendor_class = b"PXEClient";
        resp.push(60);
        resp.push(vendor_class.len() as u8);
        resp.extend_from_slice(vendor_class);
        resp.push(255); // End

        let (dst_mac, dst_ip) = if flags & 0x8000 != 0 {
            ([0xff; 6], [255, 255, 255, 255])
        } else {
            (src_mac, self.cfg.client_ip)
        };
        self.push_ipv4_udp(dst_mac, dst_ip, DHCP_SERVER_PORT, DHCP_CLIENT_PORT, &resp);
    }

    fn send_tftp_block(&mut self, block: u64) {
        let Some(sess) = &self.tftp else { return };
        let blksize = sess.blksize;
        let client_mac = sess.client_mac;
        let client_ip = sess.client_ip;
        let client_port = sess.client_port;

        let offset = (block.saturating_sub(1) as usize).saturating_mul(blksize);
        let slice = if offset < self.cfg.payload.len() {
            let end = (offset + blksize).min(self.cfg.payload.len());
            &self.cfg.payload[offset..end]
        } else {
            &[]
        };

        let mut pkt = Vec::with_capacity(4 + slice.len());
        pkt.extend_from_slice(&3u16.to_be_bytes()); // DATA
        pkt.extend_from_slice(&((block & 0xffff) as u16).to_be_bytes());
        pkt.extend_from_slice(slice);
        self.push_ipv4_udp(client_mac, client_ip, TFTP_TID, client_port, &pkt);
    }

    fn handle_tftp(&mut self, src_mac: [u8; 6], src_ip: [u8; 4], src_port: u16, payload: &[u8]) {
        if payload.len() < 4 {
            return;
        }
        let opcode = u16::from_be_bytes([payload[0], payload[1]]);
        match opcode {
            // RRQ
            1 => {
                let parts: Vec<&[u8]> = payload[2..].split(|&b| b == 0).collect();
                let filename = parts
                    .first()
                    .and_then(|s| std::str::from_utf8(s).ok())
                    .unwrap_or("");
                let mut blksize = 512usize;
                let mut oack_opts: Vec<(String, String)> = Vec::new();
                // Parse RFC 2347 options starting after filename and mode
                let mut idx = 2;
                while idx + 1 < parts.len() {
                    let key = std::str::from_utf8(parts[idx])
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let val = std::str::from_utf8(parts[idx + 1]).unwrap_or("");
                    if key == "blksize"
                        && let Ok(n) = val.parse::<usize>()
                    {
                        blksize = n.clamp(8, 1468);
                        oack_opts.push(("blksize".into(), blksize.to_string()));
                    } else if key == "tsize" {
                        oack_opts.push(("tsize".into(), self.cfg.payload.len().to_string()));
                    }
                    idx += 2;
                }
                let total_blocks = (self.cfg.payload.len() / blksize) as u64 + 1;
                self.tftp_downloads_started += 1;
                eprintln!(
                    "[pxe] TFTP RRQ '{}' ({} bytes, blksize={}, blocks={})",
                    filename,
                    self.cfg.payload.len(),
                    blksize,
                    total_blocks
                );
                self.tftp = Some(TftpSession {
                    client_mac: src_mac,
                    client_ip: src_ip,
                    client_port: src_port,
                    blksize,
                    next_block: if !oack_opts.is_empty() { 0 } else { 1 },
                    total_blocks,
                });
                if !oack_opts.is_empty() {
                    let mut oack = Vec::new();
                    oack.extend_from_slice(&6u16.to_be_bytes()); // OACK
                    for (k, v) in oack_opts {
                        oack.extend_from_slice(k.as_bytes());
                        oack.push(0);
                        oack.extend_from_slice(v.as_bytes());
                        oack.push(0);
                    }
                    self.push_ipv4_udp(src_mac, src_ip, TFTP_TID, src_port, &oack);
                } else {
                    self.send_tftp_block(1);
                }
            }
            // ACK
            4 => {
                let ack_block = u16::from_be_bytes([payload[2], payload[3]]);
                let Some(sess) = self.tftp.as_mut() else {
                    return;
                };
                if ack_block != (sess.next_block & 0xffff) as u16 {
                    return;
                }
                if sess.next_block < sess.total_blocks {
                    sess.next_block += 1;
                    let next = sess.next_block;
                    self.send_tftp_block(next);
                } else {
                    let total_blocks = sess.total_blocks;
                    self.tftp_downloads_completed += 1;
                    eprintln!(
                        "[pxe] TFTP download complete ({} bytes, {} blocks)",
                        self.cfg.payload.len(),
                        total_blocks
                    );
                    self.tftp = None;
                }
            }
            _ => {}
        }
    }
}

impl WireBackend for PxeWire {
    fn link_up(&self) -> bool {
        self.link
    }

    fn on_tx(&mut self, frame: &[u8]) {
        if !self.link || frame.len() < 14 {
            return;
        }
        let eth_type = u16::from_be_bytes([frame[12], frame[13]]);
        match eth_type {
            ETH_TYPE_ARP => self.handle_arp(frame),
            ETH_TYPE_IPV4 => {
                if frame.len() < 34 {
                    return;
                }
                let src_mac: [u8; 6] = frame[6..12].try_into().unwrap();
                let ip = &frame[14..];
                if (ip[0] >> 4) != 4 {
                    return;
                }
                let frag = u16::from_be_bytes([ip[6], ip[7]]);
                if (frag & 0x3fff) != 0 {
                    return;
                }
                let ihl = usize::from(ip[0] & 0x0f) * 4;
                if ihl < 20 || ip.len() < ihl + 8 {
                    return;
                }
                if ip[9] == IP_PROTO_ICMP {
                    self.handle_icmp_echo(src_mac, ip, ihl);
                    return;
                }
                if ip[9] != IP_PROTO_UDP {
                    return;
                }
                let src_ip: [u8; 4] = ip[12..16].try_into().unwrap();
                let udp = &ip[ihl..];
                let src_port = u16::from_be_bytes([udp[0], udp[1]]);
                let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
                let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
                if udp_len < 8 || udp_len > udp.len() {
                    return;
                }
                let udp_payload = &udp[8..udp_len];
                if dst_port == DHCP_SERVER_PORT {
                    self.handle_dhcp(src_mac, udp_payload);
                } else if dst_port == TFTP_PORT || dst_port == TFTP_TID {
                    self.handle_tftp(src_mac, src_ip, src_port, udp_payload);
                }
            }
            _ => {}
        }
    }

    fn poll_rx(&mut self) -> Option<Vec<u8>> {
        self.rx.pop_front()
    }
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for &chunk in header.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(chunk));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn echo_request(dst_ip: [u8; 4], corrupt: bool) -> Vec<u8> {
        let mut icmp = vec![8u8, 0, 0, 0, 0x4a, 0x43, 0, 7];
        icmp.extend((0..56u8).collect::<Vec<_>>());
        let c = ipv4_checksum(&icmp);
        icmp[2..4].copy_from_slice(&c.to_be_bytes());
        if corrupt {
            icmp[10] ^= 0xff;
        }
        let mut ip = vec![
            0x45,
            0,
            0,
            0,
            0,
            1,
            0x40,
            0,
            64,
            IP_PROTO_ICMP,
            0,
            0,
            10,
            0,
            2,
            15,
        ];
        ip.extend_from_slice(&dst_ip);
        let len = (ip.len() + icmp.len()) as u16;
        ip[2..4].copy_from_slice(&len.to_be_bytes());
        let c = ipv4_checksum(&ip);
        ip[10..12].copy_from_slice(&c.to_be_bytes());
        let mut eth = vec![0x52, 0x54, 0, 0x12, 0x34, 0x56, 0x02, 0, 0, 0, 0, 2];
        eth.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
        eth.extend(ip);
        eth.extend(icmp);
        eth
    }

    #[test]
    fn pxe_wire_answers_icmp_echo_to_the_server_address() {
        let mut wire = PxeWire::new(PxeConfig::new("x", vec![]));
        let server_ip = wire.cfg.server_ip;
        wire.on_tx(&echo_request(server_ip, false));
        let reply = wire.poll_rx().expect("echo reply");
        assert_eq!(&reply[0..6], &[0x02, 0, 0, 0, 0, 2]);
        assert_eq!(&reply[6..12], &wire.cfg.server_mac);
        let ip = &reply[14..];
        assert_eq!(ip[9], IP_PROTO_ICMP);
        assert_eq!(&ip[12..16], &server_ip);
        assert_eq!(&ip[16..20], &[10, 0, 2, 15]);
        assert_eq!(ipv4_checksum(&ip[..20]), 0);
        let icmp = &ip[20..20 + 64];
        assert_eq!(icmp[0], 0, "echo reply");
        assert_eq!(&icmp[4..8], &[0x4a, 0x43, 0, 7], "identifier and sequence");
        assert_eq!(&icmp[8..12], &[0, 1, 2, 3], "data");
        assert_eq!(ipv4_checksum(icmp), 0);
    }

    #[test]
    fn pxe_wire_ignores_icmp_echo_for_other_hosts_and_bad_checksums() {
        let mut wire = PxeWire::new(PxeConfig::new("x", vec![]));
        wire.on_tx(&echo_request([10, 0, 2, 99], false));
        assert!(wire.poll_rx().is_none());
        let server_ip = wire.cfg.server_ip;
        wire.on_tx(&echo_request(server_ip, true));
        assert!(wire.poll_rx().is_none());
    }

    #[test]
    fn pxe_wire_handles_arp_dhcp_and_tftp_download() {
        let payload = vec![0x4d, 0x5a, 0x90, 0x00, 0xaa, 0xbb]; // minimal MZ header
        let mut wire = PxeWire::new(PxeConfig::new("bootx64.efi", payload.clone()));

        // 1. DHCP DISCOVER
        let mut discover = vec![0u8; 244];
        discover[0] = 1;
        discover[1] = 1;
        discover[2] = 6;
        discover[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        discover[236..240].copy_from_slice(&DHCP_MAGIC);
        discover[240..244].copy_from_slice(&[53, 1, 1, 255]);
        let mut eth = Vec::new();
        eth.extend_from_slice(&[0xff; 6]);
        eth.extend_from_slice(&[0x00, 0x16, 0x3e, 0x4d, 0x4a, 0x11]);
        eth.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
        let udp_len = (8 + discover.len()) as u16;
        let ip_len = 20 + udp_len;
        eth.extend_from_slice(&[0x45, 0x00]);
        eth.extend_from_slice(&ip_len.to_be_bytes());
        eth.extend_from_slice(&[
            0,
            1,
            0,
            0,
            64,
            IP_PROTO_UDP,
            0,
            0,
            0,
            0,
            0,
            0,
            255,
            255,
            255,
            255,
        ]);
        eth.extend_from_slice(&DHCP_CLIENT_PORT.to_be_bytes());
        eth.extend_from_slice(&DHCP_SERVER_PORT.to_be_bytes());
        eth.extend_from_slice(&udp_len.to_be_bytes());
        eth.extend_from_slice(&0u16.to_be_bytes());
        eth.extend_from_slice(&discover);
        wire.on_tx(&eth);
        assert_eq!(wire.dhcp_offers, 1);
        assert!(wire.poll_rx().is_some());

        // 2. TFTP RRQ -> DATA block 1 -> ACK block 1 -> complete
        let mut rrq = Vec::new();
        rrq.extend_from_slice(&1u16.to_be_bytes());
        rrq.extend_from_slice(b"bootx64.efi\0octet\0");
        let mut tftp_frame = Vec::new();
        tftp_frame.extend_from_slice(&wire.cfg.server_mac);
        tftp_frame.extend_from_slice(&[0x00, 0x16, 0x3e, 0x4d, 0x4a, 0x11]);
        tftp_frame.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
        let udp_len = (8 + rrq.len()) as u16;
        let ip_len = 20 + udp_len;
        tftp_frame.extend_from_slice(&[0x45, 0x00]);
        tftp_frame.extend_from_slice(&ip_len.to_be_bytes());
        tftp_frame.extend_from_slice(&[0, 2, 0, 0, 64, IP_PROTO_UDP, 0, 0]);
        tftp_frame.extend_from_slice(&wire.cfg.client_ip);
        tftp_frame.extend_from_slice(&wire.cfg.server_ip);
        tftp_frame.extend_from_slice(&50000u16.to_be_bytes());
        tftp_frame.extend_from_slice(&TFTP_PORT.to_be_bytes());
        tftp_frame.extend_from_slice(&udp_len.to_be_bytes());
        tftp_frame.extend_from_slice(&0u16.to_be_bytes());
        tftp_frame.extend_from_slice(&rrq);
        wire.on_tx(&tftp_frame);
        assert_eq!(wire.tftp_downloads_started, 1);
        let data_frame = wire.poll_rx().expect("DATA block 1");
        assert_eq!(&data_frame[42..46], &[0, 3, 0, 1]);
        assert_eq!(&data_frame[46..46 + payload.len()], payload.as_slice());

        // Send ACK for block 1
        let ack = [0, 4, 0, 1];
        let mut ack_frame = Vec::new();
        ack_frame.extend_from_slice(&wire.cfg.server_mac);
        ack_frame.extend_from_slice(&[0x00, 0x16, 0x3e, 0x4d, 0x4a, 0x11]);
        ack_frame.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
        let udp_len = (8 + ack.len()) as u16;
        let ip_len = 20 + udp_len;
        ack_frame.extend_from_slice(&[0x45, 0x00]);
        ack_frame.extend_from_slice(&ip_len.to_be_bytes());
        ack_frame.extend_from_slice(&[0, 3, 0, 0, 64, IP_PROTO_UDP, 0, 0]);
        ack_frame.extend_from_slice(&wire.cfg.client_ip);
        ack_frame.extend_from_slice(&wire.cfg.server_ip);
        ack_frame.extend_from_slice(&50000u16.to_be_bytes());
        ack_frame.extend_from_slice(&TFTP_TID.to_be_bytes());
        ack_frame.extend_from_slice(&udp_len.to_be_bytes());
        ack_frame.extend_from_slice(&0u16.to_be_bytes());
        ack_frame.extend_from_slice(&ack);
        wire.on_tx(&ack_frame);
        assert_eq!(wire.tftp_downloads_completed, 1);
    }

    #[test]
    fn pxe_wire_tftp_multiblock_with_blksize_and_tsize_oack() {
        let payload: Vec<u8> = (0u8..=255).cycle().take(1200).collect();
        let mut wire = PxeWire::new(PxeConfig::new("bootx64.efi", payload.clone()));

        let server_mac = wire.cfg.server_mac;
        let client_ip = wire.cfg.client_ip;
        let server_ip = wire.cfg.server_ip;
        let wrap_udp = |dst_port: u16, body: &[u8]| -> Vec<u8> {
            let mut frame = Vec::new();
            frame.extend_from_slice(&server_mac);
            frame.extend_from_slice(&[0x00, 0x16, 0x3e, 0x4d, 0x4a, 0x11]);
            frame.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
            let udp_len = (8 + body.len()) as u16;
            let ip_len = 20 + udp_len;
            frame.extend_from_slice(&[0x45, 0x00]);
            frame.extend_from_slice(&ip_len.to_be_bytes());
            frame.extend_from_slice(&[0, 4, 0, 0, 64, IP_PROTO_UDP, 0, 0]);
            frame.extend_from_slice(&client_ip);
            frame.extend_from_slice(&server_ip);
            frame.extend_from_slice(&50001u16.to_be_bytes());
            frame.extend_from_slice(&dst_port.to_be_bytes());
            frame.extend_from_slice(&udp_len.to_be_bytes());
            frame.extend_from_slice(&0u16.to_be_bytes());
            frame.extend_from_slice(body);
            frame
        };

        // RRQ with blksize=512 and tsize=0 -> expect OACK (opcode 6)
        let mut rrq = Vec::new();
        rrq.extend_from_slice(&1u16.to_be_bytes());
        rrq.extend_from_slice(b"bootx64.efi\0octet\0blksize\x00512\0tsize\x000\0");
        wire.on_tx(&wrap_udp(TFTP_PORT, &rrq));
        let oack = wire.poll_rx().expect("OACK");
        assert_eq!(&oack[42..44], &[0, 6]);
        let oack_body = String::from_utf8_lossy(&oack[44..]);
        assert!(oack_body.contains("blksize\x00512\0"));
        assert!(oack_body.contains("tsize\x001200\0"));

        // ACK(0) -> DATA(1) 512 bytes, ACK(1) -> DATA(2) 512 bytes, ACK(2) -> DATA(3) 176 bytes, ACK(3) -> done
        let mut received = Vec::new();
        for blk in 0u16..=3 {
            let ack = [0, 4, (blk >> 8) as u8, blk as u8];
            wire.on_tx(&wrap_udp(TFTP_TID, &ack));
            if blk < 3 {
                let data = wire.poll_rx().expect("DATA block");
                assert_eq!(&data[42..44], &[0, 3]);
                let got_blk = u16::from_be_bytes([data[44], data[45]]);
                assert_eq!(got_blk, blk + 1);
                received.extend_from_slice(&data[46..]);
            }
        }
        assert_eq!(received, payload);
        assert_eq!(wire.tftp_downloads_completed, 1);
    }
}
