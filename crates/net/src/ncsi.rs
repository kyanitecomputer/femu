//! NC-SI (DSP0222) network controller side of the RMII Based Transport, as a [`WireBackend`].
//!
//! [`NcsiNic`] sits between a BMC's MAC and the LAN, like the sideband interface of a host NIC.
//! It answers the control packets (EtherType 0x88F8) a management controller sends, one package
//! with one or two channels, and once a channel is enabled and its MAC filter is set it bridges
//! pass-through frames between the BMC and the channel's own wire: a [`PxeWire`](crate::PxeWire)
//! gives the BMC a DHCP server, a [`QueueWire`](crate::QueueWire) lets a test play the LAN.
//!
//! What is modelled follows the specification:
//!
//! - the package states (selected after any command but Deselect Package) and the channel
//!   Initial State, which answers every channel command with "interface initialization
//!   required" until Clear Initial State (6.1.4, 6.1.6);
//! - the checks of 6.8.2.1 (header revision, channel ID, checksum) and the retry rule of 6.8.3.3:
//!   a command with the IID of the previous one gets the previous response again;
//! - MAC, broadcast, multicast and VLAN filtering of what the LAN sends the BMC (8.4.31-8.4.39)
//!   and the source address check of what the BMC sends the LAN (8.4.15);
//! - Link Status Change, Configuration Required and Host Driver Status AENs (8.5), sent only to
//!   an enabled channel of a selected package, with the MC ID of AEN Enable;
//! - the NC-SI and pass-through statistics counters.
//!
//! Not modelled: hardware arbitration, delayed responses, Set Link effects on the wire, flow
//! control frames, and the commands for Fibre Channel, InfiniBand, partitions and PCIe, which are
//! answered as unsupported.

use std::collections::VecDeque;

use crate::wire::WireBackend;

const ETH_TYPE_NCSI: u16 = 0x88f8;
const ETH_TYPE_VLAN: u16 = 0x8100;
const ETH_TYPE_IPV4: u16 = 0x0800;
const ETH_TYPE_IPV6: u16 = 0x86dd;
const ETH_TYPE_ARP: u16 = 0x0806;
const ETH_TYPE_LLDP: u16 = 0x88cc;
const ETH_HEADER: usize = 14;
/// Smallest frame without FCS (8.1.3).
const MIN_FRAME: usize = 60;
const BROADCAST: [u8; 6] = [0xff; 6];

const HEADER_REVISION: u8 = 1;
const HEADER: usize = 16;
const CHECKSUM: usize = 4;
const PACKAGE_CHANNEL: u8 = 0x1f;
const AEN_TYPE: u8 = 0xff;

/// Command types (Table 21).
mod cmd {
    pub const CLEAR_INITIAL_STATE: u8 = 0x00;
    pub const SELECT_PACKAGE: u8 = 0x01;
    pub const DESELECT_PACKAGE: u8 = 0x02;
    pub const ENABLE_CHANNEL: u8 = 0x03;
    pub const DISABLE_CHANNEL: u8 = 0x04;
    pub const RESET_CHANNEL: u8 = 0x05;
    pub const ENABLE_NETWORK_TX: u8 = 0x06;
    pub const DISABLE_NETWORK_TX: u8 = 0x07;
    pub const AEN_ENABLE: u8 = 0x08;
    pub const SET_LINK: u8 = 0x09;
    pub const GET_LINK_STATUS: u8 = 0x0a;
    pub const SET_VLAN_FILTER: u8 = 0x0b;
    pub const ENABLE_VLAN: u8 = 0x0c;
    pub const DISABLE_VLAN: u8 = 0x0d;
    pub const SET_MAC_ADDRESS: u8 = 0x0e;
    pub const ENABLE_BROADCAST_FILTER: u8 = 0x10;
    pub const DISABLE_BROADCAST_FILTER: u8 = 0x11;
    pub const ENABLE_MULTICAST_FILTER: u8 = 0x12;
    pub const DISABLE_MULTICAST_FILTER: u8 = 0x13;
    pub const SET_FLOW_CONTROL: u8 = 0x14;
    pub const GET_VERSION_ID: u8 = 0x15;
    pub const GET_CAPABILITIES: u8 = 0x16;
    pub const GET_PARAMETERS: u8 = 0x17;
    pub const GET_NCSI_STATISTICS: u8 = 0x19;
    pub const GET_PASSTHROUGH_STATISTICS: u8 = 0x1a;
    pub const GET_PACKAGE_STATUS: u8 = 0x1b;
    pub const OEM: u8 = 0x50;
}

/// Response codes (Table 15).
const CODE_COMPLETED: u16 = 0;
const CODE_FAILED: u16 = 1;
const CODE_UNSUPPORTED: u16 = 3;

/// Reason codes (Table 16 and the command-specific ones).
const REASON_NONE: u16 = 0;
const REASON_INIT_REQUIRED: u16 = 0x0001;
const REASON_INVALID_PARAMETER: u16 = 0x0002;
const REASON_INVALID_LENGTH: u16 = 0x0005;
const REASON_UNKNOWN_COMMAND: u16 = 0x7fff;
const REASON_SET_LINK_HOST_CONFLICT: u16 = 0x0901;
const REASON_VLAN_TAG_INVALID: u16 = 0x0b07;
const REASON_MAC_ZERO: u16 = 0x0e08;

/// AEN types (8.5).
const AEN_LINK_STATUS_CHANGE: u8 = 0x00;
const AEN_CONFIG_REQUIRED: u8 = 0x01;
const AEN_HOST_DRIVER: u8 = 0x02;

/// AEN Control bits (Table 42) this model implements.
const AEN_CTL_LINK: u32 = 1 << 0;
const AEN_CTL_CONFIG: u32 = 1 << 1;
const AEN_CTL_HOST: u32 = 1 << 2;

/// Broadcast packet filter bits (Table 73).
pub const BCAST_ARP: u32 = 1 << 0;
pub const BCAST_DHCP_CLIENT: u32 = 1 << 1;
pub const BCAST_DHCP_SERVER: u32 = 1 << 2;
pub const BCAST_NETBIOS: u32 = 1 << 3;

/// Multicast packet filter bits (Table 78).
pub const MCAST_IPV6_NA: u32 = 1 << 0;
pub const MCAST_IPV6_RA: u32 = 1 << 1;
pub const MCAST_DHCPV6_RELAY: u32 = 1 << 2;
pub const MCAST_DHCPV6_CLIENTS: u32 = 1 << 3;
pub const MCAST_IPV6_MLD: u32 = 1 << 4;
pub const MCAST_IPV6_NS: u32 = 1 << 5;
pub const MCAST_LLDP: u32 = 1 << 6;
pub const MCAST_MDNS_V4: u32 = 1 << 7;
pub const MCAST_MDNS_V6: u32 = 1 << 8;

/// Capabilities flags (Table 90).
const CAP_HOST_DRIVER_STATUS: u32 = 1 << 1;
const CAP_ALL_MULTICAST: u32 = 1 << 4;

/// Configuration of a [`NcsiNic`].
#[derive(Debug, Clone)]
pub struct NcsiConfig {
    /// Package ID of the controller (Table 2); the channels are 0 and 1.
    pub package: u8,
    /// Firmware name returned by Get Version ID, at most 12 bytes.
    pub firmware_name: String,
    /// Firmware version, four hexadecimal-encoded bytes.
    pub firmware_version: u32,
    /// PCI vendor, device, subsystem vendor and subsystem IDs of the host interface.
    pub pci_ids: [u16; 4],
    /// IANA enterprise number of the manufacturer.
    pub manufacturer_id: u32,
    /// Link speed in Mbit/s that an up link reports: 10, 100 or 1000, full duplex.
    pub link_mbps: u16,
    /// Number of unicast, multicast and mixed MAC filters per channel; at most 8 in all.
    pub unicast_filters: u8,
    pub multicast_filters: u8,
    pub mixed_filters: u8,
    /// Number of VLAN filters per channel, at most 15.
    pub vlan_filters: u8,
    /// Broadcast and multicast packet filters the channels offer (Tables 73 and 78).
    pub broadcast_caps: u32,
    pub multicast_caps: u32,
    /// AEN types the channels can send (Table 42).
    pub aen_caps: u32,
    /// Whether the host driver is running, as reported in Get Link Status.
    pub host_driver: bool,
}

impl Default for NcsiConfig {
    fn default() -> Self {
        Self {
            package: 0,
            firmware_name: "femu NC-SI".into(),
            firmware_version: 0x0001_0203,
            pci_ids: [0x8086, 0x1533, 0x8086, 0x0000],
            manufacturer_id: 343,
            link_mbps: 1000,
            unicast_filters: 1,
            multicast_filters: 1,
            mixed_filters: 2,
            vlan_filters: 2,
            broadcast_caps: BCAST_ARP | BCAST_DHCP_CLIENT | BCAST_DHCP_SERVER | BCAST_NETBIOS,
            multicast_caps: 0x1ff,
            aen_caps: AEN_CTL_LINK | AEN_CTL_CONFIG | AEN_CTL_HOST,
            host_driver: false,
        }
    }
}

impl NcsiConfig {
    fn mac_filters(&self) -> usize {
        usize::from(self.unicast_filters)
            + usize::from(self.multicast_filters)
            + usize::from(self.mixed_filters)
    }

    /// Whether filter `index` (0-based) can hold a unicast and a multicast address.
    fn filter_kinds(&self, index: usize) -> (bool, bool) {
        let unicast = usize::from(self.unicast_filters);
        let multicast = unicast + usize::from(self.multicast_filters);
        if index < unicast {
            (true, false)
        } else if index < multicast {
            (false, true)
        } else {
            (true, true)
        }
    }
}

/// Counters of the NC-SI control interface (Table 103).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NcsiStats {
    pub commands: u32,
    pub dropped: u32,
    pub unsupported: u32,
    pub checksum_errors: u32,
    pub rx_packets: u32,
    pub tx_packets: u32,
    pub aens: u32,
}

/// Counters of the pass-through traffic of one channel (Table 106).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PassthroughStats {
    pub tx_received: u64,
    pub tx_dropped: u32,
    pub tx_state_errors: u32,
    pub tx_undersized: u32,
    pub rx_received: u32,
    pub rx_dropped: u32,
    pub rx_state_errors: u32,
}

struct Channel {
    wire: Box<dyn WireBackend>,
    initial: bool,
    enabled: bool,
    network_tx: bool,
    /// The MAC address filters; `None` is a disabled filter.
    macs: Vec<Option<[u8; 6]>>,
    /// The broadcast filter settings, `None` when the filter is off and all broadcasts pass.
    broadcast: Option<u32>,
    multicast: Option<u32>,
    vlan_mode: Option<u8>,
    vlans: Vec<Option<u16>>,
    aen: u32,
    aen_mc_id: u8,
    link_settings: u32,
    flow_control: u8,
    /// The link state the management controller last learned of.
    link_reported: bool,
    host_reported: bool,
    stats: PassthroughStats,
}

impl Channel {
    fn new(wire: Box<dyn WireBackend>, cfg: &NcsiConfig) -> Self {
        let mut ch = Self {
            wire,
            initial: true,
            enabled: false,
            network_tx: false,
            macs: Vec::new(),
            broadcast: None,
            multicast: None,
            vlan_mode: None,
            vlans: Vec::new(),
            aen: 0,
            aen_mc_id: 0,
            link_settings: 0,
            flow_control: 0,
            link_reported: false,
            host_reported: cfg.host_driver,
            stats: PassthroughStats::default(),
        };
        ch.enter_initial_state(cfg);
        ch
    }

    /// The Initial State of 6.1.4: filters disabled, no AENs, nothing forwarded.
    fn enter_initial_state(&mut self, cfg: &NcsiConfig) {
        self.initial = true;
        self.enabled = false;
        self.network_tx = false;
        self.macs = vec![None; cfg.mac_filters()];
        self.broadcast = None;
        self.multicast = None;
        self.vlan_mode = None;
        self.vlans = vec![None; usize::from(cfg.vlan_filters)];
        self.aen = 0;
        self.aen_mc_id = 0;
        self.stats = PassthroughStats::default();
    }

    fn link_up(&self) -> bool {
        self.wire.link_up()
    }

    /// Whether `mac` is the address of an enabled unicast or mixed filter.
    fn has_unicast(&self, cfg: &NcsiConfig, mac: &[u8]) -> bool {
        self.macs
            .iter()
            .enumerate()
            .any(|(i, f)| f.as_ref().is_some_and(|f| f == mac) && cfg.filter_kinds(i).0)
    }

    fn has_multicast(&self, cfg: &NcsiConfig, mac: &[u8]) -> bool {
        self.macs
            .iter()
            .enumerate()
            .any(|(i, f)| f.as_ref().is_some_and(|f| f == mac) && cfg.filter_kinds(i).1)
    }

    /// Whether a frame from the LAN goes to the management controller (8.4.25-8.4.39).
    fn accepts(&self, cfg: &NcsiConfig, frame: &[u8]) -> bool {
        if frame.len() < ETH_HEADER {
            return false;
        }
        let mut ethertype = be16(frame, 12);
        let mut l3 = ETH_HEADER;
        if ethertype == ETH_TYPE_VLAN {
            if frame.len() < ETH_HEADER + 4 {
                return false;
            }
            let vid = be16(frame, 14) & 0x0fff;
            let ok = match self.vlan_mode {
                Some(1) | Some(2) => self.vlans.contains(&Some(vid)),
                Some(3) => true,
                _ => false,
            };
            if !ok {
                return false;
            }
            ethertype = be16(frame, 16);
            l3 += 4;
        } else if self.vlan_mode == Some(1) {
            return false;
        }
        let da = &frame[0..6];
        if da == BROADCAST {
            return self
                .broadcast
                .is_none_or(|mask| broadcast_kinds(frame, ethertype, l3) & mask != 0);
        }
        if da[0] & 1 != 0 {
            if self.has_multicast(cfg, da) {
                return true;
            }
            return self
                .multicast
                .is_none_or(|mask| multicast_kinds(frame, ethertype, l3) & mask != 0);
        }
        self.has_unicast(cfg, da)
    }

    fn link_status(&self, cfg: &NcsiConfig, host_driver: bool) -> [u32; 2] {
        let mut status = 0;
        if self.link_up() {
            // Table 51: speed and duplex 10BASE-T FD, 100BASE-TX FD or 1000BASE-T FD, auto
            // negotiation complete, and the same speed in the link partner's advertisement.
            let (code, partner) = match cfg.link_mbps {
                10 => (0x2, 1 << 14),
                100 => (0x5, 1 << 12),
                _ => (0x7, 1 << 9),
            };
            status = 1 | code << 1 | 1 << 5 | 1 << 6 | partner;
        }
        [status, u32::from(host_driver)]
    }
}

/// A queued frame for the BMC, and the state of the controller.
pub struct NcsiNic {
    cfg: NcsiConfig,
    channels: Vec<Channel>,
    selected: bool,
    out: VecDeque<Vec<u8>>,
    /// The last command answered, to answer a retry with the same response.
    last: Option<(u8, u8, u8, Vec<u8>)>,
    stats: NcsiStats,
    host_driver: bool,
}

impl NcsiNic {
    /// Creates a controller with one channel per wire, one or two of them.
    pub fn new(cfg: NcsiConfig, wires: Vec<Box<dyn WireBackend>>) -> Self {
        assert!(
            (1..=2).contains(&wires.len()),
            "an NC-SI model has one or two channels"
        );
        assert!(cfg.package < 8, "package IDs have three bits");
        assert!(cfg.mac_filters() <= 8 && cfg.mac_filters() >= 1);
        assert!(cfg.vlan_filters <= 15);
        let channels = wires.into_iter().map(|w| Channel::new(w, &cfg)).collect();
        let host_driver = cfg.host_driver;
        Self {
            cfg,
            channels,
            selected: false,
            out: VecDeque::new(),
            last: None,
            stats: NcsiStats::default(),
            host_driver,
        }
    }

    /// The NC-SI control counters.
    pub fn stats(&self) -> NcsiStats {
        self.stats
    }

    /// The pass-through counters of a channel.
    pub fn passthrough_stats(&self, channel: usize) -> PassthroughStats {
        self.channels[channel].stats
    }

    /// Whether the package is selected.
    pub fn selected(&self) -> bool {
        self.selected
    }

    /// Whether a channel is in the Initial State, enabled, and may transmit to the network.
    pub fn channel_state(&self, channel: usize) -> (bool, bool, bool) {
        let c = &self.channels[channel];
        (c.initial, c.enabled, c.network_tx)
    }

    /// The host NC driver starts or stops; enabled channels report it with an AEN (8.5.3).
    pub fn set_host_driver(&mut self, running: bool) {
        self.host_driver = running;
    }

    /// An asynchronous reset: every channel returns to the Initial State (6.1.8.1). A channel
    /// that had Configuration Required AENs enabled and is enabled sends one first (8.5.2).
    pub fn reset(&mut self) {
        for i in 0..self.channels.len() {
            if self.selected
                && self.channels[i].enabled
                && self.channels[i].aen & AEN_CTL_CONFIG != 0
            {
                self.send_aen(i, AEN_CONFIG_REQUIRED, &[]);
            }
            self.channels[i].enter_initial_state(&self.cfg);
        }
        self.last = None;
    }

    fn channel_id(&self, index: usize) -> u8 {
        self.cfg.package << 5 | index as u8
    }

    fn push(&mut self, packet: Vec<u8>) {
        let mut frame = Vec::with_capacity(ETH_HEADER + packet.len());
        frame.extend_from_slice(&BROADCAST);
        frame.extend_from_slice(&BROADCAST);
        frame.extend_from_slice(&ETH_TYPE_NCSI.to_be_bytes());
        frame.extend_from_slice(&packet);
        if frame.len() < MIN_FRAME {
            frame.resize(MIN_FRAME, 0);
        }
        self.out.push_back(frame);
    }

    fn send_aen(&mut self, index: usize, aen: u8, data: &[u8]) {
        let mc_id = self.channels[index].aen_mc_id;
        let mut payload = vec![0, 0, 0, aen];
        payload.extend_from_slice(data);
        let packet = packet(mc_id, 0, AEN_TYPE, self.channel_id(index), &payload);
        self.stats.aens += 1;
        self.push(packet);
    }

    /// Sends the AENs that changes since the last report call for.
    fn sync_links(&mut self) {
        if !self.selected {
            return;
        }
        for i in 0..self.channels.len() {
            let up = self.channels[i].link_up();
            let host = self.host_driver;
            let (enabled, aen) = (self.channels[i].enabled, self.channels[i].aen);
            if !enabled {
                continue;
            }
            if up != self.channels[i].link_reported {
                self.channels[i].link_reported = up;
                if aen & AEN_CTL_LINK != 0 {
                    let status = self.channels[i].link_status(&self.cfg, host);
                    let mut data = status[0].to_be_bytes().to_vec();
                    data.extend_from_slice(&0u32.to_be_bytes());
                    self.send_aen(i, AEN_LINK_STATUS_CHANGE, &data);
                }
            }
            if host != self.channels[i].host_reported {
                self.channels[i].host_reported = host;
                if aen & AEN_CTL_HOST != 0 {
                    self.send_aen(i, AEN_HOST_DRIVER, &u32::from(host).to_be_bytes());
                }
            }
        }
    }

    fn control(&mut self, frame: &[u8]) {
        let pkt = &frame[ETH_HEADER..];
        let Some(c) = Command::parse(pkt) else {
            self.stats.rx_packets += 1;
            self.stats.dropped += 1;
            return;
        };
        if c.package() != self.cfg.package {
            return;
        }
        self.stats.rx_packets += 1;
        if c.checksum_bad {
            self.stats.checksum_errors += 1;
            self.stats.dropped += 1;
            return;
        }
        let internal = c.channel & PACKAGE_CHANNEL;
        let is_package = internal == PACKAGE_CHANNEL;
        if !is_package && usize::from(internal) >= self.channels.len() {
            self.stats.dropped += 1;
            return;
        }
        if let Some((iid, chan, typ, reply)) = &self.last
            && (*iid, *chan, *typ) == (c.iid, c.channel, c.typ)
        {
            let reply = reply.clone();
            self.stats.commands += 1;
            self.out.push_back(reply);
            return;
        }
        // 6.1.14.4: every command but Deselect Package selects the package.
        if c.typ != cmd::DESELECT_PACKAGE {
            self.selected = true;
        }
        let reply = self.dispatch(&c, is_package, usize::from(internal));
        let Some((code, reason, data)) = reply else {
            self.stats.dropped += 1;
            return;
        };
        self.stats.commands += 1;
        if code == CODE_UNSUPPORTED {
            self.stats.unsupported += 1;
        }
        let mut payload = Vec::with_capacity(4 + data.len());
        payload.extend_from_slice(&code.to_be_bytes());
        payload.extend_from_slice(&reason.to_be_bytes());
        payload.extend_from_slice(&data);
        let packet = packet(c.mc_id, c.iid, c.typ | 0x80, c.channel, &payload);
        self.last = Some((c.iid, c.channel, c.typ, ethernet(&packet)));
        self.push(packet);
        if c.typ == cmd::DESELECT_PACKAGE {
            self.selected = false;
        }
    }

    /// Runs a command; `None` when the channel ID does not fit the command and it is dropped.
    fn dispatch(
        &mut self,
        c: &Command<'_>,
        is_package: bool,
        index: usize,
    ) -> Option<(u16, u16, Vec<u8>)> {
        let ok = |data: Vec<u8>| Some((CODE_COMPLETED, REASON_NONE, data));
        let fail = |reason: u16| Some((CODE_FAILED, reason, Vec::new()));
        if c.typ >= 0x80 {
            return Some((CODE_UNSUPPORTED, REASON_UNKNOWN_COMMAND, Vec::new()));
        }
        match c.typ {
            cmd::SELECT_PACKAGE
            | cmd::DESELECT_PACKAGE
            | cmd::SET_FLOW_CONTROL
            | cmd::GET_PACKAGE_STATUS
            | cmd::OEM => {
                if !is_package {
                    return None;
                }
                return Some(self.package_command(c));
            }
            cmd::AEN_ENABLE if is_package => return Some(self.package_command(c)),
            _ => {}
        }
        if is_package {
            return None;
        }
        if self.channels[index].initial && c.typ != cmd::CLEAR_INITIAL_STATE {
            return fail(REASON_INIT_REQUIRED);
        }
        let cfg = self.cfg.clone();
        let host = self.host_driver;
        let ch = &mut self.channels[index];
        let expect = |len| {
            if c.payload.len() == len {
                Ok(())
            } else {
                Err(())
            }
        };
        let bad_length = || Some((CODE_FAILED, REASON_INVALID_LENGTH, Vec::new()));
        match c.typ {
            cmd::CLEAR_INITIAL_STATE => {
                if expect(0).is_err() {
                    return bad_length();
                }
                ch.initial = false;
                self.last = None;
                ok(Vec::new())
            }
            cmd::ENABLE_CHANNEL => {
                if expect(0).is_err() {
                    return bad_length();
                }
                ch.enabled = true;
                ch.link_reported = ch.link_up();
                ch.host_reported = host;
                ok(Vec::new())
            }
            cmd::DISABLE_CHANNEL => {
                if expect(4).is_err() {
                    return bad_length();
                }
                ch.enabled = false;
                ok(Vec::new())
            }
            cmd::RESET_CHANNEL => {
                if expect(4).is_err() {
                    return bad_length();
                }
                ch.enter_initial_state(&cfg);
                ok(Vec::new())
            }
            cmd::ENABLE_NETWORK_TX | cmd::DISABLE_NETWORK_TX => {
                if expect(0).is_err() {
                    return bad_length();
                }
                ch.network_tx = c.typ == cmd::ENABLE_NETWORK_TX;
                ok(Vec::new())
            }
            cmd::AEN_ENABLE => {
                if expect(8).is_err() {
                    return bad_length();
                }
                let control = be32(c.payload, 4);
                if control & !cfg.aen_caps != 0 {
                    return fail(REASON_INVALID_PARAMETER);
                }
                ch.aen = control;
                ch.aen_mc_id = c.payload[3];
                ok(Vec::new())
            }
            cmd::SET_LINK => {
                if expect(8).is_err() {
                    return bad_length();
                }
                if host {
                    return fail(REASON_SET_LINK_HOST_CONFLICT);
                }
                ch.link_settings = be32(c.payload, 0);
                ok(Vec::new())
            }
            cmd::GET_LINK_STATUS => {
                if expect(0).is_err() {
                    return bad_length();
                }
                let [status, other] = ch.link_status(&cfg, host);
                ch.link_reported = ch.link_up();
                let mut data = status.to_be_bytes().to_vec();
                data.extend_from_slice(&other.to_be_bytes());
                data.extend_from_slice(&0u32.to_be_bytes());
                ok(data)
            }
            cmd::SET_VLAN_FILTER => {
                if expect(8).is_err() {
                    return bad_length();
                }
                let vid = be16(c.payload, 2) & 0x0fff;
                let index = usize::from(c.payload[6]);
                let enable = c.payload[7] & 1 != 0;
                if index == 0 || index > ch.vlans.len() {
                    return fail(REASON_INVALID_PARAMETER);
                }
                if vid == 0 {
                    return fail(REASON_VLAN_TAG_INVALID);
                }
                ch.vlans[index - 1] = enable.then_some(vid);
                ok(Vec::new())
            }
            cmd::ENABLE_VLAN => {
                if expect(4).is_err() {
                    return bad_length();
                }
                let mode = c.payload[3];
                if !(1..=3).contains(&mode) {
                    return fail(REASON_INVALID_PARAMETER);
                }
                ch.vlan_mode = Some(mode);
                ok(Vec::new())
            }
            cmd::DISABLE_VLAN => {
                if expect(0).is_err() {
                    return bad_length();
                }
                ch.vlan_mode = None;
                ok(Vec::new())
            }
            cmd::SET_MAC_ADDRESS => {
                if expect(8).is_err() {
                    return bad_length();
                }
                let mac: [u8; 6] = c.payload[0..6].try_into().ok()?;
                let number = usize::from(c.payload[6]);
                let kind = c.payload[7] >> 5;
                let enable = c.payload[7] & 1 != 0;
                if number == 0 || number > ch.macs.len() || kind > 1 {
                    return fail(REASON_INVALID_PARAMETER);
                }
                if !enable {
                    ch.macs[number - 1] = None;
                    return ok(Vec::new());
                }
                if mac == [0; 6] {
                    return fail(REASON_MAC_ZERO);
                }
                let (unicast, multicast) = cfg.filter_kinds(number - 1);
                if (kind == 0 && !unicast) || (kind == 1 && !multicast) || (mac[0] & 1 != kind) {
                    return fail(REASON_INVALID_PARAMETER);
                }
                ch.macs[number - 1] = Some(mac);
                ok(Vec::new())
            }
            cmd::ENABLE_BROADCAST_FILTER => {
                if expect(4).is_err() {
                    return bad_length();
                }
                let mask = be32(c.payload, 0);
                if mask & !cfg.broadcast_caps != 0 {
                    return fail(REASON_INVALID_PARAMETER);
                }
                ch.broadcast = Some(mask);
                ok(Vec::new())
            }
            cmd::DISABLE_BROADCAST_FILTER => {
                if expect(0).is_err() {
                    return bad_length();
                }
                ch.broadcast = None;
                ok(Vec::new())
            }
            cmd::ENABLE_MULTICAST_FILTER => {
                if expect(4).is_err() {
                    return bad_length();
                }
                let mask = be32(c.payload, 0);
                if mask & !cfg.multicast_caps != 0 {
                    return fail(REASON_INVALID_PARAMETER);
                }
                ch.multicast = Some(mask);
                ok(Vec::new())
            }
            cmd::DISABLE_MULTICAST_FILTER => {
                if expect(0).is_err() {
                    return bad_length();
                }
                ch.multicast = None;
                ok(Vec::new())
            }
            cmd::GET_VERSION_ID => {
                if expect(0).is_err() {
                    return bad_length();
                }
                ok(self.version_data())
            }
            cmd::GET_CAPABILITIES => {
                if expect(0).is_err() {
                    return bad_length();
                }
                ok(self.capabilities_data())
            }
            cmd::GET_PARAMETERS => {
                if expect(0).is_err() {
                    return bad_length();
                }
                ok(self.parameters_data(index))
            }
            cmd::GET_NCSI_STATISTICS => {
                if expect(0).is_err() {
                    return bad_length();
                }
                let s = self.stats;
                let mut data = Vec::new();
                for v in [
                    s.commands,
                    s.dropped,
                    s.unsupported,
                    s.checksum_errors,
                    s.rx_packets,
                    s.tx_packets,
                    s.aens,
                ] {
                    data.extend_from_slice(&v.to_be_bytes());
                }
                ok(data)
            }
            cmd::GET_PASSTHROUGH_STATISTICS => {
                if expect(0).is_err() {
                    return bad_length();
                }
                let s = ch.stats;
                let mut data = s.tx_received.to_be_bytes().to_vec();
                for v in [
                    s.tx_dropped,
                    s.tx_state_errors,
                    s.tx_undersized,
                    0,
                    s.rx_received,
                    s.rx_dropped,
                    s.rx_state_errors,
                    0,
                    0,
                ] {
                    data.extend_from_slice(&v.to_be_bytes());
                }
                ok(data)
            }
            _ => Some((CODE_UNSUPPORTED, REASON_UNKNOWN_COMMAND, Vec::new())),
        }
    }

    fn package_command(&mut self, c: &Command<'_>) -> (u16, u16, Vec<u8>) {
        let done = (CODE_COMPLETED, REASON_NONE, Vec::new());
        let bad_length = (CODE_FAILED, REASON_INVALID_LENGTH, Vec::new());
        match c.typ {
            cmd::SELECT_PACKAGE if c.payload.len() == 4 => done,
            cmd::DESELECT_PACKAGE if c.payload.is_empty() => done,
            cmd::SET_FLOW_CONTROL if c.payload.len() == 4 => {
                if c.payload[3] > 3 {
                    return (CODE_FAILED, REASON_INVALID_PARAMETER, Vec::new());
                }
                for ch in &mut self.channels {
                    ch.flow_control = c.payload[3];
                }
                done
            }
            cmd::GET_PACKAGE_STATUS if c.payload.is_empty() => {
                (CODE_COMPLETED, REASON_NONE, 0u32.to_be_bytes().to_vec())
            }
            cmd::AEN_ENABLE if c.payload.len() == 8 => {
                let control = be32(c.payload, 4);
                if control & !self.cfg.aen_caps != 0 {
                    return (CODE_FAILED, REASON_INVALID_PARAMETER, Vec::new());
                }
                done
            }
            cmd::OEM if c.payload.len() >= 4 => {
                // 8.4.119: an unknown enterprise number is "unknown command type".
                let mut data = Vec::new();
                data.extend_from_slice(&c.payload[0..4]);
                (CODE_UNSUPPORTED, REASON_UNKNOWN_COMMAND, data)
            }
            cmd::OEM => (CODE_UNSUPPORTED, REASON_UNKNOWN_COMMAND, Vec::new()),
            _ => bad_length,
        }
    }

    fn version_data(&self) -> Vec<u8> {
        let mut data = vec![0xf1, 0xf2, 0xf0, 0x00, 0, 0, 0, 0];
        let mut name = [0u8; 12];
        let bytes = self.cfg.firmware_name.as_bytes();
        let n = bytes.len().min(name.len());
        name[..n].copy_from_slice(&bytes[..n]);
        data.extend_from_slice(&name);
        data.extend_from_slice(&self.cfg.firmware_version.to_be_bytes());
        for id in [
            self.cfg.pci_ids[1],
            self.cfg.pci_ids[0],
            self.cfg.pci_ids[3],
            self.cfg.pci_ids[2],
        ] {
            data.extend_from_slice(&id.to_be_bytes());
        }
        data.extend_from_slice(&self.cfg.manufacturer_id.to_be_bytes());
        data
    }

    fn capabilities_data(&self) -> Vec<u8> {
        let c = &self.cfg;
        let flags = CAP_HOST_DRIVER_STATUS | CAP_ALL_MULTICAST;
        let mut data = Vec::new();
        for v in [
            flags,
            c.broadcast_caps,
            c.multicast_caps,
            0x4000,
            c.aen_caps,
        ] {
            data.extend_from_slice(&v.to_be_bytes());
        }
        data.extend_from_slice(&[
            c.vlan_filters,
            c.mixed_filters,
            c.multicast_filters,
            c.unicast_filters,
            0,
            0,
            0x07,
            self.channels.len() as u8,
        ]);
        data
    }

    fn parameters_data(&self, index: usize) -> Vec<u8> {
        let ch = &self.channels[index];
        let mut mac_flags = 0u8;
        for (i, m) in ch.macs.iter().enumerate() {
            if m.is_some() {
                mac_flags |= 1 << i;
            }
        }
        let mut vlan_flags = 0u16;
        for (i, v) in ch.vlans.iter().enumerate() {
            if v.is_some() {
                vlan_flags |= 1 << i;
            }
        }
        let config = u32::from(ch.broadcast.is_some())
            | u32::from(ch.enabled) << 1
            | u32::from(ch.network_tx) << 2
            | u32::from(ch.multicast.is_some()) << 3;
        let mut data = vec![
            ch.macs.len() as u8,
            0,
            0,
            mac_flags,
            ch.vlans.len() as u8,
            0,
        ];
        data.extend_from_slice(&vlan_flags.to_be_bytes());
        data.extend_from_slice(&ch.link_settings.to_be_bytes());
        data.extend_from_slice(&ch.broadcast.unwrap_or(0).to_be_bytes());
        data.extend_from_slice(&config.to_be_bytes());
        data.extend_from_slice(&[ch.vlan_mode.unwrap_or(0), ch.flow_control, 0, 0]);
        data.extend_from_slice(&ch.aen.to_be_bytes());
        for m in &ch.macs {
            data.extend_from_slice(&m.unwrap_or([0; 6]));
        }
        for v in &ch.vlans {
            data.extend_from_slice(&v.unwrap_or(0).to_be_bytes());
        }
        data
    }

    /// A pass-through frame from the BMC: it goes to the network of the channel whose enabled
    /// unicast filter holds its source address (8.4.15).
    fn pass_tx(&mut self, frame: &[u8]) {
        let src = &frame[6..12];
        let cfg = self.cfg.clone();
        let sending = |c: &Channel| c.enabled && c.network_tx;
        let target = self
            .channels
            .iter()
            .position(|c| sending(c) && c.has_unicast(&cfg, src))
            .or_else(|| self.channels.iter().position(sending))
            .unwrap_or(0);
        let ch = &mut self.channels[target];
        ch.stats.tx_received += 1;
        if !sending(ch) {
            ch.stats.tx_state_errors += 1;
            ch.stats.tx_dropped += 1;
        } else if !ch.has_unicast(&cfg, src) {
            ch.stats.tx_dropped += 1;
        } else if frame.len() < MIN_FRAME {
            ch.stats.tx_undersized += 1;
            ch.stats.tx_dropped += 1;
        } else {
            ch.wire.on_tx(frame);
        }
    }
}

impl WireBackend for NcsiNic {
    /// The sideband interface is always there; the link that comes and goes is the channels'.
    fn link_up(&self) -> bool {
        true
    }

    fn on_tx(&mut self, frame: &[u8]) {
        if frame.len() < ETH_HEADER {
            return;
        }
        if be16(frame, 12) == ETH_TYPE_NCSI {
            self.control(frame);
        } else {
            self.pass_tx(frame);
        }
    }

    fn poll_rx(&mut self) -> Option<Vec<u8>> {
        self.sync_links();
        if let Some(frame) = self.out.pop_front() {
            self.stats.tx_packets += 1;
            return Some(frame);
        }
        let cfg = self.cfg.clone();
        for ch in &mut self.channels {
            while let Some(frame) = ch.wire.poll_rx() {
                ch.stats.rx_received += 1;
                if !(self.selected && ch.enabled) {
                    ch.stats.rx_state_errors += 1;
                    ch.stats.rx_dropped += 1;
                } else if ch.accepts(&cfg, &frame) {
                    return Some(frame);
                } else {
                    ch.stats.rx_dropped += 1;
                }
            }
        }
        None
    }
}

/// A parsed control packet command.
struct Command<'a> {
    mc_id: u8,
    iid: u8,
    typ: u8,
    channel: u8,
    payload: &'a [u8],
    checksum_bad: bool,
}

impl<'a> Command<'a> {
    fn parse(pkt: &'a [u8]) -> Option<Self> {
        if pkt.len() < HEADER + CHECKSUM || pkt[1] != HEADER_REVISION {
            return None;
        }
        let len = usize::from(be16(pkt, 6) & 0x0fff);
        let padded = len.next_multiple_of(4);
        if pkt.len() < HEADER + padded + CHECKSUM {
            return None;
        }
        let want = be32(pkt, HEADER + padded);
        let checksum_bad = want != 0 && checksum(&pkt[..HEADER + padded]) != want;
        Some(Self {
            mc_id: pkt[0],
            iid: pkt[3],
            typ: pkt[4],
            channel: pkt[5],
            payload: &pkt[HEADER..HEADER + len],
            checksum_bad,
        })
    }

    fn package(&self) -> u8 {
        self.channel >> 5
    }
}

/// Builds a control packet with header, payload, padding and checksum (8.2).
fn packet(mc_id: u8, iid: u8, typ: u8, channel: u8, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; HEADER];
    p[0] = mc_id;
    p[1] = HEADER_REVISION;
    p[3] = iid;
    p[4] = typ;
    p[5] = channel;
    p[6..8].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    p.extend_from_slice(payload);
    p.resize(HEADER + payload.len().next_multiple_of(4), 0);
    let sum = checksum(&p);
    p.extend_from_slice(&sum.to_be_bytes());
    p
}

/// The checksum compensation of 8.2.2.3: the two's complement of the sum of 16-bit words.
fn checksum(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    for w in data.chunks(2) {
        sum = sum.wrapping_add(u32::from(w[0]) << 8 | u32::from(*w.get(1).unwrap_or(&0)));
    }
    sum.wrapping_neg()
}

fn ethernet(packet: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&BROADCAST);
    frame.extend_from_slice(&BROADCAST);
    frame.extend_from_slice(&ETH_TYPE_NCSI.to_be_bytes());
    frame.extend_from_slice(packet);
    if frame.len() < MIN_FRAME {
        frame.resize(MIN_FRAME, 0);
    }
    frame
}

fn be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// The UDP destination port of an IPv4 or IPv6 packet at `l3`, if it is UDP.
fn udp_dst_port(frame: &[u8], ethertype: u16, l3: usize) -> Option<u16> {
    match ethertype {
        ETH_TYPE_IPV4 => {
            let ip = frame.get(l3..)?;
            let ihl = usize::from(ip.first()? & 0x0f) * 4;
            (*ip.get(9)? == 17 && ip.len() >= ihl + 4).then(|| be16(ip, ihl + 2))
        }
        ETH_TYPE_IPV6 => {
            let ip = frame.get(l3..)?;
            (ip.len() >= 44 && ip[6] == 17).then(|| be16(ip, 42))
        }
        _ => None,
    }
}

/// The ICMPv6 message type, if the packet at `l3` is IPv6 carrying ICMPv6.
fn icmpv6_type(frame: &[u8], ethertype: u16, l3: usize) -> Option<u8> {
    if ethertype != ETH_TYPE_IPV6 {
        return None;
    }
    let ip = frame.get(l3..)?;
    (ip.len() >= 41 && ip[6] == 58).then(|| ip[40])
}

/// Which broadcast filters of Table 73 a broadcast frame matches.
fn broadcast_kinds(frame: &[u8], ethertype: u16, l3: usize) -> u32 {
    if ethertype == ETH_TYPE_ARP {
        return BCAST_ARP;
    }
    match udp_dst_port(frame, ethertype, l3) {
        Some(68) => BCAST_DHCP_CLIENT,
        Some(67) => BCAST_DHCP_SERVER,
        Some(137 | 138) => BCAST_NETBIOS,
        _ => 0,
    }
}

/// Which multicast filters of Table 78 a multicast frame matches.
fn multicast_kinds(frame: &[u8], ethertype: u16, l3: usize) -> u32 {
    let da = &frame[0..6];
    let icmp = icmpv6_type(frame, ethertype, l3);
    let port = udp_dst_port(frame, ethertype, l3);
    let mut kinds = 0;
    if da == [0x33, 0x33, 0, 0, 0, 1] {
        match icmp {
            Some(136) => kinds |= MCAST_IPV6_NA,
            Some(134) => kinds |= MCAST_IPV6_RA,
            Some(130..=132) => kinds |= MCAST_IPV6_MLD,
            _ => {}
        }
    }
    if da[0..2] == [0x33, 0x33] && da[2] == 0xff && icmp == Some(135) {
        kinds |= MCAST_IPV6_NS;
    }
    if (da == [0x33, 0x33, 0, 1, 0, 2] || da == [0x33, 0x33, 0, 1, 0, 3]) && port == Some(547) {
        kinds |= MCAST_DHCPV6_RELAY;
    }
    if da == [0x33, 0x33, 0, 1, 0, 2] && port == Some(546) {
        kinds |= MCAST_DHCPV6_CLIENTS;
    }
    if ethertype == ETH_TYPE_LLDP
        && [
            [1, 0x80, 0xc2, 0, 0, 0],
            [1, 0x80, 0xc2, 0, 0, 3],
            [1, 0x80, 0xc2, 0, 0, 0x0e],
        ]
        .iter()
        .any(|d| d == da)
    {
        kinds |= MCAST_LLDP;
    }
    if da == [1, 0, 0x5e, 0, 0, 0xfb] && port == Some(5353) {
        kinds |= MCAST_MDNS_V4;
    }
    if da == [0x33, 0x33, 0, 0, 0, 0xfb] && port == Some(5353) {
        kinds |= MCAST_MDNS_V6;
    }
    kinds
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::QueueWire;

    const MC_MAC: [u8; 6] = [0xd8, 0x5e, 0xd3, 0x12, 0x3f, 0x14];

    /// A parsed response or AEN.
    #[derive(Debug)]
    struct Reply {
        iid: u8,
        typ: u8,
        channel: u8,
        mc_id: u8,
        code: u16,
        reason: u16,
        data: Vec<u8>,
    }

    fn rig(channels: usize) -> (NcsiNic, Vec<QueueWire>) {
        let lans: Vec<QueueWire> = (0..channels).map(|_| QueueWire::new()).collect();
        let wires = lans
            .iter()
            .map(|l| Box::new(l.clone()) as Box<dyn WireBackend>)
            .collect();
        (NcsiNic::new(NcsiConfig::default(), wires), lans)
    }

    fn frame_of(p: &[u8]) -> Vec<u8> {
        ethernet(p)
    }

    fn command(iid: u8, typ: u8, channel: u8, payload: &[u8]) -> Vec<u8> {
        frame_of(&packet(0, iid, typ, channel, payload))
    }

    /// Parses an NC-SI frame from the controller, checking what 8.1 and 8.2 require of it.
    fn parse(frame: &[u8]) -> Reply {
        assert!(frame.len() >= MIN_FRAME);
        assert_eq!(
            &frame[0..12],
            &[0xff; 12],
            "broadcast destination and source"
        );
        assert_eq!(be16(frame, 12), ETH_TYPE_NCSI);
        let p = &frame[ETH_HEADER..];
        assert_eq!(p[1], HEADER_REVISION);
        let len = usize::from(be16(p, 6) & 0x0fff);
        let padded = len.next_multiple_of(4);
        let want = be32(p, HEADER + padded);
        assert_eq!(
            checksum(&p[..HEADER + padded]),
            want,
            "checksum of {p:02x?}"
        );
        let body = &p[HEADER..HEADER + len];
        if p[4] == AEN_TYPE {
            return Reply {
                iid: p[3],
                typ: body[3],
                channel: p[5],
                mc_id: p[0],
                code: 0,
                reason: 0,
                data: body[4..].to_vec(),
            };
        }
        Reply {
            iid: p[3],
            typ: p[4],
            channel: p[5],
            mc_id: p[0],
            code: be16(body, 0),
            reason: be16(body, 2),
            data: body[4..].to_vec(),
        }
    }

    /// Sends a command and returns its response.
    fn send(nic: &mut NcsiNic, iid: u8, typ: u8, channel: u8, payload: &[u8]) -> Reply {
        nic.on_tx(&command(iid, typ, channel, payload));
        let frame = nic.poll_rx().expect("a response");
        let r = parse(&frame);
        assert_eq!((r.iid, r.typ, r.channel), (iid, typ | 0x80, channel));
        r
    }

    fn ok(r: &Reply) {
        assert_eq!((r.code, r.reason), (CODE_COMPLETED, REASON_NONE), "{r:?}");
    }

    const PKG: u8 = 0x1f;

    /// Brings channel 0 up the way a management controller does: probe, then configure.
    fn start(nic: &mut NcsiNic, bcast: u32) {
        ok(&send(nic, 1, cmd::SELECT_PACKAGE, PKG, &[0, 0, 0, 1]));
        ok(&send(nic, 2, cmd::CLEAR_INITIAL_STATE, 0, &[]));
        let mut sma = MC_MAC.to_vec();
        sma.extend_from_slice(&[1, 1]);
        ok(&send(nic, 3, cmd::SET_MAC_ADDRESS, 0, &sma));
        ok(&send(
            nic,
            4,
            cmd::ENABLE_BROADCAST_FILTER,
            0,
            &bcast.to_be_bytes(),
        ));
        ok(&send(nic, 5, cmd::ENABLE_NETWORK_TX, 0, &[]));
        ok(&send(nic, 6, cmd::ENABLE_CHANNEL, 0, &[]));
    }

    fn eth(da: [u8; 6], sa: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&da);
        f.extend_from_slice(&sa);
        f.extend_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(payload);
        f.resize(f.len().max(MIN_FRAME), 0);
        f
    }

    fn udp4(da: [u8; 6], dst_port: u16) -> Vec<u8> {
        let mut ip = vec![
            0x45, 0, 0, 40, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 2, 2, 255, 255, 255, 255,
        ];
        ip.extend_from_slice(&[0, 67, (dst_port >> 8) as u8, dst_port as u8, 0, 20, 0, 0]);
        eth(da, [0x52, 0x54, 0, 0x12, 0x34, 2], ETH_TYPE_IPV4, &ip)
    }

    #[test]
    fn packets_match_vectors_computed_separately() {
        // DSP0222 Tables 10 and 26; checksums computed with a script, not with this file.
        let sp = [
            0x00, 0x01, 0x00, 0x02, 0x01, 0x1f, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
            0xff, 0xff, 0xfe, 0xd9,
        ];
        assert_eq!(packet(0, 2, 0x01, 0x1f, &[0, 0, 0, 1]), sp);
        let cis = [
            0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff,
            0xff, 0xfe,
        ];
        assert_eq!(packet(0, 1, 0x00, 0x00, &[]), cis);

        let (mut nic, _) = rig(1);
        nic.on_tx(&frame_of(&sp));
        let r = parse(&nic.poll_rx().unwrap());
        assert_eq!(
            (r.iid, r.typ, r.channel, r.code, r.reason),
            (2, 0x81, 0x1f, 0, 0)
        );
        let want = [
            0x00, 0x01, 0x00, 0x02, 0x81, 0x1f, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0xff, 0xff, 0x7e, 0xda,
        ];
        nic.on_tx(&frame_of(&sp));
        assert_eq!(&nic.poll_rx().unwrap()[ETH_HEADER..ETH_HEADER + 24], want);
    }

    #[test]
    fn channel_commands_need_clear_initial_state_first() {
        let (mut nic, _) = rig(1);
        // Select Package works in the Initial State; every channel command does not.
        ok(&send(&mut nic, 1, cmd::SELECT_PACKAGE, PKG, &[0, 0, 0, 1]));
        for (iid, typ) in [
            (2, cmd::GET_LINK_STATUS),
            (3, cmd::GET_VERSION_ID),
            (4, cmd::ENABLE_CHANNEL),
        ] {
            let r = send(&mut nic, iid, typ, 0, &[]);
            assert_eq!(
                (r.code, r.reason),
                (CODE_FAILED, REASON_INIT_REQUIRED),
                "type {typ:#x}"
            );
        }
        assert_eq!(nic.channel_state(0), (true, false, false));
        ok(&send(&mut nic, 5, cmd::CLEAR_INITIAL_STATE, 0, &[]));
        ok(&send(&mut nic, 6, cmd::ENABLE_CHANNEL, 0, &[]));
        assert_eq!(nic.channel_state(0), (false, true, false));
    }

    #[test]
    fn package_is_selected_by_any_command_but_deselect() {
        let (mut nic, _) = rig(1);
        assert!(!nic.selected());
        ok(&send(&mut nic, 1, cmd::CLEAR_INITIAL_STATE, 0, &[]));
        assert!(nic.selected(), "6.1.14.4: any command selects");
        ok(&send(&mut nic, 2, cmd::DESELECT_PACKAGE, PKG, &[]));
        assert!(!nic.selected(), "deselected after its response");
        ok(&send(&mut nic, 3, cmd::GET_LINK_STATUS, 0, &[]));
        assert!(nic.selected());
        let r = send(&mut nic, 4, cmd::DESELECT_PACKAGE, PKG, &[]);
        ok(&r);
    }

    #[test]
    fn probe_sequence_reports_identity_and_capabilities() {
        let (mut nic, lans) = rig(2);
        lans[0].set_link_up(true);
        lans[1].set_link_up(false);
        ok(&send(&mut nic, 1, cmd::SELECT_PACKAGE, PKG, &[0, 0, 0, 1]));
        for ch in 0..2u8 {
            ok(&send(&mut nic, 10 + ch, cmd::CLEAR_INITIAL_STATE, ch, &[]));
        }
        let v = send(&mut nic, 20, cmd::GET_VERSION_ID, 0, &[]);
        ok(&v);
        assert_eq!(v.data.len(), 36);
        assert_eq!(
            &v.data[0..4],
            &[0xf1, 0xf2, 0xf0, 0x00],
            "NC-SI 1.2.0 (8.4.44.1)"
        );
        assert_eq!(&v.data[8..18], b"femu NC-SI");
        assert_eq!(&v.data[20..24], &0x0001_0203u32.to_be_bytes());
        assert_eq!(
            &v.data[24..28],
            &[0x15, 0x33, 0x80, 0x86],
            "device ID, vendor ID"
        );
        assert_eq!(&v.data[32..36], &343u32.to_be_bytes());

        let c = send(&mut nic, 21, cmd::GET_CAPABILITIES, 1, &[]);
        ok(&c);
        assert_eq!(c.data.len(), 28);
        assert_eq!(be32(&c.data, 0), CAP_HOST_DRIVER_STATUS | CAP_ALL_MULTICAST);
        assert_eq!(be32(&c.data, 4), 0xf);
        assert_eq!(
            &c.data[20..24],
            &[2, 2, 1, 1],
            "VLAN, mixed, multicast, unicast filters"
        );
        assert_eq!(c.data[27], 2, "channel count");

        let up = send(&mut nic, 22, cmd::GET_LINK_STATUS, 0, &[]);
        ok(&up);
        assert_eq!(
            be32(&up.data, 0),
            1 | 0x7 << 1 | 1 << 5 | 1 << 6 | 1 << 9,
            "1000BASE-T FD, autonegotiated"
        );
        let down = send(&mut nic, 23, cmd::GET_LINK_STATUS, 1, &[]);
        assert_eq!(be32(&down.data, 0), 0);
        ok(&send(&mut nic, 24, cmd::DESELECT_PACKAGE, PKG, &[]));
    }

    #[test]
    fn link_speeds_are_reported() {
        for (mbps, code) in [(10u16, 0x2u32), (100, 0x5), (1000, 0x7)] {
            let lan = QueueWire::new();
            let cfg = NcsiConfig {
                link_mbps: mbps,
                ..NcsiConfig::default()
            };
            let mut nic = NcsiNic::new(cfg, vec![Box::new(lan)]);
            ok(&send(&mut nic, 1, cmd::CLEAR_INITIAL_STATE, 0, &[]));
            let r = send(&mut nic, 2, cmd::GET_LINK_STATUS, 0, &[]);
            assert_eq!(be32(&r.data, 0) >> 1 & 0xf, code, "{mbps} Mbit/s");
        }
    }

    #[test]
    fn set_mac_address_checks_its_parameters() {
        let (mut nic, _) = rig(1);
        ok(&send(&mut nic, 1, cmd::CLEAR_INITIAL_STATE, 0, &[]));
        let sma = |mac: [u8; 6], number: u8, at_e: u8| {
            let mut p = mac.to_vec();
            p.extend_from_slice(&[number, at_e]);
            p
        };
        let multicast = [0x01, 0x00, 0x5e, 0, 0, 0xfb];
        let tests: [(&str, Vec<u8>, u16, u16); 8] = [
            (
                "unicast into filter 1",
                sma(MC_MAC, 1, 1),
                CODE_COMPLETED,
                REASON_NONE,
            ),
            (
                "filter 0",
                sma(MC_MAC, 0, 1),
                CODE_FAILED,
                REASON_INVALID_PARAMETER,
            ),
            (
                "filter 5 of 4",
                sma(MC_MAC, 5, 1),
                CODE_FAILED,
                REASON_INVALID_PARAMETER,
            ),
            (
                "zero address",
                sma([0; 6], 1, 1),
                CODE_FAILED,
                REASON_MAC_ZERO,
            ),
            (
                "multicast into the unicast filter",
                sma(multicast, 1, 1 | 1 << 5),
                CODE_FAILED,
                REASON_INVALID_PARAMETER,
            ),
            (
                "unicast into the multicast filter",
                sma(MC_MAC, 2, 1),
                CODE_FAILED,
                REASON_INVALID_PARAMETER,
            ),
            (
                "multicast into the multicast filter",
                sma(multicast, 2, 1 | 1 << 5),
                CODE_COMPLETED,
                REASON_NONE,
            ),
            (
                "unicast into a mixed filter",
                sma([2, 0, 0, 0, 0, 9], 3, 1),
                CODE_COMPLETED,
                REASON_NONE,
            ),
        ];
        for (i, (name, payload, code, reason)) in tests.iter().enumerate() {
            let r = send(&mut nic, 10 + i as u8, cmd::SET_MAC_ADDRESS, 0, payload);
            assert_eq!((r.code, r.reason), (*code, *reason), "{name}");
        }
        let p = send(&mut nic, 30, cmd::GET_PARAMETERS, 0, &[]);
        ok(&p);
        assert_eq!(p.data[0], 4, "MAC count");
        assert_eq!(p.data[3], 0b0111, "filters 1, 2 and 3 enabled");
        assert_eq!(&p.data[28..34], &MC_MAC);
        assert_eq!(&p.data[34..40], &multicast);
        // Disabling a filter forgets its address (8.4.31).
        let mut off = MC_MAC.to_vec();
        off.extend_from_slice(&[1, 0]);
        ok(&send(&mut nic, 31, cmd::SET_MAC_ADDRESS, 0, &off));
        let p = send(&mut nic, 32, cmd::GET_PARAMETERS, 0, &[]);
        assert_eq!(p.data[3], 0b0110);
        assert_eq!(&p.data[28..34], &[0; 6]);
    }

    #[test]
    fn parameters_follow_the_configuration() {
        let (mut nic, _) = rig(1);
        start(&mut nic, BCAST_ARP | BCAST_DHCP_CLIENT);
        ok(&send(
            &mut nic,
            20,
            cmd::ENABLE_MULTICAST_FILTER,
            0,
            &MCAST_LLDP.to_be_bytes(),
        ));
        ok(&send(
            &mut nic,
            21,
            cmd::AEN_ENABLE,
            0,
            &[0, 0, 0, 7, 0, 0, 0, 5],
        ));
        let p = send(&mut nic, 22, cmd::GET_PARAMETERS, 0, &[]);
        ok(&p);
        assert_eq!(be32(&p.data, 12), BCAST_ARP | BCAST_DHCP_CLIENT);
        assert_eq!(
            be32(&p.data, 16),
            0b1111,
            "broadcast filter, enabled, network TX, multicast filter"
        );
        assert_eq!(be32(&p.data, 24), 5, "AEN control");
        let aen = send(
            &mut nic,
            23,
            cmd::AEN_ENABLE,
            0,
            &[0, 0, 0, 0, 0, 0, 0x10, 0],
        );
        assert_eq!(
            (aen.code, aen.reason),
            (CODE_FAILED, REASON_INVALID_PARAMETER),
            "unsupported AEN type"
        );
        let bf = send(
            &mut nic,
            24,
            cmd::ENABLE_BROADCAST_FILTER,
            0,
            &0x10u32.to_be_bytes(),
        );
        assert_eq!(
            (bf.code, bf.reason),
            (CODE_FAILED, REASON_INVALID_PARAMETER)
        );
        ok(&send(&mut nic, 25, cmd::DISABLE_BROADCAST_FILTER, 0, &[]));
        ok(&send(&mut nic, 26, cmd::DISABLE_MULTICAST_FILTER, 0, &[]));
        let p = send(&mut nic, 27, cmd::GET_PARAMETERS, 0, &[]);
        assert_eq!(be32(&p.data, 16), 0b0110);
    }

    #[test]
    fn bad_commands_are_dropped_or_refused() {
        let (mut nic, _) = rig(1);
        ok(&send(&mut nic, 1, cmd::CLEAR_INITIAL_STATE, 0, &[]));
        let before = nic.stats();

        // Dropped without an answer (6.8.2.1).
        let mut wrong_checksum = command(2, cmd::GET_LINK_STATUS, 0, &[]);
        wrong_checksum[ETH_HEADER + 19] ^= 1;
        let mut wrong_revision = command(3, cmd::GET_LINK_STATUS, 0, &[]);
        wrong_revision[ETH_HEADER + 1] = 2;
        for f in [
            wrong_checksum,
            wrong_revision,
            command(4, cmd::GET_LINK_STATUS, 2, &[]),
            command(5, cmd::GET_LINK_STATUS, PKG, &[]),
            command(6, cmd::SELECT_PACKAGE, 0, &[0, 0, 0, 0]),
        ] {
            nic.on_tx(&f);
            assert!(nic.poll_rx().is_none(), "answered {f:02x?}");
        }
        let after = nic.stats();
        assert_eq!(after.dropped - before.dropped, 5);
        assert_eq!(after.checksum_errors - before.checksum_errors, 1);

        // Another package's commands are not this controller's business at all.
        nic.on_tx(&command(7, cmd::GET_LINK_STATUS, 1 << 5, &[]));
        assert!(nic.poll_rx().is_none());
        assert_eq!(nic.stats().rx_packets, after.rx_packets);

        // A zero checksum means none was computed (8.2.2.3).
        let mut unchecked = command(8, cmd::GET_LINK_STATUS, 0, &[]);
        unchecked[ETH_HEADER + 16..ETH_HEADER + 20].fill(0);
        nic.on_tx(&unchecked);
        ok(&parse(&nic.poll_rx().unwrap()));

        // Refused with a response.
        let r = send(&mut nic, 9, cmd::GET_LINK_STATUS, 0, &[1, 2, 3, 4]);
        assert_eq!((r.code, r.reason), (CODE_FAILED, REASON_INVALID_LENGTH));
        let r = send(&mut nic, 10, 0x2f, 0, &[]);
        assert_eq!(
            (r.code, r.reason),
            (CODE_UNSUPPORTED, REASON_UNKNOWN_COMMAND)
        );
        let r = send(&mut nic, 11, cmd::OEM, PKG, &[0, 0, 0x12, 0x34, 9]);
        assert_eq!(
            (r.code, r.reason),
            (CODE_UNSUPPORTED, REASON_UNKNOWN_COMMAND)
        );
        assert_eq!(
            &r.data,
            &[0, 0, 0x12, 0x34],
            "the manufacturer ID is echoed (8.4.119)"
        );
        assert_eq!(nic.stats().unsupported, 2);
    }

    #[test]
    fn a_retried_command_gets_the_same_response_without_running_again() {
        let (mut nic, _) = rig(1);
        ok(&send(&mut nic, 1, cmd::CLEAR_INITIAL_STATE, 0, &[]));
        let mut sma = MC_MAC.to_vec();
        sma.extend_from_slice(&[1, 1]);
        let f = command(9, cmd::SET_MAC_ADDRESS, 0, &sma);
        nic.on_tx(&f);
        let first = nic.poll_rx().unwrap();
        nic.channels[0].macs[0] = None;
        nic.on_tx(&f);
        assert_eq!(nic.poll_rx().unwrap(), first, "6.8.3.3");
        assert_eq!(
            nic.channels[0].macs[0], None,
            "the command did not run again"
        );
        // A different IID is a new command.
        let r = send(&mut nic, 10, cmd::SET_MAC_ADDRESS, 0, &sma);
        ok(&r);
        assert_eq!(nic.channels[0].macs[0], Some(MC_MAC));
    }

    #[test]
    fn pass_through_needs_an_enabled_channel_and_a_matching_source() {
        let (mut nic, lans) = rig(1);
        let lan = &lans[0];
        let arp = eth(BROADCAST, MC_MAC, ETH_TYPE_ARP, &[0; 28]);

        // Before anything is configured nothing crosses in either direction.
        nic.on_tx(&arp);
        assert_eq!(lan.tx_count(), 0);
        lan.push_rx(arp.clone());
        assert!(nic.poll_rx().is_none());
        assert_eq!(
            nic.passthrough_stats(0).rx_state_errors,
            1,
            "a frame for a channel that is not enabled is counted and dropped"
        );

        start(&mut nic, BCAST_ARP);
        nic.on_tx(&arp);
        assert_eq!(
            lan.pop_tx().unwrap(),
            arp,
            "a frame from the MC's address is sent to the LAN"
        );
        nic.on_tx(&eth(BROADCAST, [2, 0, 0, 0, 0, 9], ETH_TYPE_ARP, &[0; 28]));
        assert_eq!(lan.tx_count(), 0, "other source addresses are not (8.4.15)");
        nic.on_tx(&eth(BROADCAST, MC_MAC, ETH_TYPE_ARP, &[0; 10])[..40]);
        assert_eq!(lan.tx_count(), 0, "undersized frames are not");
        let st = nic.passthrough_stats(0);
        assert_eq!((st.tx_received, st.tx_undersized, st.tx_dropped), (4, 1, 3));

        // Network TX off: nothing goes out even from the right address.
        ok(&send(&mut nic, 30, cmd::DISABLE_NETWORK_TX, 0, &[]));
        nic.on_tx(&arp);
        assert_eq!(lan.tx_count(), 0);
        assert_eq!(nic.passthrough_stats(0).tx_state_errors, 2);
        ok(&send(&mut nic, 31, cmd::ENABLE_NETWORK_TX, 0, &[]));
        // Disabling the channel stops the LAN side too.
        ok(&send(&mut nic, 32, cmd::DISABLE_CHANNEL, 0, &[0, 0, 0, 0]));
        lan.push_rx(arp.clone());
        assert!(nic.poll_rx().is_none());
        ok(&send(&mut nic, 33, cmd::ENABLE_CHANNEL, 0, &[]));
        lan.push_rx(arp.clone());
        assert_eq!(nic.poll_rx().unwrap(), arp);
    }

    #[test]
    fn rx_filters_follow_the_configuration() {
        let (mut nic, lans) = rig(1);
        let lan = &lans[0];
        start(&mut nic, BCAST_ARP | BCAST_DHCP_CLIENT);
        let to_mc = eth(MC_MAC, [2, 0, 0, 0, 0, 9], 0x0800, &[0; 20]);
        let to_other = eth([2, 0, 0, 0, 0, 7], [2, 0, 0, 0, 0, 9], 0x0800, &[0; 20]);
        let arp = eth(BROADCAST, [2, 0, 0, 0, 0, 9], ETH_TYPE_ARP, &[0; 28]);
        let offer = udp4(BROADCAST, 68);
        let other_udp = udp4(BROADCAST, 5000);
        let mdns = udp4([1, 0, 0x5e, 0, 0, 0xfb], 5353);
        let all_nodes = eth(
            [0x33, 0x33, 0, 0, 0, 1],
            [2, 0, 0, 0, 0, 9],
            ETH_TYPE_IPV6,
            &[0; 50],
        );

        fn delivered(nic: &mut NcsiNic, lan: &QueueWire, frames: &[&Vec<u8>]) -> Vec<bool> {
            frames
                .iter()
                .map(|f| {
                    lan.push_rx((*f).clone());
                    nic.poll_rx().is_some()
                })
                .collect()
        }
        // Broadcast filtered to ARP and DHCP client; multicast filter off forwards all multicast.
        assert_eq!(
            delivered(
                &mut nic,
                lan,
                &[
                    &to_mc, &to_other, &arp, &offer, &other_udp, &mdns, &all_nodes
                ]
            ),
            [true, false, true, true, false, true, true]
        );
        ok(&send(
            &mut nic,
            40,
            cmd::ENABLE_MULTICAST_FILTER,
            0,
            &MCAST_MDNS_V4.to_be_bytes(),
        ));
        assert_eq!(
            delivered(&mut nic, lan, &[&mdns, &all_nodes]),
            [true, false]
        );
        ok(&send(&mut nic, 41, cmd::DISABLE_BROADCAST_FILTER, 0, &[]));
        assert_eq!(delivered(&mut nic, lan, &[&other_udp, &arp]), [true, true]);
        // A multicast MAC filter passes its address whatever the global filter says.
        let mut sma = [1, 0, 0x5e, 0, 0, 1, 2, 1 | 1 << 5].to_vec();
        ok(&send(&mut nic, 42, cmd::SET_MAC_ADDRESS, 0, &sma));
        let group = eth([1, 0, 0x5e, 0, 0, 1], [2, 0, 0, 0, 0, 9], 0x0800, &[0; 20]);
        assert_eq!(
            delivered(&mut nic, lan, &[&group, &all_nodes]),
            [true, false]
        );
        sma[7] = 1 << 5;
        ok(&send(&mut nic, 43, cmd::SET_MAC_ADDRESS, 0, &sma));
        assert_eq!(delivered(&mut nic, lan, &[&group]), [false]);
        let st = nic.passthrough_stats(0);
        assert_eq!((st.rx_received, st.rx_dropped), (14, 5));
    }

    #[test]
    fn vlan_tagged_frames_need_vlan_mode_and_a_filter() {
        let (mut nic, lans) = rig(1);
        start(&mut nic, BCAST_ARP);
        let tagged = |vid: u16| {
            let mut f = Vec::new();
            f.extend_from_slice(&MC_MAC);
            f.extend_from_slice(&[2, 0, 0, 0, 0, 9]);
            f.extend_from_slice(&ETH_TYPE_VLAN.to_be_bytes());
            f.extend_from_slice(&vid.to_be_bytes());
            f.extend_from_slice(&[0x08, 0x00]);
            f.resize(MIN_FRAME, 0);
            f
        };
        let plain = eth(MC_MAC, [2, 0, 0, 0, 0, 9], 0x0800, &[0; 20]);
        let passes = |nic: &mut NcsiNic, f: &Vec<u8>| {
            lans[0].push_rx(f.clone());
            nic.poll_rx().is_some()
        };
        assert!(
            !passes(&mut nic, &tagged(100)),
            "VLAN disabled: tagged frames are not accepted"
        );
        assert!(passes(&mut nic, &plain));
        let zero = send(
            &mut nic,
            20,
            cmd::SET_VLAN_FILTER,
            0,
            &[0, 0, 0, 0, 0, 0, 1, 1],
        );
        assert_eq!(
            (zero.code, zero.reason),
            (CODE_FAILED, REASON_VLAN_TAG_INVALID)
        );
        ok(&send(
            &mut nic,
            21,
            cmd::SET_VLAN_FILTER,
            0,
            &[0, 0, 0, 100, 0, 0, 1, 1],
        ));
        let bad_mode = send(&mut nic, 22, cmd::ENABLE_VLAN, 0, &[0, 0, 0, 4]);
        assert_eq!(
            (bad_mode.code, bad_mode.reason),
            (CODE_FAILED, REASON_INVALID_PARAMETER)
        );
        ok(&send(&mut nic, 23, cmd::ENABLE_VLAN, 0, &[0, 0, 0, 1]));
        assert!(passes(&mut nic, &tagged(100)));
        assert!(!passes(&mut nic, &tagged(200)));
        assert!(
            !passes(&mut nic, &plain),
            "VLAN only mode drops untagged frames"
        );
        ok(&send(&mut nic, 24, cmd::ENABLE_VLAN, 0, &[0, 0, 0, 2]));
        assert!(passes(&mut nic, &plain));
        ok(&send(&mut nic, 25, cmd::ENABLE_VLAN, 0, &[0, 0, 0, 3]));
        assert!(passes(&mut nic, &tagged(200)));
        ok(&send(&mut nic, 26, cmd::DISABLE_VLAN, 0, &[]));
        assert!(!passes(&mut nic, &tagged(100)));
    }

    #[test]
    fn link_changes_send_an_aen_to_an_enabled_channel() {
        let (mut nic, lans) = rig(1);
        // The MC ID of AEN Enable is in every AEN (8.4.19).
        start(&mut nic, BCAST_ARP);
        ok(&send(
            &mut nic,
            20,
            cmd::AEN_ENABLE,
            0,
            &[0, 0, 0, 3, 0, 0, 0, 7],
        ));
        assert!(nic.poll_rx().is_none());

        lans[0].set_link_up(false);
        let a = parse(&nic.poll_rx().expect("link down AEN"));
        assert_eq!(
            (a.iid, a.typ, a.channel, a.mc_id),
            (0, AEN_LINK_STATUS_CHANGE, 0, 3)
        );
        assert_eq!(be32(&a.data, 0), 0);
        assert!(nic.poll_rx().is_none(), "one AEN per change");
        lans[0].set_link_up(true);
        let a = parse(&nic.poll_rx().expect("link up AEN"));
        assert_eq!(be32(&a.data, 0) & 1, 1);
        assert_eq!(nic.stats().aens, 2);

        // A deselected package sends nothing, and the change is reported when it is selected.
        ok(&send(&mut nic, 21, cmd::DESELECT_PACKAGE, PKG, &[]));
        lans[0].set_link_up(false);
        assert!(nic.poll_rx().is_none());
        ok(&send(&mut nic, 22, cmd::GET_LINK_STATUS, 0, &[]));
        assert!(
            nic.poll_rx().is_none(),
            "Get Link Status told the MC already"
        );

        // With the AEN disabled the change is silent.
        ok(&send(
            &mut nic,
            23,
            cmd::AEN_ENABLE,
            0,
            &[0, 0, 0, 3, 0, 0, 0, 0],
        ));
        lans[0].set_link_up(true);
        assert!(nic.poll_rx().is_none());
    }

    #[test]
    fn host_driver_and_reset_aens() {
        let (mut nic, _) = rig(1);
        start(&mut nic, BCAST_ARP);
        ok(&send(
            &mut nic,
            20,
            cmd::AEN_ENABLE,
            0,
            &[0, 0, 0, 0, 0, 0, 0, 7],
        ));
        nic.set_host_driver(true);
        let a = parse(&nic.poll_rx().expect("host driver AEN"));
        assert_eq!((a.typ, be32(&a.data, 0)), (AEN_HOST_DRIVER, 1));
        let l = send(&mut nic, 21, cmd::GET_LINK_STATUS, 0, &[]);
        assert_eq!(be32(&l.data, 4) & 1, 1, "other indications");
        let sl = send(&mut nic, 22, cmd::SET_LINK, 0, &[0; 8]);
        assert_eq!(
            (sl.code, sl.reason),
            (CODE_FAILED, REASON_SET_LINK_HOST_CONFLICT)
        );

        nic.reset();
        let a = parse(&nic.poll_rx().expect("configuration required AEN"));
        assert_eq!(a.typ, AEN_CONFIG_REQUIRED);
        assert_eq!(nic.channel_state(0), (true, false, false));
        let r = send(&mut nic, 23, cmd::GET_LINK_STATUS, 0, &[]);
        assert_eq!((r.code, r.reason), (CODE_FAILED, REASON_INIT_REQUIRED));
        // Filters and AENs are gone: the MC must configure again.
        ok(&send(&mut nic, 24, cmd::CLEAR_INITIAL_STATE, 0, &[]));
        let p = send(&mut nic, 25, cmd::GET_PARAMETERS, 0, &[]);
        assert_eq!((p.data[3], be32(&p.data, 16), be32(&p.data, 24)), (0, 0, 0));

        // 8.4.13: Reset Channel returns a channel to the Initial State without an AEN.
        start_again(&mut nic);
        ok(&send(&mut nic, 60, cmd::RESET_CHANNEL, 0, &[0; 4]));
        assert_eq!(nic.channel_state(0), (true, false, false));
        assert!(nic.poll_rx().is_none());
    }

    fn start_again(nic: &mut NcsiNic) {
        let mut sma = MC_MAC.to_vec();
        sma.extend_from_slice(&[1, 1]);
        ok(&send(nic, 50, cmd::SET_MAC_ADDRESS, 0, &sma));
        ok(&send(nic, 51, cmd::ENABLE_CHANNEL, 0, &[]));
    }

    #[test]
    fn two_channels_have_their_own_state_and_wire() {
        let (mut nic, lans) = rig(2);
        ok(&send(&mut nic, 1, cmd::SELECT_PACKAGE, PKG, &[0, 0, 0, 1]));
        ok(&send(&mut nic, 2, cmd::CLEAR_INITIAL_STATE, 1, &[]));
        let r = send(&mut nic, 3, cmd::GET_LINK_STATUS, 0, &[]);
        assert_eq!(
            r.reason, REASON_INIT_REQUIRED,
            "channel 0 is still in the Initial State"
        );
        let mut sma = MC_MAC.to_vec();
        sma.extend_from_slice(&[1, 1]);
        ok(&send(&mut nic, 4, cmd::SET_MAC_ADDRESS, 1, &sma));
        ok(&send(&mut nic, 5, cmd::ENABLE_NETWORK_TX, 1, &[]));
        ok(&send(&mut nic, 6, cmd::ENABLE_CHANNEL, 1, &[]));
        ok(&send(&mut nic, 7, cmd::DISABLE_BROADCAST_FILTER, 1, &[]));

        let arp = eth(BROADCAST, MC_MAC, ETH_TYPE_ARP, &[0; 28]);
        nic.on_tx(&arp);
        assert_eq!(
            (lans[0].tx_count(), lans[1].tx_count()),
            (0, 1),
            "sent through the channel that holds the address"
        );
        lans[0].push_rx(arp.clone());
        lans[1].push_rx(arp.clone());
        assert_eq!(nic.poll_rx().unwrap(), arp);
        assert!(nic.poll_rx().is_none());
        assert_eq!(nic.passthrough_stats(0).rx_state_errors, 1);
        assert_eq!(nic.passthrough_stats(1).rx_state_errors, 0);
    }

    #[test]
    fn statistics_count_what_happened() {
        let (mut nic, lans) = rig(1);
        start(&mut nic, BCAST_ARP);
        lans[0].push_rx(eth(BROADCAST, [2, 0, 0, 0, 0, 9], ETH_TYPE_ARP, &[0; 28]));
        assert!(nic.poll_rx().is_some());
        lans[0].push_rx(eth(
            [2, 0, 0, 0, 0, 7],
            [2, 0, 0, 0, 0, 9],
            0x0800,
            &[0; 20],
        ));
        assert!(nic.poll_rx().is_none());
        nic.on_tx(&eth(BROADCAST, MC_MAC, ETH_TYPE_ARP, &[0; 28]));

        let s = send(&mut nic, 20, cmd::GET_NCSI_STATISTICS, 0, &[]);
        ok(&s);
        assert_eq!(s.data.len(), 28);
        assert_eq!(be32(&s.data, 0), 6, "commands answered before this one");
        assert_eq!(be32(&s.data, 16), 7, "NC-SI receive packets");
        assert_eq!(
            be32(&s.data, 20),
            6,
            "NC-SI transmit packets: the responses sent so far"
        );
        let p = send(&mut nic, 21, cmd::GET_PASSTHROUGH_STATISTICS, 0, &[]);
        ok(&p);
        assert_eq!(p.data.len(), 44);
        assert_eq!(
            &p.data[0..8],
            &1u64.to_be_bytes(),
            "pass-through TX packets"
        );
        assert_eq!(be32(&p.data, 24), 2, "pass-through RX packets");
        assert_eq!(be32(&p.data, 28), 1, "pass-through RX dropped");
    }

    #[test]
    fn flow_control_and_package_status_are_package_commands() {
        let (mut nic, _) = rig(1);
        ok(&send(
            &mut nic,
            1,
            cmd::SET_FLOW_CONTROL,
            PKG,
            &[0, 0, 0, 3],
        ));
        let r = send(&mut nic, 2, cmd::SET_FLOW_CONTROL, PKG, &[0, 0, 0, 4]);
        assert_eq!((r.code, r.reason), (CODE_FAILED, REASON_INVALID_PARAMETER));
        let s = send(&mut nic, 3, cmd::GET_PACKAGE_STATUS, PKG, &[]);
        ok(&s);
        assert_eq!(s.data, [0, 0, 0, 0], "no hardware arbitration");
        ok(&send(
            &mut nic,
            4,
            cmd::AEN_ENABLE,
            PKG,
            &[0, 0, 0, 0, 0, 0, 0, 1],
        ));
        nic.on_tx(&command(5, cmd::SET_FLOW_CONTROL, 0, &[0, 0, 0, 1]));
        assert!(
            nic.poll_rx().is_none(),
            "a package command to a channel is a channel ID mismatch"
        );
    }

    #[test]
    fn the_sideband_link_is_always_up() {
        let (nic, lans) = rig(1);
        lans[0].set_link_up(false);
        assert!(nic.link_up());
    }
}
