//! Faraday FTGMAC100 Ethernet MAC as integrated in the AST2500 (`0x1e66_0000` MAC1,
//! `0x1e68_0000` MAC2; datasheet chapter 16).
//!
//! The model covers the register file, software reset, the normal and high priority
//! transmit rings and the receive ring in guest memory, poll demand and the automatic
//! poll timers, interrupt status/enable with the ITC mitigation counters, destination
//! address filtering, the MDIO master (old and new interface) in front of an optional
//! PHY, IP/TCP/UDP checksum offload in both directions and VLAN insert/strip.
//! Wire traffic goes through a [`WireBackend`], which is polled from [`Ftgmac100::tick`].
//!
//! Not modelled: flow control and back pressure, wake-on-LAN, the source/protocol/port/type
//! drop filters (`MACF0..MAC14C` are storage only), collisions and half-duplex rules,
//! clause 45 MDIO and the debug FSM registers.

use std::collections::VecDeque;

use femu_bus::{Clock, Device, Line, Width};
use femu_net::WireBackend;

use crate::rtl8211e::Rtl8211e;

const REG_WORDS: usize = 0x180 / 4;

const ISR: usize = 0x00;
const IER: usize = 0x04;
const MADR0: usize = 0x08;
const LADR0: usize = 0x0c;
const MAHT0: usize = 0x10;
const MAHT1: usize = 0x14;
const NPTXPD: usize = 0x18;
const RXPD: usize = 0x1c;
const NPTXR_BADR: usize = 0x20;
const RXR_BADR: usize = 0x24;
const HPTXPD: usize = 0x28;
const HPTXR_BADR: usize = 0x2c;
const ITC: usize = 0x30;
const APTC: usize = 0x34;
const DBLAC: usize = 0x38;
const DMAFIFOS: usize = 0x3c;
const FEAR: usize = 0x40;
const TPAFCR: usize = 0x48;
const RBSR: usize = 0x4c;
const MACCR: usize = 0x50;
const MACSR: usize = 0x54;
const PHYCR: usize = 0x60;
const PHYDATA: usize = 0x64;
const FCR: usize = 0x68;
const BPR: usize = 0x6c;
const WOLSR: usize = 0x74;
const NPTXR_PTR: usize = 0x90;
const RXR_PTR: usize = 0x94;
const HPTXR_PTR: usize = 0x9c;
const TXCNT_PKT_OUT: usize = 0xa0;
const RXCNT_PKT_IN: usize = 0xb0;
const RXCNT_PKT_WR: usize = 0xb4;

/// Extra MAC address filters: `(MADR, LADR)` offsets of filters #1..#3 and #5..#7.
const EXTRA_ADDRS: [(usize, usize); 6] = [
    (0x78, 0x7c),
    (0x80, 0x84),
    (0x88, 0x8c),
    (0xd8, 0xdc),
    (0xe0, 0xe4),
    (0xe8, 0xec),
];

pub const INT_RPKT_BUF: u32 = 1 << 0;
pub const INT_RPKT_FIFO: u32 = 1 << 1;
pub const INT_NO_RXBUF: u32 = 1 << 2;
pub const INT_RPKT_LOST: u32 = 1 << 3;
pub const INT_XPKT_ETH: u32 = 1 << 4;
pub const INT_XPKT_FIFO: u32 = 1 << 5;
pub const INT_NO_NPTXBUF: u32 = 1 << 6;
pub const INT_XPKT_LOST: u32 = 1 << 7;
pub const INT_AHB_ERR: u32 = 1 << 8;
pub const INT_PHYSTS_CHG: u32 = 1 << 9;
pub const INT_NO_HPTXBUF: u32 = 1 << 10;
const INT_MASK: u32 = 0x1fff;

const MACCR_TXDMA_EN: u32 = 1 << 0;
const MACCR_RXDMA_EN: u32 = 1 << 1;
const MACCR_TXMAC_EN: u32 = 1 << 2;
const MACCR_RXMAC_EN: u32 = 1 << 3;
const MACCR_RM_VLAN: u32 = 1 << 4;
const MACCR_HPTXR_EN: u32 = 1 << 5;
const MACCR_HT_EN: u32 = 1 << 15;
const MACCR_RX_MULTIPKT: u32 = 1 << 16;
const MACCR_RX_BROADPKT: u32 = 1 << 17;
const MACCR_DISCARD_CRCERR: u32 = 1 << 18;
const MACCR_RX_RUNT: u32 = 1 << 12;
const MACCR_JUMBO_LF: u32 = 1 << 13;
const MACCR_RX_ALL: u32 = 1 << 14;
const MACCR_CRC_APD: u32 = 1 << 10;
const MACCR_GMAC_MODE: u32 = 1 << 9;
const MACCR_SPEED_100: u32 = 1 << 19;
const MACCR_SW_RST: u32 = 1 << 31;
const MACCR_WRITABLE: u32 = 0x000f_ffff;

const MACSR_BROADCAST: u32 = 1 << 1;
const MACSR_MULTICAST: u32 = 1 << 0;
const MACSR_RPKT_SAVE: u32 = 1 << 3;
const MACSR_RPKT_LOST: u32 = 1 << 4;
const MACSR_FTL: u32 = 1 << 6;
const MACSR_RUNT: u32 = 1 << 7;
const MACSR_TPKT_OK: u32 = 1 << 8;

/// Bit 31 selects the new MDC/MDIO interface, bit 30 loops transmit back to receive.
const FEAR_NEW_MDIO: u32 = 1 << 31;
const FEAR_LOOPBACK: u32 = 1 << 30;

const TXDES0_OWN: u32 = 1 << 31;
const TXDES0_EDOTR: u32 = 1 << 30;
const TXDES0_FTS: u32 = 1 << 29;
const TXDES0_LTS: u32 = 1 << 28;
const TXDES0_CRC_ERR: u32 = 1 << 19;
const TXDES0_SIZE: u32 = 0x3fff;
const TXDES1_TXIC: u32 = 1 << 31;
const TXDES1_TX2FIC: u32 = 1 << 30;
const TXDES1_IPCS: u32 = 1 << 19;
const TXDES1_UDPCS: u32 = 1 << 18;
const TXDES1_TCPCS: u32 = 1 << 17;
const TXDES1_INS_VLAN: u32 = 1 << 16;

const RXDES0_RDY: u32 = 1 << 31;
const RXDES0_EDORR: u32 = 1 << 30;
const RXDES0_FRS: u32 = 1 << 29;
const RXDES0_LRS: u32 = 1 << 28;
const RXDES0_RUNT: u32 = 1 << 21;
const RXDES0_FTL: u32 = 1 << 20;
const RXDES0_BROADCAST: u32 = 1 << 17;
const RXDES0_MULTICAST: u32 = 1 << 16;
const RXDES0_UDP_OPT_CSUM: u32 = 1 << 15;
const RXDES1_IPCS_FAIL: u32 = 1 << 27;
const RXDES1_UDPCS_FAIL: u32 = 1 << 26;
const RXDES1_TCPCS_FAIL: u32 = 1 << 25;
const RXDES1_VLAN_AVA: u32 = 1 << 24;
const RXDES1_DF: u32 = 1 << 23;
const RXDES1_LLC: u32 = 1 << 22;
const RXDES1_PROT_IP: u32 = 1 << 20;
const RXDES1_PROT_TCP: u32 = 2 << 20;
const RXDES1_PROT_UDP: u32 = 3 << 20;
const RXDES1_IPV6: u32 = 1 << 19;

const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const ETH_P_8021Q: u16 = 0x8100;

/// AHB clock the MAC engine counts its timers in (H-PLL 792 MHz / 2 / 2).
const MHCLK_HZ: u64 = 198_000_000;
/// RX FIFO capacity in bytes.
const RX_FIFO_BYTES: usize = 8 * 1024;
/// How often the wire is sampled for incoming frames and link changes.
const WIRE_POLL_NS: u64 = 10_000;
/// Frames the TX engine sends per tick before yielding.
const TX_FRAMES_PER_TICK: u32 = 64;
const MIN_FRAME: usize = 60;

fn cycles_to_ns(cycles: u64) -> u64 {
    cycles * 1_000_000_000 / MHCLK_HZ
}

/// Guest memory the DMA engine reaches: SDRAM and the internal SRAM.
pub struct DmaMem<'a> {
    sdram_base: u32,
    sdram: &'a mut [u8],
    sram_base: u32,
    sram: &'a mut [u8],
}

impl<'a> DmaMem<'a> {
    pub fn new(sdram_base: u32, sdram: &'a mut [u8], sram_base: u32, sram: &'a mut [u8]) -> Self {
        Self {
            sdram_base,
            sdram,
            sram_base,
            sram,
        }
    }

    fn region(&mut self, addr: u32, len: usize) -> Option<&mut [u8]> {
        let (base, mem): (u32, &mut [u8]) = if addr >= self.sdram_base {
            (self.sdram_base, &mut *self.sdram)
        } else if addr >= self.sram_base {
            (self.sram_base, &mut *self.sram)
        } else {
            return None;
        };
        let off = (addr - base) as usize;
        mem.get_mut(off..off.checked_add(len)?)
    }

    fn read_u32(&mut self, addr: u32) -> Option<u32> {
        let b = self.region(addr, 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn write_u32(&mut self, addr: u32, value: u32) -> bool {
        match self.region(addr, 4) {
            Some(b) => {
                b.copy_from_slice(&value.to_le_bytes());
                true
            }
            None => false,
        }
    }
}

struct RxFrame {
    data: Vec<u8>,
    broadcast: bool,
    multicast: bool,
    runt: bool,
    too_long: bool,
}

/// A received frame as it lands in the receive buffers.
struct RxBuilt {
    data: Vec<u8>,
    desc0: u32,
    desc1: u32,
    desc2: u32,
}

#[derive(Default)]
struct Mitigation {
    pkts: u32,
    deadline: Option<u64>,
}

pub struct Ftgmac100 {
    regs: [u32; REG_WORDS],
    irq: Line,
    clock: Clock,
    wire: Option<Box<dyn WireBackend>>,
    phy: Option<Rtl8211e>,
    /// Held in reset through SCU04: registers read as reset values, writes are dropped.
    held: bool,
    /// Stopped through SCU0C: no DMA, no wire, no timers.
    clock_stopped: bool,
    last_link: bool,
    tx_ptr: u32,
    htx_ptr: u32,
    rx_ptr: u32,
    tx_demand: bool,
    htx_demand: bool,
    /// The RX engine should try to move FIFO frames into the ring.
    rx_try: bool,
    /// An empty-ring condition was already reported for the head frame.
    rx_stalled: bool,
    fifo: VecDeque<RxFrame>,
    fifo_bytes: usize,
    tx_frame: Vec<u8>,
    tx_first: (u32, u32),
    tx_mit: Mitigation,
    rx_mit: Mitigation,
    next_wire_poll: u64,
    next_tx_poll: u64,
    next_rx_poll: u64,
}

impl Ftgmac100 {
    pub fn new(clock: Clock, irq: Line) -> Self {
        let mut mac = Self {
            regs: [0; REG_WORDS],
            irq,
            clock,
            wire: None,
            phy: None,
            held: false,
            clock_stopped: false,
            last_link: false,
            tx_ptr: 0,
            htx_ptr: 0,
            rx_ptr: 0,
            tx_demand: false,
            htx_demand: false,
            rx_try: false,
            rx_stalled: false,
            fifo: VecDeque::new(),
            fifo_bytes: 0,
            tx_frame: Vec::new(),
            tx_first: (0, 0),
            tx_mit: Mitigation::default(),
            rx_mit: Mitigation::default(),
            next_wire_poll: 0,
            next_tx_poll: u64::MAX,
            next_rx_poll: u64::MAX,
        };
        mac.reset_regs();
        mac
    }

    /// Puts a PHY on this MAC's MDIO bus.
    pub fn with_phy(mut self, phy: Rtl8211e) -> Self {
        self.phy = Some(phy);
        self.sync_phy_link();
        self
    }

    /// Cables the MAC to `wire`.
    pub fn attach_wire(&mut self, wire: Box<dyn WireBackend>) {
        self.last_link = wire.link_up();
        self.wire = Some(wire);
        self.sync_phy_link();
    }

    pub fn has_wire(&self) -> bool {
        self.wire.is_some()
    }

    /// Whether the interrupt line to the VIC is asserted.
    pub fn irq_asserted(&self) -> bool {
        self.irq.level()
    }

    /// Frames the MAC handed to the wire / took off the wire since reset.
    pub fn packet_counts(&self) -> (u32, u32) {
        (self.regs[TXCNT_PKT_OUT / 4], self.regs[RXCNT_PKT_WR / 4])
    }

    /// SCU04 reset and SCU0C clock-stop state of this MAC.
    pub fn set_power(&mut self, in_reset: bool, clock_stopped: bool) {
        self.held = in_reset;
        self.clock_stopped = clock_stopped;
    }

    /// The MAC's SCU04 reset bit rose: everything but the PHY returns to power-on state.
    pub fn assert_reset(&mut self) {
        self.reset_regs();
        self.reset_engine();
        self.update_irq();
    }

    fn link_now(&self) -> bool {
        self.wire.as_ref().is_some_and(|w| w.link_up())
    }

    fn sync_phy_link(&mut self) {
        let up = self.link_now();
        if let Some(phy) = &mut self.phy {
            phy.set_link(up);
        }
    }

    fn reset_regs(&mut self) {
        self.regs = [0; REG_WORDS];
        self.regs[DBLAC / 4] = 0x0002_2500;
        self.regs[FEAR / 4] = 0x0000_0100;
        self.regs[TPAFCR / 4] = 0x0000_00f1;
        self.regs[RBSR / 4] = 0x0000_0640;
        self.regs[PHYCR / 4] = 0x0000_000f;
        self.regs[FCR / 4] = 0x0000_0400;
        self.regs[BPR / 4] = 0x0000_0200;
    }

    fn reset_engine(&mut self) {
        self.tx_ptr = 0;
        self.htx_ptr = 0;
        self.rx_ptr = 0;
        self.tx_demand = false;
        self.htx_demand = false;
        self.rx_try = false;
        self.rx_stalled = false;
        self.fifo.clear();
        self.fifo_bytes = 0;
        self.tx_frame.clear();
        self.tx_mit = Mitigation::default();
        self.rx_mit = Mitigation::default();
        self.next_tx_poll = u64::MAX;
        self.next_rx_poll = u64::MAX;
    }

    /// `MACCR` software reset: registers return to reset values except the speed mode
    /// bits, which the datasheet says software reset cannot change.
    fn software_reset(&mut self) {
        let keep = self.regs[MACCR / 4] & (MACCR_GMAC_MODE | MACCR_SPEED_100);
        self.reset_regs();
        self.reset_engine();
        self.regs[MACCR / 4] = keep;
    }

    fn update_irq(&self) {
        self.irq
            .set(self.regs[ISR / 4] & self.regs[IER / 4] & INT_MASK != 0);
    }

    fn raise(&mut self, bits: u32) {
        self.regs[ISR / 4] |= bits;
    }

    fn maccr(&self) -> u32 {
        self.regs[MACCR / 4]
    }

    fn tx_stride(&self) -> u32 {
        let units = (self.regs[DBLAC / 4] >> 16) & 0xf;
        if units == 0 { 16 } else { units * 8 }
    }

    fn rx_stride(&self) -> u32 {
        let units = (self.regs[DBLAC / 4] >> 12) & 0xf;
        if units == 0 { 16 } else { units * 8 }
    }

    /// When the next timer or poll needs a tick, so an idle CPU does not sleep past it.
    pub fn next_event_ns(&self) -> Option<u64> {
        if self.held || self.clock_stopped {
            return None;
        }
        let mut next = self.tx_mit.deadline.unwrap_or(u64::MAX);
        next = next.min(self.rx_mit.deadline.unwrap_or(u64::MAX));
        next = next.min(self.next_tx_poll).min(self.next_rx_poll);
        if self.wire.is_some() && self.maccr() & MACCR_RXMAC_EN != 0 {
            next = next.min(self.next_wire_poll);
        }
        (next != u64::MAX).then_some(next)
    }

    /// Runs the engines: polls the wire, services poll demands and timers.
    pub fn tick(&mut self, mem: &mut DmaMem<'_>) {
        if self.held || self.clock_stopped {
            return;
        }
        let now = self.clock.now();
        if self.wire.is_some() && now >= self.next_wire_poll {
            self.next_wire_poll = now + WIRE_POLL_NS;
            self.poll_wire();
        }
        if now >= self.next_tx_poll {
            self.tx_demand |= self.maccr() & MACCR_TXDMA_EN != 0;
            self.schedule_tx_poll(now);
        }
        if now >= self.next_rx_poll {
            self.rx_try = true;
            self.rx_stalled = false;
            self.schedule_rx_poll(now);
        }
        if self.tx_demand || self.htx_demand {
            self.run_tx(mem);
        }
        if self.rx_try {
            self.run_rx(mem);
        }
        if self.tx_mit.deadline.is_some_and(|d| now >= d) {
            if self.tx_mit.pkts > 0 {
                self.raise(INT_XPKT_ETH);
            }
            self.tx_mit = Mitigation::default();
        }
        if self.rx_mit.deadline.is_some_and(|d| now >= d) {
            if self.rx_mit.pkts > 0 {
                self.raise(INT_RPKT_BUF);
            }
            self.rx_mit = Mitigation::default();
        }
        self.update_irq();
    }

    fn schedule_tx_poll(&mut self, now: u64) {
        let aptc = self.regs[APTC / 4];
        let cnt = u64::from((aptc >> 8) & 0xf);
        let unit = if aptc & (1 << 12) != 0 { 4096 } else { 256 };
        self.next_tx_poll = if cnt == 0 {
            u64::MAX
        } else {
            now + cycles_to_ns(cnt * unit)
        };
    }

    fn schedule_rx_poll(&mut self, now: u64) {
        let aptc = self.regs[APTC / 4];
        let cnt = u64::from(aptc & 0xf);
        let unit = if aptc & (1 << 4) != 0 { 4096 } else { 256 };
        self.next_rx_poll = if cnt == 0 {
            u64::MAX
        } else {
            now + cycles_to_ns(cnt * unit)
        };
    }

    fn poll_wire(&mut self) {
        let up = self.link_now();
        self.sync_phy_link();
        if up != self.last_link {
            self.last_link = up;
            self.raise(INT_PHYSTS_CHG);
        }
        for _ in 0..16 {
            let Some(frame) = self.wire.as_mut().and_then(|w| w.poll_rx()) else {
                break;
            };
            self.receive(frame);
        }
    }

    // ---- receive -------------------------------------------------------------------

    fn address_matches(&self, dst: &[u8]) -> bool {
        let compare = |madr: u32, ladr: u32| {
            let want = [
                (madr >> 8) as u8,
                madr as u8,
                (ladr >> 24) as u8,
                (ladr >> 16) as u8,
                (ladr >> 8) as u8,
                ladr as u8,
            ];
            dst == want
        };
        let madr0 = self.regs[MADR0 / 4];
        if madr0 & (1 << 31) == 0 && compare(madr0, self.regs[LADR0 / 4]) {
            return true;
        }
        EXTRA_ADDRS.iter().any(|&(m, l)| {
            let madr = self.regs[m / 4];
            madr & (1 << 31) != 0 && compare(madr, self.regs[l / 4])
        })
    }

    /// `Some((broadcast, multicast))` when the destination address passes the filters.
    fn filter(&self, dst: &[u8]) -> Option<(bool, bool)> {
        let maccr = self.maccr();
        let broadcast = dst == [0xff; 6];
        let multicast = !broadcast && dst[0] & 1 != 0;
        let accepted = if maccr & MACCR_RX_ALL != 0 {
            true
        } else if broadcast {
            maccr & (MACCR_RX_BROADPKT | MACCR_RX_MULTIPKT) != 0
                || (maccr & MACCR_HT_EN != 0 && self.regs[MAHT0 / 4] & 1 != 0)
        } else if multicast {
            maccr & MACCR_RX_MULTIPKT != 0
                || (maccr & MACCR_HT_EN != 0 && {
                    let idx = hash_index(dst);
                    let table = if idx < 32 { MAHT0 } else { MAHT1 };
                    self.regs[table / 4] & (1 << (idx % 32)) != 0
                })
        } else {
            self.address_matches(dst)
        };
        accepted.then_some((broadcast, multicast))
    }

    /// A frame (without FCS) arrives at the RX MAC.
    fn receive(&mut self, frame: Vec<u8>) {
        let maccr = self.maccr();
        if maccr & MACCR_RXMAC_EN == 0 || frame.len() < 10 {
            return;
        }
        let (broadcast, multicast) = if frame.len() >= 6 {
            match self.filter(&frame[..6]) {
                Some(f) => f,
                None => return,
            }
        } else {
            return;
        };
        let tagged = frame.len() >= 14 && be16(&frame, 12) == ETH_P_8021Q;
        let with_fcs = frame.len() + 4;
        let runt = with_fcs < if tagged { 68 } else { 64 };
        if runt && maccr & MACCR_RX_RUNT == 0 {
            self.regs[MACSR / 4] |= MACSR_RUNT;
            return;
        }
        let limit = if maccr & MACCR_JUMBO_LF != 0 {
            2044
        } else {
            1518
        };
        let too_long = with_fcs > limit + if tagged { 4 } else { 0 };
        if self.fifo_bytes + frame.len() > RX_FIFO_BYTES {
            self.raise(INT_RPKT_LOST);
            self.regs[MACSR / 4] |= MACSR_RPKT_LOST;
            return;
        }
        self.fifo_bytes += frame.len();
        self.regs[RXCNT_PKT_IN / 4] = self.regs[RXCNT_PKT_IN / 4].wrapping_add(1);
        self.raise(INT_RPKT_FIFO);
        self.fifo.push_back(RxFrame {
            data: frame,
            broadcast,
            multicast,
            runt,
            too_long,
        });
        self.rx_try = true;
    }

    /// Frame as the RX DMA stores it: VLAN tag moved into the descriptor when
    /// `REMOVE VLAN` is set, FCS appended, checksum status computed.
    fn build_rx(&self, f: &RxFrame) -> RxBuilt {
        let mut data = f.data.clone();
        let mut d1 = 0u32;
        if self.maccr() & MACCR_RM_VLAN != 0 && data.len() >= 18 && be16(&data, 12) == ETH_P_8021Q {
            d1 |= RXDES1_VLAN_AVA | u32::from(be16(&data, 14));
            data.drain(12..16);
        }
        let ethertype = if data.len() >= 14 { be16(&data, 12) } else { 0 };
        let mut d0 = 0u32;
        if f.broadcast {
            d0 |= RXDES0_BROADCAST;
        }
        if f.multicast {
            d0 |= RXDES0_MULTICAST;
        }
        if f.runt {
            d0 |= RXDES0_RUNT;
        }
        if f.too_long {
            d0 |= RXDES0_FTL;
        }
        if ethertype != 0 && ethertype <= 1500 {
            d1 |= RXDES1_LLC;
        }
        if ethertype == ETH_P_IPV6 {
            d1 |= RXDES1_IPV6;
        }
        if ethertype == ETH_P_IP {
            let (ip_d0, ip_d1) = rx_ip_status(&data);
            d0 |= ip_d0;
            d1 |= ip_d1;
        }
        let d2 = u32::from(ethertype);
        let fcs = crc32(&data).to_le_bytes();
        data.extend_from_slice(&fcs);
        RxBuilt {
            data,
            desc0: d0,
            desc1: d1,
            desc2: d2,
        }
    }

    fn next_rx(&self, ptr: u32, d0: u32) -> u32 {
        if d0 & RXDES0_EDORR != 0 {
            self.regs[RXR_BADR / 4]
        } else {
            ptr.wrapping_add(self.rx_stride())
        }
    }

    fn run_rx(&mut self, mem: &mut DmaMem<'_>) {
        if self.maccr() & MACCR_RXDMA_EN == 0 {
            self.rx_try = false;
            return;
        }
        let rbsr = ((self.regs[RBSR / 4] & 0x3fff) as usize).max(1);
        while !self.fifo.is_empty() {
            let built = self.build_rx(&self.fifo[0]);
            let needed = built.data.len().div_ceil(rbsr);

            // All descriptors the frame needs must belong to the MAC.
            let mut ptr = self.rx_ptr;
            let mut free = true;
            for _ in 0..needed {
                match mem.read_u32(ptr) {
                    None => {
                        self.raise(INT_AHB_ERR);
                        self.rx_try = false;
                        return;
                    }
                    Some(d0) if d0 & RXDES0_RDY != 0 => {
                        free = false;
                        break;
                    }
                    Some(d0) => ptr = self.next_rx(ptr, d0),
                }
            }
            if !free {
                if !self.rx_stalled {
                    self.rx_stalled = true;
                    self.raise(INT_NO_RXBUF);
                }
                self.rx_try = false;
                return;
            }

            let total = built.data.len();
            for (i, chunk) in built.data.chunks(rbsr).enumerate() {
                let ptr = self.rx_ptr;
                let d0 = mem.read_u32(ptr).unwrap_or(0);
                let buf = mem.read_u32(ptr.wrapping_add(12)).unwrap_or(0);
                match mem.region(buf, chunk.len()) {
                    Some(dst) => dst.copy_from_slice(chunk),
                    None => {
                        self.raise(INT_AHB_ERR);
                        self.rx_try = false;
                        return;
                    }
                }
                let first = i == 0;
                let last = (i + 1) * rbsr >= total;
                let mut new0 = (d0 & RXDES0_EDORR) | RXDES0_RDY | chunk.len() as u32;
                if first {
                    new0 |= RXDES0_FRS | built.desc0;
                    mem.write_u32(ptr.wrapping_add(4), built.desc1);
                    mem.write_u32(ptr.wrapping_add(8), built.desc2);
                }
                if last {
                    new0 |= RXDES0_LRS;
                }
                mem.write_u32(ptr, new0);
                self.rx_ptr = self.next_rx(ptr, d0);
            }

            let f = self.fifo.pop_front().unwrap();
            self.fifo_bytes -= f.data.len();
            self.rx_stalled = false;
            let r = &mut self.regs;
            r[RXCNT_PKT_WR / 4] = r[RXCNT_PKT_WR / 4].wrapping_add(1);
            r[MACSR / 4] |= MACSR_RPKT_SAVE;
            if f.broadcast {
                r[MACSR / 4] |= MACSR_BROADCAST;
            }
            if f.multicast {
                r[MACSR / 4] |= MACSR_MULTICAST;
            }
            if f.runt {
                r[MACSR / 4] |= MACSR_RUNT;
            }
            if f.too_long {
                r[MACSR / 4] |= MACSR_FTL;
            }
            self.mitigate(false, true);
        }
        self.rx_try = false;
    }

    /// ITC interrupt mitigation. `gate` is TXIC for transmit and true for receive.
    fn mitigate(&mut self, tx: bool, gate: bool) {
        let itc = self.regs[ITC / 4];
        let (sel, thr, cnt, bit) = if tx {
            (itc >> 15 & 1, itc >> 12 & 7, itc >> 8 & 0xf, INT_XPKT_ETH)
        } else {
            (itc >> 7 & 1, itc >> 4 & 7, itc & 0xf, INT_RPKT_BUF)
        };
        let now = self.clock.now();
        let m = if tx {
            &mut self.tx_mit
        } else {
            &mut self.rx_mit
        };
        m.pkts += 1;
        let fire = if thr != 0 {
            m.pkts >= thr
        } else {
            cnt == 0 && gate
        };
        if fire {
            *m = Mitigation::default();
            self.raise(bit);
        } else if cnt != 0 && m.deadline.is_none() {
            let unit = if sel != 0 { 4096 } else { 256 };
            m.deadline = Some(now + cycles_to_ns(u64::from(cnt) * unit));
        } else if thr == 0 && cnt == 0 {
            m.pkts = 0;
        }
    }

    // ---- transmit ------------------------------------------------------------------

    fn run_tx(&mut self, mem: &mut DmaMem<'_>) {
        let maccr = self.maccr();
        let engines = MACCR_TXDMA_EN | MACCR_TXMAC_EN;
        let mut budget = TX_FRAMES_PER_TICK;
        for hp in [false, true] {
            let demand = if hp { self.htx_demand } else { self.tx_demand };
            if !demand {
                continue;
            }
            if maccr & engines != engines || (hp && maccr & MACCR_HPTXR_EN == 0) {
                self.set_tx_demand(hp, false);
                continue;
            }
            let base = self.regs[if hp { HPTXR_BADR } else { NPTXR_BADR } / 4];
            let stride = self.tx_stride();
            loop {
                if budget == 0 {
                    return;
                }
                let ptr = if hp { self.htx_ptr } else { self.tx_ptr };
                let Some(d0) = mem.read_u32(ptr) else {
                    self.raise(INT_AHB_ERR);
                    self.set_tx_demand(hp, false);
                    break;
                };
                if d0 & TXDES0_OWN == 0 {
                    self.raise(if hp { INT_NO_HPTXBUF } else { INT_NO_NPTXBUF });
                    self.set_tx_demand(hp, false);
                    break;
                }
                let d1 = mem.read_u32(ptr.wrapping_add(4)).unwrap_or(0);
                let buf = mem.read_u32(ptr.wrapping_add(12)).unwrap_or(0);
                if d0 & TXDES0_FTS != 0 {
                    self.tx_frame.clear();
                    self.tx_first = (d0, d1);
                }
                let len = (d0 & TXDES0_SIZE) as usize;
                match mem.region(buf, len) {
                    Some(src) => self.tx_frame.extend_from_slice(src),
                    None => {
                        self.raise(INT_AHB_ERR);
                        self.set_tx_demand(hp, false);
                        break;
                    }
                }
                mem.write_u32(ptr, d0 & !TXDES0_OWN);
                let next = if d0 & TXDES0_EDOTR != 0 {
                    base
                } else {
                    ptr.wrapping_add(stride)
                };
                if hp {
                    self.htx_ptr = next;
                } else {
                    self.tx_ptr = next;
                }
                if d0 & TXDES0_LTS != 0 {
                    self.finish_tx();
                    budget -= 1;
                }
            }
        }
    }

    fn set_tx_demand(&mut self, hp: bool, on: bool) {
        if hp {
            self.htx_demand = on;
        } else {
            self.tx_demand = on;
        }
    }

    fn finish_tx(&mut self) {
        let (d0, d1) = self.tx_first;
        let mut frame = std::mem::take(&mut self.tx_frame);
        let maccr = self.maccr();
        if d1 & TXDES1_INS_VLAN != 0 && frame.len() >= 12 {
            let tag = [0x81, 0x00, (d1 >> 8) as u8, d1 as u8];
            frame.splice(12..12, tag);
        }
        if d1 & (TXDES1_IPCS | TXDES1_UDPCS | TXDES1_TCPCS) != 0 {
            tx_checksum_offload(
                &mut frame,
                d1 & TXDES1_IPCS != 0,
                d1 & TXDES1_UDPCS != 0,
                d1 & TXDES1_TCPCS != 0,
            );
        }
        if d0 & TXDES0_CRC_ERR != 0 && maccr & MACCR_DISCARD_CRCERR != 0 {
            return;
        }
        if maccr & MACCR_CRC_APD != 0 {
            if frame.len() < MIN_FRAME {
                frame.resize(MIN_FRAME, 0);
            }
        } else if frame.len() > 4 {
            // Software supplied the FCS; the wire carries frames without it.
            frame.truncate(frame.len() - 4);
        }
        let r = &mut self.regs;
        r[TXCNT_PKT_OUT / 4] = r[TXCNT_PKT_OUT / 4].wrapping_add(1);
        r[MACSR / 4] |= MACSR_TPKT_OK;
        if self.regs[FEAR / 4] & FEAR_LOOPBACK != 0 {
            self.receive(frame);
        } else if let Some(w) = &mut self.wire
            && w.link_up()
        {
            w.on_tx(&frame);
        }
        if d1 & TXDES1_TX2FIC != 0 {
            self.raise(INT_XPKT_FIFO);
        }
        self.mitigate(true, d1 & TXDES1_TXIC != 0);
    }

    // ---- MDIO ----------------------------------------------------------------------

    fn phy_read(&mut self, addr: u8, reg: u8) -> u16 {
        let up = self.link_now();
        match &mut self.phy {
            Some(p) if p.addr() == addr => {
                p.set_link(up);
                p.read(reg)
            }
            // Nobody drives MDIO: it reads as pulled high.
            _ => 0xffff,
        }
    }

    fn phy_write(&mut self, addr: u8, reg: u8, value: u16) {
        let up = self.link_now();
        if let Some(p) = &mut self.phy
            && p.addr() == addr
        {
            p.set_link(up);
            p.write(reg, value);
        }
    }

    /// Runs the MDIO transaction a write to `PHYCR` started. Transactions complete
    /// at once, so the busy bits read back clear.
    fn mdio_access(&mut self) {
        let phycr = self.regs[PHYCR / 4];
        if self.regs[FEAR / 4] & FEAR_NEW_MDIO != 0 {
            if phycr & (1 << 15) == 0 {
                return;
            }
            let clause22 = phycr & (1 << 12) != 0;
            let op = (phycr >> 10) & 3;
            let phyad = ((phycr >> 5) & 0x1f) as u8;
            let regad = (phycr & 0x1f) as u8;
            if clause22 {
                match op {
                    1 => self.phy_write(phyad, regad, (phycr >> 16) as u16),
                    2 => {
                        let v = self.phy_read(phyad, regad);
                        let d = &mut self.regs[PHYDATA / 4];
                        *d = (*d & 0xffff_0000) | u32::from(v);
                    }
                    _ => {}
                }
            } else if op == 2 || op == 3 {
                // No clause 45 devices on the bus.
                self.regs[PHYDATA / 4] |= 0xffff;
            }
            self.regs[PHYCR / 4] &= !(1 << 15);
        } else {
            let phyad = ((phycr >> 16) & 0x1f) as u8;
            let regad = ((phycr >> 21) & 0x1f) as u8;
            if phycr & (1 << 27) != 0 {
                let value = self.regs[PHYDATA / 4] as u16;
                self.phy_write(phyad, regad, value);
            }
            if phycr & (1 << 26) != 0 {
                let v = self.phy_read(phyad, regad);
                let d = &mut self.regs[PHYDATA / 4];
                *d = (*d & 0xffff) | (u32::from(v) << 16);
            }
            self.regs[PHYCR / 4] &= !((1 << 26) | (1 << 27));
        }
    }

    // ---- registers -----------------------------------------------------------------

    fn read_reg(&self, off: usize) -> u32 {
        match off {
            NPTXR_PTR => self.tx_ptr,
            RXR_PTR => self.rx_ptr,
            HPTXR_PTR => self.htx_ptr,
            NPTXPD | RXPD | HPTXPD | DMAFIFOS => 0,
            _ => self.regs.get(off / 4).copied().unwrap_or(0),
        }
    }

    fn write_reg(&mut self, off: usize, v: u32) {
        let now = self.clock.now();
        match off {
            ISR => self.regs[ISR / 4] &= !(v & INT_MASK),
            IER => self.regs[IER / 4] = v & INT_MASK,
            MADR0 => self.regs[MADR0 / 4] = v & 0x8000_ffff,
            0x78 | 0x80 | 0x88 | 0xd8 | 0xe0 | 0xe8 => self.regs[off / 4] = v & 0x8000_ffff,
            NPTXPD => {
                if self.maccr() & MACCR_TXDMA_EN != 0 {
                    self.tx_demand = true;
                }
            }
            HPTXPD => {
                if self.maccr() & MACCR_TXDMA_EN != 0 {
                    self.htx_demand = true;
                }
            }
            RXPD => {
                if self.maccr() & MACCR_RXDMA_EN != 0 {
                    self.rx_try = true;
                    self.rx_stalled = false;
                }
            }
            // The datasheet says [29:4], but AST2500 DRAM sits at 0x8000_0000 and
            // drivers program the full bus address, so all of [31:4] is kept.
            NPTXR_BADR => {
                self.regs[off / 4] = v & !0xf;
                self.tx_ptr = v & !0xf;
            }
            HPTXR_BADR => {
                self.regs[off / 4] = v & !0xf;
                self.htx_ptr = v & !0xf;
            }
            RXR_BADR => {
                self.regs[off / 4] = v & !0xf;
                self.rx_ptr = v & !0xf;
            }
            ITC => self.regs[ITC / 4] = v & 0xffff,
            APTC => {
                self.regs[APTC / 4] = v & 0x1f1f;
                self.schedule_tx_poll(now);
                self.schedule_rx_poll(now);
            }
            DBLAC => self.regs[DBLAC / 4] = v & 0x00ff_ff00,
            FEAR => self.regs[FEAR / 4] = 0x100 | (v & (FEAR_NEW_MDIO | FEAR_LOOPBACK)),
            RBSR => self.regs[RBSR / 4] = v & 0x3fff,
            MACCR => {
                if v & MACCR_SW_RST != 0 {
                    self.software_reset();
                } else {
                    let old = self.maccr();
                    let new = v & MACCR_WRITABLE;
                    self.regs[MACCR / 4] = new;
                    if old & MACCR_TXDMA_EN != 0 && new & MACCR_TXDMA_EN == 0 {
                        self.tx_demand = false;
                        self.htx_demand = false;
                    }
                    if old & MACCR_RXDMA_EN == 0 && new & MACCR_RXDMA_EN != 0 {
                        self.rx_try = true;
                    }
                }
            }
            MACSR => self.regs[MACSR / 4] &= !(v & 0xfff),
            PHYCR => {
                self.regs[PHYCR / 4] = v;
                self.mdio_access();
            }
            PHYDATA => self.regs[PHYDATA / 4] = v,
            WOLSR => self.regs[WOLSR / 4] &= !(v & 7),
            0x3c | 0x90..=0x9c | 0xa0..=0xc8 => {}
            _ => {
                if let Some(r) = self.regs.get_mut(off / 4) {
                    *r = v;
                }
            }
        }
        self.update_irq();
    }

    // ---- snapshot ------------------------------------------------------------------

    pub(crate) fn save_state(&self, out: &mut Vec<u8>) {
        for r in &self.regs {
            out.extend_from_slice(&r.to_le_bytes());
        }
        for p in [self.tx_ptr, self.htx_ptr, self.rx_ptr] {
            out.extend_from_slice(&p.to_le_bytes());
        }
        out.push(u8::from(self.tx_demand));
        out.push(u8::from(self.htx_demand));
        out.push(u8::from(self.rx_try));
        out.push(u8::from(self.rx_stalled));
        match &self.phy {
            Some(p) => {
                out.push(1);
                p.save_state(out);
            }
            None => out.push(0),
        }
    }

    pub(crate) fn load_state(&mut self, d: &mut &[u8]) -> Result<(), String> {
        const FIXED: usize = REG_WORDS * 4 + 12 + 4 + 1;
        if d.len() < FIXED {
            return Err("truncated MAC state in snapshot".into());
        }
        for (i, r) in self.regs.iter_mut().enumerate() {
            *r = u32::from_le_bytes(d[4 * i..4 * i + 4].try_into().unwrap());
        }
        let mut o = REG_WORDS * 4;
        let word = |o: &mut usize| {
            let v = u32::from_le_bytes(d[*o..*o + 4].try_into().unwrap());
            *o += 4;
            v
        };
        self.tx_ptr = word(&mut o);
        self.htx_ptr = word(&mut o);
        self.rx_ptr = word(&mut o);
        self.tx_demand = d[o] != 0;
        self.htx_demand = d[o + 1] != 0;
        self.rx_try = d[o + 2] != 0;
        self.rx_stalled = d[o + 3] != 0;
        let has_phy = d[o + 4] != 0;
        *d = &d[o + 5..];
        if has_phy {
            match &mut self.phy {
                Some(p) => p.load_state(d)?,
                None => Rtl8211e::new(0).load_state(d)?,
            }
        }
        self.fifo.clear();
        self.fifo_bytes = 0;
        let now = self.clock.now();
        self.schedule_tx_poll(now);
        self.schedule_rx_poll(now);
        self.sync_phy_link();
        self.last_link = self.link_now();
        self.update_irq();
        Ok(())
    }
}

impl Device for Ftgmac100 {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        let off = (offset & !3) as usize;
        let shift = (offset & 3) * 8;
        u64::from(self.read_reg(off)) >> shift & width.mask()
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        if self.held {
            return;
        }
        let off = (offset & !3) as usize;
        let shift = (offset & 3) * 8;
        let mut v = ((value & width.mask()) << shift) as u32;
        if width != Width::B4 {
            // Write-1-to-clear and trigger registers take the written bytes alone;
            // plain registers keep the bytes the access did not touch.
            let trigger = matches!(off, ISR | MACSR | WOLSR | NPTXPD | RXPD | HPTXPD | MACCR);
            if !trigger {
                let keep = !((width.mask() as u32) << shift);
                v |= self.read_reg(off) & keep;
            }
        }
        self.write_reg(off, v);
    }

    fn name(&self, offset: u64) -> Option<String> {
        let name = match (offset & !3) as usize {
            ISR => "isr",
            IER => "ier",
            MADR0 => "madr0",
            LADR0 => "ladr0",
            MAHT0 => "maht0",
            MAHT1 => "maht1",
            NPTXPD => "nptxpd",
            RXPD => "rxpd",
            NPTXR_BADR => "nptxr_badr",
            RXR_BADR => "rxr_badr",
            HPTXPD => "hptxpd",
            HPTXR_BADR => "hptxr_badr",
            ITC => "itc",
            APTC => "aptc",
            DBLAC => "dblac",
            FEAR => "fear",
            TPAFCR => "tpafcr",
            RBSR => "rbsr",
            MACCR => "maccr",
            MACSR => "macsr",
            PHYCR => "phycr",
            PHYDATA => "phydata",
            FCR => "fcr",
            NPTXR_PTR => "nptxr_ptr",
            RXR_PTR => "rxr_ptr",
            TXCNT_PKT_OUT => "txcnt_pkt_out",
            RXCNT_PKT_IN => "rxcnt_pkt_in",
            RXCNT_PKT_WR => "rxcnt_pkt_wr",
            _ => return None,
        };
        Some(name.into())
    }

    fn reset(&mut self) {
        self.reset_regs();
        self.reset_engine();
        self.held = false;
        self.clock_stopped = false;
        self.sync_phy_link();
        self.last_link = self.link_now();
        self.update_irq();
    }
}

// ---- helpers ---------------------------------------------------------------------

fn be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

const fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static CRC_TABLE: [u32; 256] = crc_table();

/// IEEE 802.3 CRC-32, the frame check sequence.
fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c = CRC_TABLE[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

/// Multicast hash table slot, as Linux's `ftgmac100_set_rx_mode` computes it:
/// `ether_crc_le` (the CRC without its final inversion), bits 7:2 inverted.
fn hash_index(addr: &[u8]) -> u32 {
    let crc_le = !crc32(addr);
    !(crc_le >> 2) & 0x3f
}

fn ones_sum(data: &[u8], mut sum: u32) -> u32 {
    let (pairs, rest) = data.as_chunks::<2>();
    for c in pairs {
        sum += u32::from(u16::from_be_bytes(*c));
    }
    if let [last] = rest {
        sum += u32::from(*last) << 8;
    }
    sum
}

fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Frame offsets of an IPv4 packet: `(ip, ihl, end of IP payload, protocol, fragmented)`.
fn ipv4_layout(frame: &[u8]) -> Option<(usize, usize, usize, u8, bool)> {
    let mut l2 = 14;
    if frame.len() >= 18 && be16(frame, 12) == ETH_P_8021Q {
        l2 = 18;
    }
    if frame.len() < l2 + 20 || be16(frame, l2 - 2) != ETH_P_IP {
        return None;
    }
    let ihl = usize::from(frame[l2] & 0xf) * 4;
    if frame[l2] >> 4 != 4 || ihl < 20 || frame.len() < l2 + ihl {
        return None;
    }
    let total = usize::from(be16(frame, l2 + 2));
    let end = (l2 + total).min(frame.len());
    if end < l2 + ihl {
        return None;
    }
    let fragmented = be16(frame, l2 + 6) & 0x3fff != 0;
    Some((l2, ihl, end, frame[l2 + 9], fragmented))
}

fn l4_pseudo_sum(frame: &[u8], ip: usize, proto: u8, l4_len: usize) -> u32 {
    let sum = ones_sum(&frame[ip + 12..ip + 20], 0);
    sum + u32::from(proto) + l4_len as u32
}

/// IP header, TCP and UDP checksums for the frames the descriptor flags.
fn tx_checksum_offload(frame: &mut [u8], ip_cs: bool, udp_cs: bool, tcp_cs: bool) {
    let Some((ip, ihl, end, proto, fragmented)) = ipv4_layout(frame) else {
        return;
    };
    if ip_cs {
        frame[ip + 10..ip + 12].fill(0);
        let c = !fold(ones_sum(&frame[ip..ip + ihl], 0));
        frame[ip + 10..ip + 12].copy_from_slice(&c.to_be_bytes());
    }
    if fragmented {
        return;
    }
    let l4 = ip + ihl;
    let field = match proto {
        6 if tcp_cs && end >= l4 + 18 => l4 + 16,
        17 if udp_cs && end >= l4 + 8 => l4 + 6,
        _ => return,
    };
    frame[field..field + 2].fill(0);
    let sum = ones_sum(&frame[l4..end], l4_pseudo_sum(frame, ip, proto, end - l4));
    let mut c = !fold(sum);
    if proto == 17 && c == 0 {
        c = 0xffff;
    }
    frame[field..field + 2].copy_from_slice(&c.to_be_bytes());
}

/// Descriptor bits for a received IPv4 frame: protocol class and checksum failures.
fn rx_ip_status(frame: &[u8]) -> (u32, u32) {
    let Some((ip, ihl, end, proto, fragmented)) = ipv4_layout(frame) else {
        return (0, 0);
    };
    let mut d0 = 0;
    let mut d1 = RXDES1_PROT_IP;
    if fold(ones_sum(&frame[ip..ip + ihl], 0)) != 0xffff {
        d1 |= RXDES1_IPCS_FAIL;
    }
    if fragmented {
        return (d0, d1);
    }
    d1 |= RXDES1_DF;
    let l4 = ip + ihl;
    let verify = || {
        let sum = ones_sum(&frame[l4..end], l4_pseudo_sum(frame, ip, proto, end - l4));
        fold(sum) == 0xffff
    };
    match proto {
        6 if end >= l4 + 18 => {
            d1 = (d1 & !(3 << 20)) | RXDES1_PROT_TCP;
            if !verify() {
                d1 |= RXDES1_TCPCS_FAIL;
            }
        }
        17 if end >= l4 + 8 => {
            d1 = (d1 & !(3 << 20)) | RXDES1_PROT_UDP;
            if be16(frame, l4 + 6) == 0 {
                d0 |= RXDES0_UDP_OPT_CSUM;
            } else if !verify() {
                d1 |= RXDES1_UDPCS_FAIL;
            }
        }
        _ => {}
    }
    (d0, d1)
}

#[cfg(test)]
mod tests {
    use femu_net::QueueWire;

    use super::*;

    const RAM: u32 = 0x8000_0000;
    const SRAM: u32 = 0x1e72_0000;
    const TX_RING: u32 = RAM + 0x1000;
    const RX_RING: u32 = RAM + 0x2000;
    const TX_BUF: u32 = RAM + 0x4000;
    const RX_BUF: u32 = RAM + 0x8000;
    const MAC_ADDR: [u8; 6] = [0x02, 0x00, 0x00, 0x11, 0x22, 0x33];

    struct Rig {
        mac: Ftgmac100,
        clock: Clock,
        irq: Line,
        wire: QueueWire,
        ram: Vec<u8>,
        sram: Vec<u8>,
    }

    impl Rig {
        fn new() -> Self {
            let clock = Clock::new();
            let irq = Line::new();
            let wire = QueueWire::new();
            let mut mac = Ftgmac100::new(clock.clone(), irq.clone()).with_phy(Rtl8211e::new(0));
            mac.attach_wire(Box::new(wire.clone()));
            Self {
                mac,
                clock,
                irq,
                wire,
                ram: vec![0; 0x2_0000],
                sram: vec![0; 0x1000],
            }
        }

        fn w(&mut self, off: usize, v: u32) {
            self.mac.write(off as u64, Width::B4, u64::from(v));
        }

        fn r(&mut self, off: usize) -> u32 {
            self.mac.read(off as u64, Width::B4) as u32
        }

        fn tick(&mut self) {
            self.clock.advance(WIRE_POLL_NS * 2);
            let mut mem = DmaMem::new(RAM, &mut self.ram, SRAM, &mut self.sram);
            self.mac.tick(&mut mem);
        }

        fn put32(&mut self, addr: u32, v: u32) {
            let o = (addr - RAM) as usize;
            self.ram[o..o + 4].copy_from_slice(&v.to_le_bytes());
        }

        fn get32(&self, addr: u32) -> u32 {
            let o = (addr - RAM) as usize;
            u32::from_le_bytes(self.ram[o..o + 4].try_into().unwrap())
        }

        fn put(&mut self, addr: u32, data: &[u8]) {
            let o = (addr - RAM) as usize;
            self.ram[o..o + data.len()].copy_from_slice(data);
        }

        fn get(&self, addr: u32, len: usize) -> &[u8] {
            let o = (addr - RAM) as usize;
            &self.ram[o..o + len]
        }

        /// MAC address, rings of `tx` and `rx` descriptors and the usual enables.
        fn setup(&mut self, tx: u32, rx: u32) {
            self.w(MADR0, 0x0000_0200);
            self.w(LADR0, 0x0011_2233);
            for i in 0..tx {
                let last = if i == tx - 1 { TXDES0_EDOTR } else { 0 };
                self.put32(TX_RING + i * 16, last);
            }
            for i in 0..rx {
                let last = if i == rx - 1 { RXDES0_EDORR } else { 0 };
                self.put32(RX_RING + i * 16, last);
                self.put32(RX_RING + i * 16 + 12, RX_BUF + i * 0x800);
            }
            self.w(NPTXR_BADR, TX_RING);
            self.w(RXR_BADR, RX_RING);
            self.w(RBSR, 0x640);
            self.w(IER, 0x1fff);
            self.w(
                MACCR,
                MACCR_TXDMA_EN
                    | MACCR_RXDMA_EN
                    | MACCR_TXMAC_EN
                    | MACCR_RXMAC_EN
                    | MACCR_CRC_APD
                    | MACCR_RX_BROADPKT,
            );
        }

        fn queue_tx(&mut self, idx: u32, buf: u32, data: &[u8], flags: u32) {
            self.put(buf, data);
            let ring = TX_RING + idx * 16;
            let edotr = self.get32(ring) & TXDES0_EDOTR;
            self.put32(ring + 12, buf);
            self.put32(ring + 4, 0);
            self.put32(ring, TXDES0_OWN | edotr | flags | data.len() as u32);
        }
    }

    fn eth(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&dst);
        f.extend_from_slice(&src);
        f.extend_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(payload);
        if f.len() < 60 {
            f.resize(60, 0);
        }
        f
    }

    const PEER: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x02];

    #[test]
    fn reset_values_and_software_reset() {
        let mut rig = Rig::new();
        assert_eq!(rig.r(DBLAC), 0x0002_2500);
        assert_eq!(rig.r(RBSR), 0x640);
        assert_eq!(rig.r(PHYCR), 0xf);
        assert_eq!(rig.r(FCR), 0x400);
        rig.w(MADR0, 0x1234);
        rig.w(MACCR, MACCR_GMAC_MODE | MACCR_TXDMA_EN | MACCR_CRC_APD);
        rig.w(IER, 0x11);
        rig.w(MACCR, MACCR_SW_RST);
        // SW_RST self-clears; the speed bits survive, the rest is back to reset values.
        assert_eq!(rig.r(MACCR), MACCR_GMAC_MODE);
        assert_eq!(rig.r(MADR0), 0);
        assert_eq!(rig.r(IER), 0);
    }

    #[test]
    fn narrow_writes_keep_the_other_bytes() {
        let mut rig = Rig::new();
        rig.w(LADR0, 0x1122_3344);
        rig.mac.write(LADR0 as u64 + 1, Width::B1, 0xaa);
        assert_eq!(rig.r(LADR0), 0x1122_aa44);
        assert_eq!(rig.mac.read(LADR0 as u64 + 2, Width::B2), 0x1122);
    }

    #[test]
    fn isr_is_write_one_to_clear_and_drives_the_irq() {
        let mut rig = Rig::new();
        rig.mac.raise(INT_XPKT_ETH | INT_RPKT_BUF);
        rig.w(IER, INT_XPKT_ETH);
        assert!(rig.irq.level());
        rig.w(ISR, INT_RPKT_BUF);
        assert_eq!(rig.r(ISR), INT_XPKT_ETH);
        assert!(rig.irq.level());
        rig.w(ISR, INT_XPKT_ETH);
        assert_eq!(rig.r(ISR), 0);
        assert!(!rig.irq.level());
        rig.w(IER, 0);
        rig.mac.raise(INT_XPKT_ETH);
        rig.w(IER, 0);
        assert!(!rig.irq.level());
    }

    #[test]
    fn old_mdio_interface_reads_and_writes_the_phy() {
        let mut rig = Rig::new();
        // PHYAD 0, REGAD 2, MIIRD.
        rig.w(PHYCR, (2 << 21) | (1 << 26) | 0xf);
        assert_eq!(rig.r(PHYCR) & (1 << 26), 0);
        assert_eq!(rig.r(PHYDATA) >> 16, 0x001c);
        rig.w(PHYCR, (3 << 21) | (1 << 26) | 0xf);
        assert_eq!(rig.r(PHYDATA) >> 16, 0xc915);
        // No PHY at address 1.
        rig.w(PHYCR, (1 << 16) | (2 << 21) | (1 << 26));
        assert_eq!(rig.r(PHYDATA) >> 16, 0xffff);
        // Write the advertisement register, read it back.
        rig.w(PHYDATA, 0x0141);
        rig.w(PHYCR, (4 << 21) | (1 << 27));
        assert_eq!(rig.r(PHYCR) & (1 << 27), 0);
        rig.w(PHYCR, (4 << 21) | (1 << 26));
        assert_eq!(rig.r(PHYDATA) >> 16, 0x0141);
    }

    #[test]
    fn new_mdio_interface_reads_and_writes_the_phy() {
        let mut rig = Rig::new();
        rig.w(FEAR, FEAR_NEW_MDIO);
        assert_eq!(rig.r(FEAR), 0x8000_0100);
        // FIRE, clause 22, read, PHYAD 0, REGAD 3.
        rig.w(PHYCR, (1 << 15) | (1 << 12) | (2 << 10) | 3);
        assert_eq!(rig.r(PHYCR) & (1 << 15), 0);
        assert_eq!(rig.r(PHYDATA) & 0xffff, 0xc915);
        // Write ANAR = 0x0101 at PHYAD 0.
        rig.w(
            PHYCR,
            (0x0101 << 16) | (1 << 15) | (1 << 12) | (1 << 10) | 4,
        );
        rig.w(PHYCR, (1 << 15) | (1 << 12) | (2 << 10) | 4);
        assert_eq!(rig.r(PHYDATA) & 0xffff, 0x0101);
        // Clause 45 reads find nothing.
        rig.w(PHYCR, (1 << 15) | (3 << 10));
        assert_eq!(rig.r(PHYDATA) & 0xffff, 0xffff);
    }

    #[test]
    fn mac_without_phy_reads_mdio_as_floating() {
        let mut mac = Ftgmac100::new(Clock::new(), Line::new());
        mac.write(PHYCR as u64, Width::B4, (2 << 21) | (1 << 26));
        assert_eq!(mac.read(PHYDATA as u64, Width::B4) >> 16, 0xffff);
    }

    #[test]
    fn phy_link_follows_the_wire() {
        let mut rig = Rig::new();
        let bmsr = |rig: &mut Rig| {
            rig.w(PHYCR, (1 << 21) | (1 << 26));
            rig.r(PHYDATA) >> 16
        };
        assert_eq!(bmsr(&mut rig) & 4, 4);
        rig.wire.set_link_up(false);
        assert_eq!(bmsr(&mut rig) & 4, 0);
        // A drop nobody read while it lasted stays latched until the next read.
        rig.wire.set_link_up(true);
        rig.tick();
        rig.wire.set_link_up(false);
        rig.tick();
        rig.wire.set_link_up(true);
        rig.tick();
        assert_eq!(bmsr(&mut rig) & 4, 0);
        assert_eq!(bmsr(&mut rig) & 4, 4);
        rig.w(PHYCR, (0x11 << 21) | (1 << 26));
        assert_eq!(rig.r(PHYDATA) >> 16, 0xbc00);
    }

    #[test]
    fn link_change_raises_physts_chg() {
        let mut rig = Rig::new();
        rig.wire.set_link_up(false);
        rig.tick();
        assert_eq!(rig.r(ISR) & INT_PHYSTS_CHG, INT_PHYSTS_CHG);
    }

    #[test]
    fn transmitted_frame_reaches_the_wire() {
        let mut rig = Rig::new();
        rig.setup(4, 4);
        let frame = eth([0xff; 6], MAC_ADDR, 0x0806, &[1, 2, 3, 4]);
        rig.queue_tx(0, TX_BUF, &frame, TXDES0_FTS | TXDES0_LTS);
        rig.put32(TX_RING + 4, TXDES1_TXIC);
        rig.w(NPTXPD, 1);
        // Nothing moves until the engine runs.
        assert_eq!(rig.wire.tx_count(), 0);
        rig.tick();
        assert_eq!(rig.wire.pop_tx().as_deref(), Some(frame.as_slice()));
        assert_eq!(rig.get32(TX_RING) & TXDES0_OWN, 0);
        assert_eq!(rig.r(ISR) & INT_XPKT_ETH, INT_XPKT_ETH);
        assert!(rig.irq.level());
        assert_eq!(rig.r(NPTXR_PTR), TX_RING + 16);
        assert_eq!(rig.r(TXCNT_PKT_OUT), 1);
        assert_eq!(rig.r(MACSR) & MACSR_TPKT_OK, MACSR_TPKT_OK);
        // The next descriptor is software's: the poll reports it.
        assert_eq!(rig.r(ISR) & INT_NO_NPTXBUF, INT_NO_NPTXBUF);
    }

    #[test]
    fn tx_ring_wraps_at_edotr() {
        let mut rig = Rig::new();
        rig.setup(2, 2);
        for round in 0..3u8 {
            for idx in 0..2u32 {
                let f = eth(PEER, MAC_ADDR, 0x0800, &[round, idx as u8]);
                rig.queue_tx(idx, TX_BUF + idx * 0x800, &f, TXDES0_FTS | TXDES0_LTS);
            }
            rig.w(NPTXPD, 1);
            rig.tick();
            assert_eq!(rig.wire.tx_count(), 2, "round {round}");
            assert_eq!(rig.r(NPTXR_PTR), TX_RING, "wrapped back to the ring base");
            while rig.wire.pop_tx().is_some() {}
        }
    }

    #[test]
    fn multi_descriptor_frame_is_joined_and_padded() {
        let mut rig = Rig::new();
        rig.setup(4, 4);
        let head = [PEER, MAC_ADDR].concat();
        rig.queue_tx(0, TX_BUF, &head, TXDES0_FTS);
        rig.queue_tx(1, TX_BUF + 0x100, &[0x08, 0x00, 0xaa], TXDES0_LTS);
        rig.w(NPTXPD, 1);
        rig.tick();
        let sent = rig.wire.pop_tx().unwrap();
        // CRC_APD pads to the 60 byte minimum.
        assert_eq!(sent.len(), 60);
        assert_eq!(
            &sent[..15],
            &[head.as_slice(), &[0x08, 0x00, 0xaa]].concat()[..]
        );
        assert_eq!(rig.wire.tx_count(), 0);
        assert_eq!(rig.get32(TX_RING + 16) & TXDES0_OWN, 0);
    }

    #[test]
    fn software_supplied_fcs_is_not_sent_to_the_wire() {
        let mut rig = Rig::new();
        rig.setup(2, 2);
        rig.w(MACCR, rig.mac.maccr() & !MACCR_CRC_APD);
        let mut f = eth(PEER, MAC_ADDR, 0x0800, &[7; 20]);
        let fcs = crc32(&f).to_le_bytes();
        f.extend_from_slice(&fcs);
        rig.queue_tx(0, TX_BUF, &f, TXDES0_FTS | TXDES0_LTS);
        rig.w(NPTXPD, 1);
        rig.tick();
        assert_eq!(rig.wire.pop_tx().unwrap(), f[..f.len() - 4]);
    }

    #[test]
    fn transmit_needs_dma_mac_and_ownership() {
        let mut rig = Rig::new();
        rig.setup(2, 2);
        let f = eth(PEER, MAC_ADDR, 0x0800, &[1]);
        rig.queue_tx(0, TX_BUF, &f, TXDES0_FTS | TXDES0_LTS);
        rig.w(MACCR, rig.mac.maccr() & !MACCR_TXMAC_EN);
        rig.w(NPTXPD, 1);
        rig.tick();
        assert_eq!(rig.wire.tx_count(), 0);
        assert_ne!(rig.get32(TX_RING) & TXDES0_OWN, 0);
        rig.w(MACCR, rig.mac.maccr() | MACCR_TXMAC_EN);
        rig.w(NPTXPD, 1);
        rig.tick();
        assert_eq!(rig.wire.tx_count(), 1);
    }

    #[test]
    fn auto_poll_sends_without_a_demand() {
        let mut rig = Rig::new();
        rig.setup(2, 2);
        rig.w(APTC, 1 << 8);
        let f = eth(PEER, MAC_ADDR, 0x0800, &[1]);
        rig.queue_tx(0, TX_BUF, &f, TXDES0_FTS | TXDES0_LTS);
        rig.tick();
        assert_eq!(rig.wire.tx_count(), 1);
    }

    #[test]
    fn high_priority_ring_needs_hptxr_en() {
        let mut rig = Rig::new();
        rig.setup(2, 2);
        let hp_ring = RAM + 0x3000;
        rig.put32(hp_ring, TXDES0_EDOTR);
        rig.w(HPTXR_BADR, hp_ring);
        let f = eth(PEER, MAC_ADDR, 0x0800, &[9]);
        rig.put(TX_BUF, &f);
        rig.put32(hp_ring + 12, TX_BUF);
        rig.put32(
            hp_ring,
            TXDES0_OWN | TXDES0_EDOTR | TXDES0_FTS | TXDES0_LTS | f.len() as u32,
        );
        rig.w(HPTXPD, 1);
        rig.tick();
        assert_eq!(rig.wire.tx_count(), 0);
        rig.w(MACCR, rig.mac.maccr() | MACCR_HPTXR_EN);
        rig.w(HPTXPD, 1);
        rig.tick();
        assert_eq!(rig.wire.tx_count(), 1);
        assert_eq!(rig.r(HPTXR_PTR), hp_ring);
    }

    #[test]
    fn tx_checksum_offload_fills_ip_and_udp() {
        let mut rig = Rig::new();
        rig.setup(2, 2);
        let mut ip = vec![
            0x45, 0, 0, 32, 0, 1, 0x40, 0, 64, 17, 0, 0, 10, 0, 2, 15, 10, 0, 2, 2,
        ];
        ip.extend_from_slice(&[0, 68, 0, 67, 0, 12, 0, 0, 1, 2, 3, 4]);
        let f = eth(PEER, MAC_ADDR, 0x0800, &ip);
        rig.queue_tx(0, TX_BUF, &f, TXDES0_FTS | TXDES0_LTS);
        rig.put32(TX_RING + 4, TXDES1_IPCS | TXDES1_UDPCS);
        rig.w(NPTXPD, 1);
        rig.tick();
        let sent = rig.wire.pop_tx().unwrap();
        assert_eq!(
            fold(ones_sum(&sent[14..34], 0)),
            0xffff,
            "IP header checksum"
        );
        let udp_sum = ones_sum(&sent[34..46], l4_pseudo_sum(&sent, 14, 17, 12));
        assert_eq!(fold(udp_sum), 0xffff, "UDP checksum");
    }

    #[test]
    fn vlan_tag_is_inserted_on_transmit() {
        let mut rig = Rig::new();
        rig.setup(2, 2);
        let f = eth(PEER, MAC_ADDR, 0x0800, &[1, 2, 3]);
        rig.queue_tx(0, TX_BUF, &f, TXDES0_FTS | TXDES0_LTS);
        rig.put32(TX_RING + 4, TXDES1_INS_VLAN | 0x2005);
        rig.w(NPTXPD, 1);
        rig.tick();
        let sent = rig.wire.pop_tx().unwrap();
        assert_eq!(&sent[12..18], &[0x81, 0x00, 0x20, 0x05, 0x08, 0x00]);
    }

    #[test]
    fn received_frame_lands_in_the_ring_with_an_interrupt() {
        let mut rig = Rig::new();
        rig.setup(2, 4);
        rig.w(ITC, 1 << 4);
        rig.w(RXPD, 1);
        let frame = eth(MAC_ADDR, PEER, 0x0806, &[0x11, 0x22, 0x33]);
        rig.wire.push_rx(frame.clone());
        rig.tick();

        let d0 = rig.get32(RX_RING);
        assert_ne!(d0 & RXDES0_RDY, 0);
        assert_eq!(d0 & (RXDES0_FRS | RXDES0_LRS), RXDES0_FRS | RXDES0_LRS);
        // VDBC counts the appended FCS.
        assert_eq!(d0 & 0x3fff, frame.len() as u32 + 4);
        assert_eq!(rig.get32(RX_RING + 8), 0x0806);
        assert_eq!(rig.get(RX_BUF, frame.len()), frame.as_slice());
        assert_eq!(
            rig.get(RX_BUF + frame.len() as u32, 4),
            crc32(&frame).to_le_bytes()
        );
        assert_eq!(rig.r(ISR) & (INT_RPKT_BUF | INT_RPKT_FIFO), 3);
        assert!(rig.irq.level());
        assert_eq!(rig.r(RXR_PTR), RX_RING + 16);
        assert_eq!(rig.r(RXCNT_PKT_WR), 1);
    }

    #[test]
    fn rx_ring_wraps_and_reports_exhaustion_once() {
        let mut rig = Rig::new();
        rig.setup(2, 2);
        rig.w(ITC, 1 << 4);
        let frame = |n: u8| eth(MAC_ADDR, PEER, 0x0800, &[n]);
        for n in 0..3 {
            rig.wire.push_rx(frame(n));
        }
        rig.tick();
        // Two descriptors filled, the third frame waits in the FIFO.
        assert_ne!(rig.get32(RX_RING) & RXDES0_RDY, 0);
        assert_ne!(rig.get32(RX_RING + 16) & RXDES0_RDY, 0);
        assert_eq!(rig.get32(RX_RING + 16) & RXDES0_EDORR, RXDES0_EDORR);
        assert_eq!(rig.r(RXR_PTR), RX_RING);
        assert_eq!(rig.r(ISR) & INT_NO_RXBUF, INT_NO_RXBUF);
        rig.w(ISR, INT_NO_RXBUF);
        rig.tick();
        rig.tick();
        assert_eq!(rig.r(ISR) & INT_NO_RXBUF, 0, "reported once per stall");

        // Software releases the first descriptor and polls: the frame goes in.
        rig.put32(RX_RING, 0);
        rig.w(RXPD, 1);
        rig.tick();
        assert_eq!(rig.get(RX_BUF + 14, 1), &[2]);
        assert_eq!(rig.r(RXR_PTR), RX_RING + 16);
    }

    #[test]
    fn large_frame_spans_descriptors_by_rbsr() {
        let mut rig = Rig::new();
        rig.setup(2, 4);
        rig.w(RBSR, 600);
        let frame = eth(MAC_ADDR, PEER, 0x0800, &[0x5a; 1200]);
        rig.wire.push_rx(frame.clone());
        rig.tick();
        let sizes: Vec<u32> = (0..3)
            .map(|i| rig.get32(RX_RING + i * 16) & 0x3fff)
            .collect();
        // 14 + 1200 + 4 FCS = 1218 bytes.
        assert_eq!(sizes, [600, 600, 18]);
        let d0 = rig.get32(RX_RING);
        assert_eq!(d0 & (RXDES0_FRS | RXDES0_LRS), RXDES0_FRS);
        assert_eq!(rig.get32(RX_RING + 16) & (RXDES0_FRS | RXDES0_LRS), 0);
        assert_eq!(
            rig.get32(RX_RING + 32) & (RXDES0_FRS | RXDES0_LRS),
            RXDES0_LRS
        );
        assert_eq!(rig.get(RX_BUF + 0x800, 600), &frame[600..1200]);
    }

    #[test]
    fn destination_filtering_follows_maccr() {
        let mut rig = Rig::new();
        rig.setup(2, 8);
        rig.w(MACCR, rig.mac.maccr() & !MACCR_RX_BROADPKT);
        let other = eth([0x02, 0, 0, 0, 0, 0x99], PEER, 0x0800, &[1]);
        let bcast = eth([0xff; 6], PEER, 0x0806, &[2]);
        let mcast = eth([0x01, 0x00, 0x5e, 0, 0, 1], PEER, 0x0800, &[3]);
        let ours = eth(MAC_ADDR, PEER, 0x0800, &[4]);
        for f in [&other, &bcast, &mcast, &ours] {
            rig.wire.push_rx(f.clone());
        }
        rig.tick();
        assert_eq!(rig.r(RXCNT_PKT_WR), 1, "only the unicast frame passes");

        // Broadcast enable, then multicast through the hash table, then promiscuous.
        rig.w(MACCR, rig.mac.maccr() | MACCR_RX_BROADPKT);
        rig.wire.push_rx(bcast.clone());
        rig.wire.push_rx(mcast.clone());
        rig.tick();
        assert_eq!(rig.r(RXCNT_PKT_WR), 2);
        let idx = hash_index(&mcast[..6]);
        rig.w(if idx < 32 { MAHT0 } else { MAHT1 }, 1 << (idx % 32));
        rig.w(MACCR, rig.mac.maccr() | MACCR_HT_EN);
        rig.wire.push_rx(mcast.clone());
        rig.wire.push_rx(other.clone());
        rig.tick();
        assert_eq!(rig.r(RXCNT_PKT_WR), 3, "hash hit, unicast still filtered");
        rig.w(MACCR, rig.mac.maccr() | MACCR_RX_ALL);
        rig.wire.push_rx(other.clone());
        rig.tick();
        assert_eq!(rig.r(RXCNT_PKT_WR), 4);
    }

    #[test]
    fn extra_address_filters_use_their_enable_bit() {
        let mut rig = Rig::new();
        rig.setup(2, 4);
        let alt = [0x02, 0, 0, 0xaa, 0xbb, 0xcc];
        rig.w(0x78, 0x0200);
        rig.w(0x7c, 0x00aa_bbcc);
        rig.wire.push_rx(eth(alt, PEER, 0x0800, &[1]));
        rig.tick();
        assert_eq!(rig.r(RXCNT_PKT_WR), 0, "enable bit clear");
        rig.w(0x78, 0x8000_0200);
        rig.wire.push_rx(eth(alt, PEER, 0x0800, &[1]));
        rig.tick();
        assert_eq!(rig.r(RXCNT_PKT_WR), 1);
        // MADR0 bit 31 disables address #0.
        rig.w(MADR0, 0x8000_0200);
        rig.wire.push_rx(eth(MAC_ADDR, PEER, 0x0800, &[1]));
        rig.tick();
        assert_eq!(rig.r(RXCNT_PKT_WR), 1);
    }

    #[test]
    fn runts_are_dropped_unless_rx_runt_is_set() {
        let mut rig = Rig::new();
        rig.setup(2, 4);
        let mut short = eth(MAC_ADDR, PEER, 0x0800, &[1]);
        short.truncate(40);
        rig.wire.push_rx(short.clone());
        rig.tick();
        assert_eq!(rig.r(RXCNT_PKT_WR), 0);
        assert_eq!(rig.r(MACSR) & MACSR_RUNT, MACSR_RUNT);
        rig.w(MACCR, rig.mac.maccr() | MACCR_RX_RUNT);
        rig.wire.push_rx(short);
        rig.tick();
        assert_eq!(rig.r(RXCNT_PKT_WR), 1);
        assert_ne!(rig.get32(RX_RING) & RXDES0_RUNT, 0);
    }

    #[test]
    fn rx_vlan_tag_is_stripped_into_the_descriptor() {
        let mut rig = Rig::new();
        rig.setup(2, 4);
        rig.w(MACCR, rig.mac.maccr() | MACCR_RM_VLAN);
        let mut tagged = [MAC_ADDR, PEER].concat();
        tagged.extend_from_slice(&[0x81, 0x00, 0x20, 0x05, 0x08, 0x06]);
        tagged.resize(64, 0);
        rig.wire.push_rx(tagged);
        rig.tick();
        let d1 = rig.get32(RX_RING + 4);
        assert_eq!(d1 & RXDES1_VLAN_AVA, RXDES1_VLAN_AVA);
        assert_eq!(d1 & 0xffff, 0x2005);
        assert_eq!(rig.get32(RX_RING + 8), 0x0806);
        assert_eq!(rig.get(RX_BUF + 12, 2), &[0x08, 0x06]);
    }

    #[test]
    fn rx_checksum_status_is_reported() {
        let mut rig = Rig::new();
        rig.setup(2, 4);
        let mut ip = vec![
            0x45, 0, 0, 32, 0, 1, 0x40, 0, 64, 17, 0, 0, 10, 0, 2, 2, 10, 0, 2, 15,
        ];
        ip.extend_from_slice(&[0, 67, 0, 68, 0, 12, 0, 0, 1, 2, 3, 4]);
        let mut f = eth(MAC_ADDR, PEER, 0x0800, &ip);
        tx_checksum_offload(&mut f, true, true, false);
        rig.wire.push_rx(f.clone());
        f[34 + 8] ^= 0xff;
        rig.wire.push_rx(f);
        rig.tick();
        let good = rig.get32(RX_RING + 4);
        assert_eq!(good & (3 << 20), 3 << 20, "UDP/IP");
        assert_eq!(
            good & (RXDES1_IPCS_FAIL | RXDES1_UDPCS_FAIL | RXDES1_TCPCS_FAIL),
            0
        );
        assert_ne!(good & RXDES1_DF, 0);
        let bad = rig.get32(RX_RING + 16 + 4);
        assert_eq!(bad & RXDES1_UDPCS_FAIL, RXDES1_UDPCS_FAIL);
    }

    #[test]
    fn rx_stays_in_the_fifo_until_rxdma_is_enabled() {
        let mut rig = Rig::new();
        rig.setup(2, 4);
        rig.w(MACCR, rig.mac.maccr() & !MACCR_RXDMA_EN);
        rig.wire.push_rx(eth(MAC_ADDR, PEER, 0x0800, &[1]));
        rig.tick();
        assert_eq!(rig.get32(RX_RING) & RXDES0_RDY, 0);
        assert_eq!(rig.r(RXCNT_PKT_IN), 1);
        rig.w(MACCR, rig.mac.maccr() | MACCR_RXDMA_EN);
        rig.tick();
        assert_ne!(rig.get32(RX_RING) & RXDES0_RDY, 0);
    }

    #[test]
    fn rx_without_rxmac_is_lost_on_the_wire() {
        let mut rig = Rig::new();
        rig.setup(2, 4);
        rig.w(MACCR, rig.mac.maccr() & !MACCR_RXMAC_EN);
        rig.wire.push_rx(eth(MAC_ADDR, PEER, 0x0800, &[1]));
        rig.tick();
        rig.w(MACCR, rig.mac.maccr() | MACCR_RXMAC_EN);
        rig.tick();
        assert_eq!(rig.r(RXCNT_PKT_WR), 0);
    }

    #[test]
    fn fifo_overflow_loses_packets() {
        let mut rig = Rig::new();
        rig.setup(2, 1);
        // One descriptor, taken by the first frame; the rest pile up and overflow.
        for n in 0..16 {
            rig.wire.push_rx(eth(MAC_ADDR, PEER, 0x0800, &[n; 1000]));
        }
        rig.tick();
        rig.tick();
        assert_eq!(rig.r(ISR) & INT_RPKT_LOST, INT_RPKT_LOST);
        assert_eq!(rig.r(MACSR) & MACSR_RPKT_LOST, MACSR_RPKT_LOST);
    }

    #[test]
    fn loopback_feeds_transmit_back_into_receive() {
        let mut rig = Rig::new();
        rig.setup(2, 4);
        rig.w(FEAR, FEAR_LOOPBACK);
        let f = eth(MAC_ADDR, MAC_ADDR, 0x88b5, &[1, 2]);
        rig.queue_tx(0, TX_BUF, &f, TXDES0_FTS | TXDES0_LTS);
        rig.w(NPTXPD, 1);
        rig.tick();
        assert_eq!(rig.wire.tx_count(), 0);
        assert_eq!(rig.get(RX_BUF, f.len()), f.as_slice());
    }

    #[test]
    fn interrupt_mitigation_counts_packets() {
        let mut rig = Rig::new();
        rig.setup(4, 4);
        rig.w(ITC, (2 << 12) | (2 << 4));
        for i in 0..2u32 {
            rig.queue_tx(
                i,
                TX_BUF + i * 0x100,
                &eth(PEER, MAC_ADDR, 0x0800, &[1]),
                TXDES0_FTS | TXDES0_LTS,
            );
        }
        rig.put32(TX_RING + 4, TXDES1_TXIC);
        rig.w(NPTXPD, 1);
        // First packet only, second descriptor not yet owned.
        rig.put32(TX_RING + 16, rig.get32(TX_RING + 16) & !TXDES0_OWN);
        rig.tick();
        assert_eq!(
            rig.r(ISR) & INT_XPKT_ETH,
            0,
            "one packet is below TXINT_THR"
        );
        rig.put32(TX_RING + 16, rig.get32(TX_RING + 16) | TXDES0_OWN);
        rig.w(NPTXPD, 1);
        rig.tick();
        assert_eq!(rig.r(ISR) & INT_XPKT_ETH, INT_XPKT_ETH);
    }

    #[test]
    fn interrupt_mitigation_timer_flushes_a_partial_batch() {
        let mut rig = Rig::new();
        rig.setup(4, 4);
        // Threshold of 4 packets, 1 time unit wait.
        rig.w(ITC, (4 << 12) | (1 << 8));
        rig.queue_tx(
            0,
            TX_BUF,
            &eth(PEER, MAC_ADDR, 0x0800, &[1]),
            TXDES0_FTS | TXDES0_LTS,
        );
        rig.w(NPTXPD, 1);
        rig.tick();
        assert_eq!(rig.r(ISR) & INT_XPKT_ETH, 0);
        rig.tick();
        assert_eq!(rig.r(ISR) & INT_XPKT_ETH, INT_XPKT_ETH);
    }

    #[test]
    fn descriptor_size_comes_from_dblac() {
        let mut rig = Rig::new();
        rig.setup(4, 4);
        // 32-byte transmit descriptors.
        rig.w(DBLAC, 0x0004_2500);
        rig.put32(TX_RING + 32, TXDES0_EDOTR);
        rig.queue_tx(
            0,
            TX_BUF,
            &eth(PEER, MAC_ADDR, 0x0800, &[1]),
            TXDES0_FTS | TXDES0_LTS,
        );
        rig.w(NPTXPD, 1);
        rig.tick();
        assert_eq!(rig.r(NPTXR_PTR), TX_RING + 32);
    }

    #[test]
    fn bad_descriptor_address_raises_ahb_error() {
        let mut rig = Rig::new();
        rig.setup(2, 2);
        rig.w(NPTXR_BADR, 0x4000_0000);
        rig.w(NPTXPD, 1);
        rig.tick();
        assert_eq!(rig.r(ISR) & INT_AHB_ERR, INT_AHB_ERR);
    }

    #[test]
    fn descriptors_may_live_in_sram() {
        let mut rig = Rig::new();
        rig.setup(2, 2);
        rig.w(NPTXR_BADR, SRAM + 0x100);
        let desc = (0x100usize, TX_BUF);
        rig.put(TX_BUF, &eth(PEER, MAC_ADDR, 0x0800, &[1]));
        rig.sram[desc.0 + 12..desc.0 + 16].copy_from_slice(&desc.1.to_le_bytes());
        let d0 = TXDES0_OWN | TXDES0_EDOTR | TXDES0_FTS | TXDES0_LTS | 60;
        rig.sram[desc.0..desc.0 + 4].copy_from_slice(&d0.to_le_bytes());
        rig.w(NPTXPD, 1);
        rig.tick();
        assert_eq!(rig.wire.tx_count(), 1);
    }

    #[test]
    fn held_in_reset_registers_are_frozen_and_dma_stops() {
        let mut rig = Rig::new();
        rig.setup(2, 2);
        rig.mac.assert_reset();
        rig.mac.set_power(true, false);
        rig.w(MADR0, 0x1234);
        assert_eq!(rig.r(MADR0), 0);
        rig.mac.set_power(false, false);
        rig.setup(2, 2);
        rig.queue_tx(
            0,
            TX_BUF,
            &eth(PEER, MAC_ADDR, 0x0800, &[1]),
            TXDES0_FTS | TXDES0_LTS,
        );
        rig.w(NPTXPD, 1);
        rig.mac.set_power(false, true);
        rig.tick();
        assert_eq!(rig.wire.tx_count(), 0, "clock stopped");
        rig.mac.set_power(false, false);
        rig.tick();
        assert_eq!(rig.wire.tx_count(), 1);
    }

    #[test]
    fn hash_index_matches_the_linux_driver() {
        // ether_crc_le over 01:00:5e:00:00:01, bits 7:2 inverted (ftgmac100_set_rx_mode).
        let addr = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];
        let mut crc = !0u32;
        for b in addr {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        assert_eq!(hash_index(&addr), !(crc >> 2) & 0x3f);
    }

    #[test]
    fn crc32_matches_the_ieee_check_value() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn state_round_trips_through_a_snapshot() {
        let mut rig = Rig::new();
        rig.setup(4, 4);
        rig.w(PHYCR, (4 << 21) | (1 << 27));
        rig.w(PHYDATA, 0x0141);
        rig.w(PHYCR, (4 << 21) | (1 << 27));
        rig.queue_tx(
            0,
            TX_BUF,
            &eth(PEER, MAC_ADDR, 0x0800, &[1]),
            TXDES0_FTS | TXDES0_LTS,
        );
        rig.w(NPTXPD, 1);
        rig.tick();
        let mut buf = Vec::new();
        rig.mac.save_state(&mut buf);
        let mut other = Rig::new();
        let mut d = buf.as_slice();
        other.mac.load_state(&mut d).unwrap();
        assert!(d.is_empty());
        assert_eq!(other.r(NPTXR_BADR), TX_RING);
        assert_eq!(other.r(NPTXR_PTR), TX_RING + 16);
        assert_eq!(other.r(MADR0), 0x200);
        other.w(PHYCR, (4 << 21) | (1 << 26));
        assert_eq!(other.r(PHYDATA) >> 16, 0x0141);
    }
}
