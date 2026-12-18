//! AST2500 MAC1 on the NC-SI sideband of a host NIC, driven the way firmware does: control
//! packets through descriptor rings, then DHCP through the channel the NC-SI model enabled.

use femu_arm::{MemAccess, Soc};
use femu_aspeed::{Ast2500, SDRAM_BASE};
use femu_bus::{Clock, Width};
use femu_net::{LoopbackWire, NcsiConfig, NcsiNic, PxeConfig, PxeWire, QueueWire, WireBackend};

const MAC1: u32 = 0x1e66_0000;
const TX_RING: u32 = SDRAM_BASE + 0x1_0000;
const RX_RING: u32 = SDRAM_BASE + 0x2_0000;
const TX_BUF: u32 = SDRAM_BASE + 0x3_0000;
const RX_BUF: u32 = SDRAM_BASE + 0x4_0000;
const BUF_STRIDE: u32 = 0x800;
const RING_LEN: u32 = 8;
const BMC_MAC: [u8; 6] = [0xd8, 0x5e, 0xd3, 0x12, 0x3f, 0x14];

struct Bmc {
    soc: Ast2500,
    clock: Clock,
    tx: u32,
    rx: u32,
}

impl Bmc {
    fn new(wires: Vec<Box<dyn WireBackend>>) -> Self {
        let clock = Clock::new();
        let mut soc = Ast2500::mj11(
            vec![0xff; 4096],
            None,
            clock.clone(),
            Box::new(std::io::sink()),
            None,
            None,
        );
        soc.mac1
            .attach_wire(Box::new(NcsiNic::new(NcsiConfig::default(), wires)));
        let mut bmc = Self {
            soc,
            clock,
            tx: 0,
            rx: 0,
        };
        bmc.bring_up();
        bmc
    }

    fn write(&mut self, addr: u32, value: u32) {
        let hit = self
            .soc
            .memory(
                addr,
                MemAccess {
                    write: true,
                    fetch: false,
                },
            )
            .expect("mapped");
        hit.device.write(hit.offset, Width::B4, u64::from(value));
    }

    fn put32(&mut self, addr: u32, v: u32) {
        let o = (addr - SDRAM_BASE) as usize;
        self.soc.sdram.as_mut_slice()[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn get32(&mut self, addr: u32) -> u32 {
        let o = (addr - SDRAM_BASE) as usize;
        u32::from_le_bytes(self.soc.sdram.as_mut_slice()[o..o + 4].try_into().unwrap())
    }

    fn run(&mut self) {
        self.clock.advance(50_000);
        self.soc.tick();
    }

    /// RMII/100 Mbit, as the firmware sets the MAC for NC-SI: no PHY, no gigabit.
    fn bring_up(&mut self) {
        for i in 0..RING_LEN {
            let last = if i == RING_LEN - 1 { 1 << 30 } else { 0 };
            self.put32(TX_RING + i * 16, last);
            self.put32(RX_RING + i * 16, last);
            self.put32(RX_RING + i * 16 + 12, RX_BUF + i * BUF_STRIDE);
        }
        self.write(
            MAC1 + 0x08,
            u32::from(BMC_MAC[0]) << 8 | u32::from(BMC_MAC[1]),
        );
        self.write(
            MAC1 + 0x0c,
            u32::from_be_bytes(BMC_MAC[2..6].try_into().unwrap()),
        );
        self.write(MAC1 + 0x20, TX_RING);
        self.write(MAC1 + 0x24, RX_RING);
        self.write(MAC1 + 0x4c, 0x640);
        // TXDMA | RXDMA | TXMAC | RXMAC | CRC_APD | SPEED_100 | FULLDUP | broadcast | multicast
        self.write(
            MAC1 + 0x50,
            0xf | 1 << 10 | 1 << 19 | 1 << 8 | 1 << 17 | 1 << 16,
        );
    }

    fn send(&mut self, frame: &[u8]) {
        let slot = self.tx % RING_LEN;
        let buf = TX_BUF + slot * BUF_STRIDE;
        let o = (buf - SDRAM_BASE) as usize;
        self.soc.sdram.as_mut_slice()[o..o + frame.len()].copy_from_slice(frame);
        let last = if slot == RING_LEN - 1 { 1 << 30 } else { 0 };
        self.put32(TX_RING + slot * 16 + 12, buf);
        self.put32(
            TX_RING + slot * 16,
            1 << 31 | last | 1 << 29 | 1 << 28 | frame.len() as u32,
        );
        self.tx += 1;
        self.write(MAC1 + 0x18, 1);
    }

    /// The next frame the MAC delivered, if any.
    fn recv(&mut self) -> Option<Vec<u8>> {
        for _ in 0..4 {
            self.run();
            let slot = self.rx % RING_LEN;
            let d0 = self.get32(RX_RING + slot * 16);
            if d0 & 1 << 31 != 0 {
                let len = (d0 & 0x3fff) as usize;
                let o = (RX_BUF + slot * BUF_STRIDE - SDRAM_BASE) as usize;
                let frame = self.soc.sdram.as_mut_slice()[o..o + len].to_vec();
                // Give the descriptor back to the MAC.
                let last = if slot == RING_LEN - 1 { 1 << 30 } else { 0 };
                self.put32(RX_RING + slot * 16, last);
                self.rx += 1;
                self.write(MAC1 + 0x1c, 1);
                return Some(frame);
            }
        }
        None
    }

    /// Sends an NC-SI command and returns the response code, reason and data. A zero
    /// checksum is valid (DSP0222 8.2.2.3).
    fn command(&mut self, iid: u8, typ: u8, channel: u8, payload: &[u8]) -> (u16, u16, Vec<u8>) {
        let mut f = vec![0xff; 12];
        f.extend_from_slice(&[0x88, 0xf8, 0, 1, 0, iid, typ, channel]);
        f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        f.extend_from_slice(&[0; 8]);
        f.extend_from_slice(payload);
        f.resize(f.len().next_multiple_of(4) + 4, 0);
        f.resize(f.len().max(60), 0);
        self.send(&f);
        let frame = self.recv().expect("NC-SI response");
        assert_eq!(&frame[12..14], &[0x88, 0xf8]);
        let p = &frame[14..];
        assert_eq!((p[3], p[4]), (iid, typ | 0x80));
        let len = usize::from(u16::from_be_bytes([p[6], p[7]]) & 0xfff);
        let body = &p[16..16 + len];
        (
            u16::from_be_bytes([body[0], body[1]]),
            u16::from_be_bytes([body[2], body[3]]),
            body[4..].to_vec(),
        )
    }
}

fn pxe_lan() -> Box<dyn WireBackend> {
    let mut lan = PxeConfig::new("", Vec::new());
    lan.server_ip = [10, 0, 3, 2];
    lan.client_ip = [10, 0, 3, 15];
    Box::new(PxeWire::new(lan))
}

fn dhcp_discover() -> Vec<u8> {
    let mut bootp = vec![0u8; 244];
    bootp[0] = 1;
    bootp[1] = 1;
    bootp[2] = 6;
    bootp[4..8].copy_from_slice(&0xcafe_f00du32.to_be_bytes());
    bootp[10] = 0x80;
    bootp[28..34].copy_from_slice(&BMC_MAC);
    bootp[236..240].copy_from_slice(&[99, 130, 83, 99]);
    bootp[240..244].copy_from_slice(&[53, 1, 1, 255]);
    let udp_len = 8 + bootp.len();
    let mut f = Vec::new();
    f.extend_from_slice(&[0xff; 6]);
    f.extend_from_slice(&BMC_MAC);
    f.extend_from_slice(&[0x08, 0x00, 0x45, 0x00]);
    f.extend_from_slice(&((20 + udp_len) as u16).to_be_bytes());
    f.extend_from_slice(&[0, 1, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255]);
    f.extend_from_slice(&68u16.to_be_bytes());
    f.extend_from_slice(&67u16.to_be_bytes());
    f.extend_from_slice(&(udp_len as u16).to_be_bytes());
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(&bootp);
    f
}

const PKG: u8 = 0x1f;

fn ok(r: &(u16, u16, Vec<u8>)) {
    assert_eq!((r.0, r.1), (0, 0), "{r:?}");
}

#[test]
fn mac1_finds_the_network_controller_and_gets_a_lease_through_it() {
    let mut bmc = Bmc::new(vec![pxe_lan()]);

    // Probe: select the package, clear the channel, read its identity.
    ok(&bmc.command(1, 0x01, PKG, &[0, 0, 0, 1]));
    ok(&bmc.command(2, 0x00, 0, &[]));
    let v = bmc.command(3, 0x15, 0, &[]);
    ok(&v);
    assert_eq!(&v.2[8..18], b"femu NC-SI");
    let c = bmc.command(4, 0x16, 0, &[]);
    ok(&c);
    assert_eq!(c.2[27], 1, "one channel");
    let l = bmc.command(5, 0x0a, 0, &[]);
    ok(&l);
    assert_eq!(
        u32::from_be_bytes(l.2[0..4].try_into().unwrap()) & 1,
        1,
        "LAN link up"
    );
    ok(&bmc.command(6, 0x02, PKG, &[]));

    // Before the channel is configured the DHCP request goes nowhere.
    bmc.send(&dhcp_discover());
    assert!(
        bmc.recv().is_none(),
        "nothing crosses an unconfigured channel"
    );

    // Configure: MAC filter, ARP and DHCP broadcasts, network TX, enable.
    ok(&bmc.command(10, 0x01, PKG, &[0, 0, 0, 1]));
    ok(&bmc.command(11, 0x00, 0, &[]));
    let mut sma = BMC_MAC.to_vec();
    sma.extend_from_slice(&[1, 1]);
    ok(&bmc.command(12, 0x0e, 0, &sma));
    ok(&bmc.command(13, 0x10, 0, &3u32.to_be_bytes()));
    ok(&bmc.command(14, 0x06, 0, &[]));
    ok(&bmc.command(15, 0x03, 0, &[]));

    // DHCP over the sideband: the lease comes from the LAN behind the NC.
    bmc.send(&dhcp_discover());
    let offer = bmc.recv().expect("OFFER through the NC-SI channel");
    assert_eq!(&offer[12..14], &[0x08, 0x00]);
    let bootp = &offer[42..];
    assert_eq!(bootp[0], 2);
    assert_eq!(&bootp[4..8], &0xcafe_f00du32.to_be_bytes());
    assert_eq!(&bootp[16..20], &[10, 0, 3, 15]);
}

#[test]
fn mac1_sees_link_changes_as_aens_and_the_lan_as_frames() {
    let lan = QueueWire::new();
    let mut bmc = Bmc::new(vec![Box::new(lan.clone()), Box::new(LoopbackWire::new())]);
    ok(&bmc.command(1, 0x01, PKG, &[0, 0, 0, 1]));
    for ch in 0..2 {
        ok(&bmc.command(2 + ch, 0x00, ch, &[]));
    }
    let c = bmc.command(4, 0x16, 1, &[]);
    assert_eq!(c.2[27], 2, "two channels");
    ok(&bmc.command(5, 0x08, 0, &[0, 0, 0, 0, 0, 0, 0, 1]));
    ok(&bmc.command(6, 0x03, 0, &[]));

    lan.set_link_up(false);
    let aen = bmc.recv().expect("link status change AEN");
    assert_eq!(&aen[12..14], &[0x88, 0xf8]);
    assert_eq!(
        (aen[14 + 3], aen[14 + 4], aen[14 + 5]),
        (0, 0xff, 0),
        "IID 0, AEN, channel 0"
    );
    assert_eq!(aen[14 + 19], 0, "link status change");
    assert_eq!(
        u32::from_be_bytes(aen[14 + 20..14 + 24].try_into().unwrap()) & 1,
        0,
        "down"
    );
    assert!(bmc.recv().is_none());
}
