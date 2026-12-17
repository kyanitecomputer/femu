//! AST2500 MAC2 driven the way firmware does: registers over MMIO, descriptor rings in
//! SDRAM, frames through an in-process DHCP server.

use femu_arm::{MemAccess, Soc};
use femu_aspeed::{Ast2500, SDRAM_BASE};
use femu_bus::{Clock, Width};
use femu_net::{PxeConfig, PxeWire};

const MAC2: u32 = 0x1e68_0000;
const SCU: u32 = 0x1e6e_2000;
const VIC: u32 = 0x1e6c_0000;
const TX_RING: u32 = SDRAM_BASE + 0x1_0000;
const RX_RING: u32 = SDRAM_BASE + 0x2_0000;
const TX_BUF: u32 = SDRAM_BASE + 0x3_0000;
const RX_BUF: u32 = SDRAM_BASE + 0x4_0000;
const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0xca, 0x1e, 0x01];

struct Bmc {
    soc: Ast2500,
    clock: Clock,
}

impl Bmc {
    fn new() -> Self {
        let clock = Clock::new();
        let mut soc = Ast2500::mj11(
            vec![0xff; 4096],
            None,
            clock.clone(),
            Box::new(std::io::sink()),
            None,
            None,
        );
        soc.mac2
            .attach_wire(Box::new(PxeWire::new(PxeConfig::new("", Vec::new()))));
        Self { soc, clock }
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

    fn read(&mut self, addr: u32) -> u32 {
        let hit = self
            .soc
            .memory(
                addr,
                MemAccess {
                    write: false,
                    fetch: false,
                },
            )
            .expect("mapped");
        hit.device.read(hit.offset, Width::B4) as u32
    }

    fn put32(&mut self, addr: u32, v: u32) {
        let o = (addr - SDRAM_BASE) as usize;
        self.soc.sdram.as_mut_slice()[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn get32(&mut self, addr: u32) -> u32 {
        let o = (addr - SDRAM_BASE) as usize;
        u32::from_le_bytes(self.soc.sdram.as_mut_slice()[o..o + 4].try_into().unwrap())
    }

    fn bytes(&mut self, addr: u32, len: usize) -> Vec<u8> {
        let o = (addr - SDRAM_BASE) as usize;
        self.soc.sdram.as_mut_slice()[o..o + len].to_vec()
    }

    fn run(&mut self) {
        self.clock.advance(50_000);
        self.soc.tick();
    }

    /// Mini driver bring-up: one TX and one RX descriptor, full-size buffers.
    fn bring_up(&mut self) {
        self.put32(TX_RING, 1 << 30);
        self.put32(RX_RING, 1 << 30);
        self.put32(RX_RING + 12, RX_BUF);
        self.write(
            MAC2 + 0x08,
            u32::from(CLIENT_MAC[0]) << 8 | u32::from(CLIENT_MAC[1]),
        );
        self.write(
            MAC2 + 0x0c,
            u32::from_be_bytes(CLIENT_MAC[2..6].try_into().unwrap()),
        );
        self.write(MAC2 + 0x20, TX_RING);
        self.write(MAC2 + 0x24, RX_RING);
        self.write(MAC2 + 0x4c, 0x640);
        self.write(MAC2 + 0x04, 0x11);
        // TXDMA | RXDMA | TXMAC | RXMAC | CRC_APD | GMAC_MODE | FULLDUP | broadcast
        self.write(MAC2 + 0x50, 0xf | 1 << 10 | 1 << 9 | 1 << 8 | 1 << 17);
        // Interrupt 3 (MAC2) on the VIC.
        self.write(VIC + 0x10, 1 << 3);
    }
}

fn dhcp_discover() -> Vec<u8> {
    let mut bootp = vec![0u8; 244];
    bootp[0] = 1;
    bootp[1] = 1;
    bootp[2] = 6;
    bootp[4..8].copy_from_slice(&0xcafe_f00du32.to_be_bytes());
    bootp[10] = 0x80; // broadcast reply
    bootp[28..34].copy_from_slice(&CLIENT_MAC);
    bootp[236..240].copy_from_slice(&[99, 130, 83, 99]);
    bootp[240..244].copy_from_slice(&[53, 1, 1, 255]);
    let udp_len = 8 + bootp.len();
    let mut f = Vec::new();
    f.extend_from_slice(&[0xff; 6]);
    f.extend_from_slice(&CLIENT_MAC);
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

#[test]
fn dhcp_lease_over_mac2_with_interrupt() {
    let mut bmc = Bmc::new();
    bmc.bring_up();

    let frame = dhcp_discover();
    let o = (TX_BUF - SDRAM_BASE) as usize;
    bmc.soc.sdram.as_mut_slice()[o..o + frame.len()].copy_from_slice(&frame);
    bmc.put32(TX_RING + 12, TX_BUF);
    bmc.put32(
        TX_RING,
        1 << 31 | 1 << 30 | 1 << 29 | 1 << 28 | frame.len() as u32,
    );
    bmc.write(MAC2 + 0x18, 1);
    bmc.write(MAC2 + 0x1c, 1);
    for _ in 0..4 {
        bmc.run();
    }

    assert_eq!(
        bmc.get32(TX_RING) >> 31,
        0,
        "MAC released the TX descriptor"
    );
    let rx0 = bmc.get32(RX_RING);
    assert_ne!(rx0 & 1 << 31, 0, "OFFER landed in the RX descriptor");
    let len = (rx0 & 0x3fff) as usize;
    let reply = bmc.bytes(RX_BUF, len);
    // Ethernet + IPv4 + UDP headers, then BOOTP: yiaddr is the lease, xid echoed.
    assert_eq!(&reply[..6], &[0xff; 6], "broadcast flag was set");
    let bootp = &reply[42..];
    assert_eq!(bootp[0], 2);
    assert_eq!(&bootp[4..8], &0xcafe_f00du32.to_be_bytes());
    assert_eq!(&bootp[16..20], &[10, 0, 2, 15]);

    // Receive interrupt reaches the VIC.
    assert_ne!(bmc.read(MAC2) & 1, 0, "RPKT_BUF");
    assert!(bmc.soc.irq_pending());
    bmc.write(MAC2, 0x1fff);
    assert!(!bmc.soc.irq_pending());
}

#[test]
fn mdio_reaches_the_rtl8211e_through_mmio() {
    let mut bmc = Bmc::new();
    bmc.write(MAC2 + 0x60, 3 << 21 | 1 << 26 | 0xf);
    assert_eq!(bmc.read(MAC2 + 0x60) & 1 << 26, 0);
    assert_eq!(bmc.read(MAC2 + 0x64) >> 16, 0xc915);
    // MAC1 is the NC-SI port: nothing answers on its MDIO.
    let mac1 = 0x1e66_0000;
    bmc.write(mac1 + 0x60, 3 << 21 | 1 << 26 | 0xf);
    assert_eq!(bmc.read(mac1 + 0x64) >> 16, 0xffff);
}

#[test]
fn scu_reset_and_clock_stop_gate_the_mac() {
    let mut bmc = Bmc::new();
    bmc.bring_up();
    bmc.write(SCU, 0x1688_a8a8);

    // SCU04[12] holds MAC2 in reset: its registers clear and ignore writes.
    let reset = bmc.read(SCU + 0x04);
    bmc.write(SCU + 0x04, reset | 1 << 12);
    assert_eq!(bmc.read(MAC2 + 0x08), 0);
    bmc.write(MAC2 + 0x08, 0x1234);
    assert_eq!(bmc.read(MAC2 + 0x08), 0);
    bmc.write(SCU + 0x04, reset & !(1 << 12));
    bmc.write(MAC2 + 0x08, 0x1234);
    assert_eq!(bmc.read(MAC2 + 0x08), 0x1234);

    // SCU0C[21] stops the MAC2 clock: a TX demand is not served until it runs again.
    bmc.bring_up();
    let frame = dhcp_discover();
    let o = (TX_BUF - SDRAM_BASE) as usize;
    bmc.soc.sdram.as_mut_slice()[o..o + frame.len()].copy_from_slice(&frame);
    bmc.put32(TX_RING + 12, TX_BUF);
    bmc.put32(
        TX_RING,
        1 << 31 | 1 << 30 | 1 << 29 | 1 << 28 | frame.len() as u32,
    );
    let clk = bmc.read(SCU + 0x0c);
    bmc.write(SCU + 0x0c, clk | 1 << 21);
    bmc.write(MAC2 + 0x18, 1);
    bmc.run();
    assert_ne!(bmc.get32(TX_RING) >> 31, 0, "clock stopped");
    bmc.write(SCU + 0x0c, clk & !(1 << 21));
    bmc.run();
    assert_eq!(bmc.get32(TX_RING) >> 31, 0);
}
