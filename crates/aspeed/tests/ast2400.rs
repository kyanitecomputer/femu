//! What sets the AST2400 apart from the AST2500.

use femu_arm::{MemAccess, Soc};
use femu_aspeed::{Ast2500, Ast2500Config};
use femu_bus::{Clock, Width};

const SCU: u32 = 0x1e6e_2000;
const WDT1: u32 = 0x1e78_5000;
const DRAM: u32 = 0x4000_0000;

struct Bmc {
    soc: Ast2500,
    clock: Clock,
}

impl Bmc {
    fn new() -> Self {
        let clock = Clock::new();
        let soc = Ast2500::new(
            Ast2500Config::leopard(),
            vec![0xff; 4096],
            None,
            clock.clone(),
            Box::new(std::io::sink()),
            None,
            None,
        );
        Self { soc, clock }
    }

    fn write(&mut self, addr: u32, value: u32) {
        let access = MemAccess {
            write: true,
            fetch: false,
        };
        let hit = self.soc.memory(addr, access).expect("mapped");
        hit.device.write(hit.offset, Width::B4, u64::from(value));
    }

    fn read(&mut self, addr: u32) -> u32 {
        let hit = self.soc.memory(addr, MemAccess::default()).expect("mapped");
        hit.device.read(hit.offset, Width::B4) as u32
    }

    /// Lets WDT1 time out after 1000 ticks, with `ctrl` besides enable and reset.
    fn watchdog(&mut self, ctrl: u32, ns: u64) -> bool {
        self.write(WDT1 + 0x04, 1000);
        self.write(WDT1 + 0x08, 0x4755);
        self.write(WDT1 + 0x0c, ctrl | 0b11);
        self.clock.advance(ns);
        self.soc.tick();
        self.soc.take_reset()
    }
}

#[test]
fn the_dram_starts_at_1_gib_and_is_found_initialised() {
    let mut bmc = Bmc::new();
    bmc.write(DRAM + (128 << 20) - 4, 0x1234_5678);
    assert_eq!(bmc.read(DRAM + (128 << 20) - 4), 0x1234_5678);
    for addr in [DRAM + (128 << 20), 0x8000_0000] {
        assert!(bmc.soc.memory(addr, MemAccess::default()).is_none());
    }
    assert_eq!(bmc.read(0x1e6e_0004) & 3, 1, "MCR04: 128 MiB");
    assert_eq!(bmc.read(SCU + 0x40), 1 << 6);
    assert_eq!(bmc.read(SCU + 0x7c), 0x0201_0303);
}

#[test]
fn a_watchdog_reset_keeps_the_dram_and_sets_the_common_flag() {
    let mut bmc = Bmc::new();
    bmc.write(DRAM, 0x1234_5678);
    // There is no reset mask to clear.
    bmc.write(WDT1 + 0x1c, 0);
    assert_eq!(bmc.read(WDT1 + 0x1c), 0);
    assert!(bmc.watchdog(1 << 4, 1_000_000));
    bmc.soc.reset();
    assert_eq!(bmc.read(SCU + 0x3c), 0b11);
    assert_eq!(bmc.read(DRAM), 0x1234_5678);
}

#[test]
fn the_watchdog_counts_the_apb_clock_unless_told_otherwise() {
    assert!(!Bmc::new().watchdog(1 << 4, 100_000));
    assert!(Bmc::new().watchdog(0, 100_000));
}
