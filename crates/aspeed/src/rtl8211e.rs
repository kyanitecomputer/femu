//! Realtek RTL8211E(G) gigabit PHY behind an MDIO (clause 22) bus.
//!
//! Only the registers firmware reads to bring a link up are modelled: the IEEE
//! basic and extended registers, auto-negotiation against a partner that
//! advertises everything, and the Realtek PHY-specific status register
//! (`PHYSR`, `0x11`). Link comes from the wire the PHY is cabled to.

/// `PHYID1`: OUI bits 3..18 (Realtek OUI `00:1c:c8`).
pub const PHYID1: u16 = 0x001c;
/// `PHYID2`: OUI bits 19..24, model 0x11 (RTL8211E), revision 5.
pub const PHYID2: u16 = 0xc915;

const BMCR: usize = 0;
const BMSR: usize = 1;
const PHYID1_REG: usize = 2;
const PHYID2_REG: usize = 3;
const ANAR: usize = 4;
const ANLPAR: usize = 5;
const ANER: usize = 6;
const GBCR: usize = 9;
const GBSR: usize = 10;
const GBESR: usize = 15;
const PHYSR: usize = 0x11;

const BMCR_RESET: u16 = 1 << 15;
const BMCR_SPEED_LSB: u16 = 1 << 13;
const BMCR_ANEN: u16 = 1 << 12;
const BMCR_PWRDN: u16 = 1 << 11;
const BMCR_ANRESTART: u16 = 1 << 9;
const BMCR_FULLDPLX: u16 = 1 << 8;
const BMCR_SPEED_MSB: u16 = 1 << 6;

const BMSR_LSTATUS: u16 = 1 << 2;
const BMSR_ANEGCOMPLETE: u16 = 1 << 5;

const PHYSR_SPEED_1000: u16 = 2 << 14;
const PHYSR_SPEED_100: u16 = 1 << 14;
const PHYSR_FULL: u16 = 1 << 13;
const PHYSR_PAGE_RECEIVED: u16 = 1 << 12;
const PHYSR_RESOLVED: u16 = 1 << 11;
const PHYSR_LINK: u16 = 1 << 10;

/// What the link partner advertises: everything, with pause.
const PARTNER_ANLPAR: u16 = 0xcde1;
/// Partner 1000BASE-T full and half duplex, local and remote receivers OK.
const PARTNER_GBSR: u16 = 0x3c00;

/// Negotiated or forced operating point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkState {
    pub mbps: u16,
    pub full_duplex: bool,
}

pub struct Rtl8211e {
    addr: u8,
    regs: [u16; 32],
    link: bool,
    /// BMSR link status latches low until read.
    link_latched_low: bool,
}

impl Rtl8211e {
    pub fn new(addr: u8) -> Self {
        let mut phy = Self {
            addr: addr & 0x1f,
            regs: [0; 32],
            link: false,
            link_latched_low: false,
        };
        phy.reset_regs();
        phy
    }

    pub fn addr(&self) -> u8 {
        self.addr
    }

    fn reset_regs(&mut self) {
        self.regs = [0; 32];
        // Auto-negotiation enabled, 1000 Mbps, full duplex.
        self.regs[BMCR] = BMCR_ANEN | BMCR_SPEED_MSB | BMCR_FULLDPLX;
        self.regs[ANAR] = 0x01e1;
        self.regs[GBCR] = 0x0300;
    }

    /// The cable side: called whenever the wire's link state is sampled.
    pub fn set_link(&mut self, up: bool) {
        if self.link && !up {
            self.link_latched_low = true;
        }
        self.link = up;
    }

    fn link_up(&self) -> bool {
        self.link && self.regs[BMCR] & BMCR_PWRDN == 0
    }

    fn autoneg(&self) -> bool {
        self.regs[BMCR] & BMCR_ANEN != 0
    }

    /// Speed and duplex the PHY currently runs at, `None` while the link is down.
    pub fn link_state(&self) -> Option<LinkState> {
        if !self.link_up() {
            return None;
        }
        let bmcr = self.regs[BMCR];
        if !self.autoneg() {
            let mbps = match (bmcr & BMCR_SPEED_MSB != 0, bmcr & BMCR_SPEED_LSB != 0) {
                (true, _) => 1000,
                (false, true) => 100,
                (false, false) => 10,
            };
            return Some(LinkState {
                mbps,
                full_duplex: bmcr & BMCR_FULLDPLX != 0,
            });
        }
        // The partner advertises every mode, so the best local mode wins.
        let anar = self.regs[ANAR];
        let gbcr = self.regs[GBCR];
        let (mbps, full_duplex) = if gbcr & (1 << 9) != 0 {
            (1000, true)
        } else if gbcr & (1 << 8) != 0 {
            (1000, false)
        } else if anar & (1 << 8) != 0 {
            (100, true)
        } else if anar & (1 << 7) != 0 {
            (100, false)
        } else if anar & (1 << 6) != 0 {
            (10, true)
        } else {
            (10, false)
        };
        Some(LinkState { mbps, full_duplex })
    }

    pub fn read(&mut self, reg: u8) -> u16 {
        let reg = usize::from(reg & 0x1f);
        let up = self.link_up();
        match reg {
            BMCR => self.regs[BMCR] & !(BMCR_RESET | BMCR_ANRESTART),
            BMSR => {
                // 100/10 full+half, extended status, preamble suppression,
                // auto-negotiation ability, extended capability.
                let mut v = 0x7949;
                if up && !self.link_latched_low {
                    v |= BMSR_LSTATUS;
                }
                if up && self.autoneg() {
                    v |= BMSR_ANEGCOMPLETE;
                }
                self.link_latched_low = false;
                v
            }
            PHYID1_REG => PHYID1,
            PHYID2_REG => PHYID2,
            ANLPAR if up && self.autoneg() => PARTNER_ANLPAR,
            ANER => {
                if up && self.autoneg() {
                    0x000f
                } else {
                    0x0004
                }
            }
            GBSR if up && self.autoneg() => PARTNER_GBSR,
            GBESR => 0x3000,
            PHYSR => self.physr(),
            _ => self.regs[reg],
        }
    }

    fn physr(&self) -> u16 {
        let Some(state) = self.link_state() else {
            return 0;
        };
        let mut v = PHYSR_RESOLVED | PHYSR_LINK;
        if self.autoneg() {
            v |= PHYSR_PAGE_RECEIVED;
        }
        match state.mbps {
            1000 => v |= PHYSR_SPEED_1000,
            100 => v |= PHYSR_SPEED_100,
            _ => {}
        }
        if state.full_duplex {
            v |= PHYSR_FULL;
        }
        v
    }

    pub fn write(&mut self, reg: u8, value: u16) {
        let reg = usize::from(reg & 0x1f);
        match reg {
            BMCR => {
                if value & BMCR_RESET != 0 {
                    self.reset_regs();
                } else {
                    // Reset and restart-autonegotiation self-clear; negotiation is instant.
                    self.regs[BMCR] = value & !BMCR_ANRESTART;
                }
            }
            BMSR | PHYID1_REG | PHYID2_REG | ANLPAR | GBSR | GBESR | PHYSR => {}
            _ => self.regs[reg] = value,
        }
    }

    pub(crate) fn save_state(&self, out: &mut Vec<u8>) {
        out.push(self.addr);
        out.push(u8::from(self.link));
        out.push(u8::from(self.link_latched_low));
        for r in self.regs {
            out.extend_from_slice(&r.to_le_bytes());
        }
    }

    pub(crate) fn load_state(&mut self, d: &mut &[u8]) -> Result<(), String> {
        const LEN: usize = 3 + 64;
        if d.len() < LEN {
            return Err("truncated PHY state in snapshot".into());
        }
        self.addr = d[0] & 0x1f;
        self.link = d[1] != 0;
        self.link_latched_low = d[2] != 0;
        for (i, r) in self.regs.iter_mut().enumerate() {
            *r = u16::from_le_bytes([d[3 + 2 * i], d[4 + 2 * i]]);
        }
        *d = &d[LEN..];
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_as_rtl8211e() {
        let mut phy = Rtl8211e::new(0);
        assert_eq!(phy.read(2), 0x001c);
        assert_eq!(phy.read(3), 0xc915);
    }

    #[test]
    fn reset_self_clears_and_restores_defaults() {
        let mut phy = Rtl8211e::new(0);
        phy.write(0, 0x0100);
        phy.write(4, 0x0001);
        phy.write(0, BMCR_RESET);
        assert_eq!(phy.read(0) & BMCR_RESET, 0);
        assert_eq!(phy.read(0), 0x1140);
        assert_eq!(phy.read(4), 0x01e1);
    }

    #[test]
    fn link_follows_the_wire_and_latches_low() {
        let mut phy = Rtl8211e::new(0);
        assert_eq!(phy.read(1) & BMSR_LSTATUS, 0);
        phy.set_link(true);
        assert_eq!(phy.read(1), 0x796d);
        phy.set_link(false);
        // Latched low: the first read after the drop reports it, then the live state.
        assert_eq!(phy.read(1) & BMSR_LSTATUS, 0);
        phy.set_link(true);
        assert_eq!(phy.read(1) & BMSR_LSTATUS, BMSR_LSTATUS);
    }

    #[test]
    fn physr_reports_gigabit_full_duplex() {
        let mut phy = Rtl8211e::new(0);
        assert_eq!(phy.read(0x11), 0);
        phy.set_link(true);
        assert_eq!(phy.read(0x11), 0xbc00);
        assert_eq!(phy.read(5), 0xcde1);
        assert_eq!(phy.read(10), 0x3c00);
    }

    #[test]
    fn advertisement_picks_the_resolved_speed() {
        let mut phy = Rtl8211e::new(0);
        phy.set_link(true);
        phy.write(9, 0);
        assert_eq!(
            phy.link_state(),
            Some(LinkState {
                mbps: 100,
                full_duplex: true
            })
        );
        assert_eq!(phy.read(0x11), 0x7c00);
        phy.write(4, 0x0001);
        assert_eq!(
            phy.link_state().map(|s| (s.mbps, s.full_duplex)),
            Some((10, false))
        );
    }

    #[test]
    fn forced_mode_ignores_the_partner() {
        let mut phy = Rtl8211e::new(0);
        phy.set_link(true);
        phy.write(0, BMCR_SPEED_LSB | BMCR_FULLDPLX);
        assert_eq!(phy.read(1) & BMSR_ANEGCOMPLETE, 0);
        assert_eq!(
            phy.link_state(),
            Some(LinkState {
                mbps: 100,
                full_duplex: true
            })
        );
    }
}
