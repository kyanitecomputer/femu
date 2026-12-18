//! FCH blocks shared by AMD's SoCs: the DesignWare UARTs with their legacy
//! COM decode, and the PCI_INTR table that routes FCH interrupts to the PIC
//! and the IOAPIC.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::Write;
use std::rc::Rc;

use femu_bus::{Clock, Device, Latch, Line, Ram, Width};
use femu_pc::ioapic::IoApic;
use femu_pc::tpm::{
    Tpm2Config, Tpm2Crb, Tpm2CrbConfig, Tpm2Engine, Tpm2Tis, Tpm2TisConfig, TpmViolation,
};
use femu_pc::uart::{DesignWare, Uart};
use femu_smbus::Bus as SmbusBus;
use femu_spi::NorFlash;

/// The UARTs' MMIO blocks, UART0 to UART3.
pub const UART_BASES: [u64; 4] = [0xfedc_9000, 0xfedc_a000, 0xfedc_e000, 0xfedc_f000];
/// Their PCI_INTR sources.
const UART_SOURCES: [u8; 4] = [0x74, 0x75, 0x78, 0x79];
/// The UART legacy I/O decode register (16 bits): bit `k` enables COM
/// range `k`, bits `8 + 2k` pick the UART behind it.
pub const LEGACY_DECODE: u64 = 0xfedc_0020;
const LEGACY_PORTS: [u16; 4] = [0x2e8, 0x2f8, 0x3e8, 0x3f8];

/// A serial IRQ an LPC or eSPI peripheral raises. IRQ0 is the timer's and
/// IRQ2 the PIC cascade, so a peripheral can have neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SerialIrq {
    Irq1 = 1,
    Irq3 = 3,
    Irq4 = 4,
    Irq5 = 5,
    Irq6 = 6,
    Irq7 = 7,
    Irq8 = 8,
    Irq9 = 9,
    Irq10 = 10,
    Irq11 = 11,
    Irq12 = 12,
    Irq13 = 13,
    Irq14 = 14,
    Irq15 = 15,
}

impl SerialIrq {
    /// Carries `line` to the IOAPIC pin and the PIC input of this number.
    /// A rise since the last call reaches both as an edge, even when the
    /// line dropped and rose again between two calls and so reads high both
    /// times.
    pub(crate) fn deliver(self, line: &Line, ioapic: &mut IoApic, pic: &[Line; 16]) {
        let (pin, input) = (self as u8, &pic[self as usize]);
        if line.take_edge() {
            ioapic.set_level(pin, false);
            ioapic.set_level(pin, true);
            input.pulse();
        }
        ioapic.set_level(pin, line.level());
        input.set(line.level());
    }
}

/// The FCH's four UARTs. UART0 writes to the console.
pub struct FchUarts {
    uarts: [Uart; 4],
    interrupts: [Line; 4],
    legacy_decode: u16,
}

impl FchUarts {
    pub fn new(console: Box<dyn Write>) -> Self {
        let mut console = Some(console);
        Self::new_with(|n| match n {
            0 => console.take().expect("one console"),
            _ => Box::new(std::io::sink()),
        })
    }

    pub fn new_with(mut output_for: impl FnMut(usize) -> Box<dyn Write>) -> Self {
        let interrupts: [Line; 4] = std::array::from_fn(|_| Line::new());
        let uarts = std::array::from_fn(|n| {
            Uart::new(output_for(n))
                .with_register_shift(2)
                // CPR and UCV aren't recovered: zero is "not implemented", and
                // software probes the 16550A instead.
                .designware(DesignWare { cpr: 0, ucv: 0 })
                .with_interrupt(interrupts[n].clone())
        });
        Self {
            uarts,
            interrupts,
            legacy_decode: 0,
        }
    }

    /// Whether [`Self::memory`] decodes `addr`.
    pub fn decodes(addr: u64) -> bool {
        (LEGACY_DECODE..LEGACY_DECODE + 2).contains(&addr)
            || UART_BASES
                .iter()
                .any(|&base| (base..base + 0x100).contains(&addr))
    }

    /// Whether [`Self::port`] decodes `port`.
    pub fn decodes_port(&self, port: u16) -> bool {
        LEGACY_PORTS
            .iter()
            .enumerate()
            .any(|(k, &base)| self.legacy_decode & 1 << k != 0 && (base..base + 8).contains(&port))
    }

    /// The UART whose MMIO block holds `addr`, and the offset in it.
    pub fn memory(&mut self, addr: u64) -> Option<(&mut dyn Device, u64)> {
        if (LEGACY_DECODE..LEGACY_DECODE + 2).contains(&addr) {
            return Some((self, addr - LEGACY_DECODE));
        }
        let n = UART_BASES
            .iter()
            .position(|&base| (base..base + 0x1000).contains(&addr))?;
        let uart = &mut self.uarts[n];
        let offset = addr - UART_BASES[n];
        (offset < uart.block_len()).then_some((uart as &mut dyn Device, offset))
    }

    /// The UART the legacy decode maps the COM range holding `port` to, and
    /// the offset of its register.
    pub fn port(&mut self, port: u16) -> Option<(&mut dyn Device, u64)> {
        let k = (0..4).find(|&k| {
            self.legacy_decode & 1 << k != 0
                && (LEGACY_PORTS[k]..LEGACY_PORTS[k] + 8).contains(&port)
        })?;
        let n = usize::from(self.legacy_decode >> (8 + 2 * k) & 3);
        let register = u64::from(port - LEGACY_PORTS[k]);
        Some((&mut self.uarts[n], register << 2))
    }

    /// Bytes for UART `n` to receive.
    pub fn receive(&mut self, n: usize, bytes: &[u8]) {
        self.uarts[n].receive(bytes);
    }
}

/// The legacy decode register.
impl Device for FchUarts {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        u64::from(self.legacy_decode) >> (offset * 8) & width.mask()
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        let shift = offset * 8;
        let mask = (width.mask() << shift) as u16;
        self.legacy_decode = self.legacy_decode & !mask | (value << shift) as u16 & mask;
    }

    fn name(&self, _offset: u64) -> Option<String> {
        Some("uart_legacy_decode".into())
    }
}

/// PCI_INTR: an index at C00h and the route of that index at C01h.
/// Indices below 80h give a source's PIC IRQ, the same index | 80h its
/// IOAPIC input; 1Fh (or anything past the controller) is unrouted.
///
/// The public PPR 55570 (Family 17h Model 18h, FCH::IO::PciIntrIndex and
/// PciIntrData, the same index list as Phoenix's) has a route in bits 4:0,
/// reset 1Fh, and four control registers at indices 08h-0Bh: IntrMiscMap
/// (00h), IntrMisc0Map (E7h) and the HPET map (00h, 00h).
pub struct PciIntr {
    index: u8,
    routes: [u8; 256],
}

/// The control registers among the indices.
const MISC: std::ops::RangeInclusive<usize> = 0x08..=0x0b;

impl Default for PciIntr {
    fn default() -> Self {
        let mut routes = [0x1f; 256];
        routes[MISC].copy_from_slice(&[0x00, 0xe7, 0x00, 0x00]);
        Self { index: 0, routes }
    }
}

impl PciIntr {
    pub const LEN: u64 = 2;

    fn pic(&self, source: u8) -> Option<u8> {
        Some(self.routes[usize::from(source & 0x7f)]).filter(|&irq| irq < 16)
    }

    fn ioapic(&self, source: u8) -> Option<u8> {
        Some(self.routes[usize::from(source | 0x80)])
            .filter(|&pin| usize::from(pin) < femu_pc::ioapic::PINS)
    }

    /// Compare the IntrMisc0Map fields set in FCH HW ACPI init. The
    /// neighboring IntrMiscMap bits 1 and 3 select IRQ1 and IRQ12, not IRQ0.
    pub(crate) fn legacy_timer_routed(&self) -> bool {
        self.routes[0x09] & 0x76 == 0x10
    }

    /// Carries the UARTs' interrupt lines to where the table routes them:
    /// an edge to the IOAPIC, the level to the PIC input.
    pub fn deliver_uarts(&self, uarts: &FchUarts, ioapic: &mut IoApic, pic: &[Line; 16]) {
        for (line, &source) in uarts.interrupts.iter().zip(&UART_SOURCES) {
            self.deliver_edge(source, line, ioapic, pic);
        }
    }

    pub(crate) fn deliver_edge(
        &self,
        source: u8,
        line: &Line,
        ioapic: &mut IoApic,
        pic: &[Line; 16],
    ) {
        if line.take_edge()
            && let Some(pin) = self.ioapic(source)
        {
            ioapic.raise(pin);
        }
        if let Some(irq) = self.pic(source) {
            pic[usize::from(irq)].set(line.level());
        }
    }

    pub(crate) fn deliver_level(
        &self,
        source: u8,
        line: &Line,
        ioapic: &mut IoApic,
        pic: &[Line; 16],
    ) {
        if let Some(pin) = self.ioapic(source) {
            ioapic.set_level(pin, line.level());
        }
        if let Some(irq) = self.pic(source) {
            pic[usize::from(irq)].set(line.level());
        }
    }
}

impl Device for PciIntr {
    fn read(&mut self, offset: u64, _width: Width) -> u64 {
        match offset {
            0 => self.index.into(),
            _ => self.routes[usize::from(self.index)].into(),
        }
    }

    fn write(&mut self, offset: u64, _width: Width, value: u64) {
        match offset {
            0 => self.index = value as u8,
            _ => {
                let index = usize::from(self.index);
                let writable = if MISC.contains(&index) { 0xff } else { 0x1f };
                self.routes[index] = value as u8 & writable;
            }
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        match offset {
            0 => Some("pci_intr_index".into()),
            _ => Some(format!("pci_intr[{:#04x}]", self.index)),
        }
    }
}

/// Port `0x80` POST code logger.
#[derive(Default)]
pub(crate) struct PostPort {
    last: u32,
    events: Vec<String>,
}

impl PostPort {
    pub(crate) fn take_trace_events(&mut self) -> Vec<String> {
        std::mem::take(&mut self.events)
    }
}

impl Device for PostPort {
    fn read(&mut self, _offset: u64, _width: Width) -> u64 {
        u64::from(self.last)
    }

    fn write(&mut self, _offset: u64, _width: Width, value: u64) {
        let code = value as u32;
        if code != self.last {
            self.last = code;
            eprintln!("[post] {code:#010x}");
            self.events.push(format!("POST {code:#010x}"));
        }
    }

    fn name(&self, _offset: u64) -> Option<String> {
        Some("post80".into())
    }
}

/// ACPI PM Timer (3.579545 MHz, 24 or 32 bits).
pub(crate) struct AcpiPmTimer {
    clock: Clock,
    mask: u64,
}

impl AcpiPmTimer {
    pub(crate) fn new(clock: Clock) -> Self {
        Self {
            clock,
            mask: 0xffff_ffff,
        }
    }
    pub(crate) fn legacy(clock: Clock) -> Self {
        Self {
            clock,
            mask: 0x00ff_ffff,
        }
    }
}

impl Device for AcpiPmTimer {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        let ticks = ((u128::from(self.clock.now()) * 3_579_545) / 1_000_000_000) as u64;
        ((ticks & self.mask) >> (offset * 8)) & width.mask()
    }

    fn write(&mut self, _offset: u64, _width: Width, _value: u64) {}

    fn name(&self, _offset: u64) -> Option<String> {
        Some("pm_tmr".into())
    }
}

/// Shared SW SMI state between ports `0xb2`/`0xb3` and FCH SMI MMIO (`0xfed8_0280..0x298`).
#[derive(Default)]
pub(crate) struct SwSmiState {
    pub(crate) apm_cnt: u8,
    pub(crate) apm_sts: u8,
    pub(crate) smi_status: [u32; 5],
    pub(crate) pending: bool,
}

impl SwSmiState {
    pub(crate) fn pointer(&self) -> u16 {
        let mut ptr = 0u16;
        for (i, &st) in self.smi_status.iter().enumerate() {
            if st != 0 {
                ptr |= 1 << (1 + i);
            }
        }
        ptr
    }
}

/// Ports `0xb2`/`0xb3` (APM_CNT / APM_STS) triggering FCH SMI source 75.
pub(crate) struct ApmPort(pub(crate) Rc<RefCell<SwSmiState>>);

impl Device for ApmPort {
    fn read(&mut self, offset: u64, _width: Width) -> u64 {
        let st = self.0.borrow();
        match offset {
            0 => u64::from(st.apm_cnt),
            1 => u64::from(st.apm_sts),
            _ => 0,
        }
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        let mut st = self.0.borrow_mut();
        match offset {
            0 => {
                st.apm_cnt = value as u8;
                if width == Width::B2 {
                    st.apm_sts = (value >> 8) as u8;
                }
                st.smi_status[2] |= 1 << 11;
                st.pending = true;
            }
            1 => st.apm_sts = value as u8,
            _ => {}
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        match offset {
            0 => Some("apm_cnt".into()),
            1 => Some("apm_sts".into()),
            _ => None,
        }
    }
}

/// FCH SMI status/pointer MMIO (`0xfed8_0280..0x298`).
pub(crate) struct FchSmiStatusMmio(pub(crate) Rc<RefCell<SwSmiState>>);

impl Device for FchSmiStatusMmio {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        let st = self.0.borrow();
        let aligned = offset & !3;
        let shift = (offset & 3) * 8;
        let val = match aligned {
            0x00..=0x10 => st.smi_status[(aligned / 4) as usize],
            0x14 => u32::from(st.pointer()),
            _ => 0,
        };
        (u64::from(val) >> shift) & width.mask()
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        let mut st = self.0.borrow_mut();
        let aligned = offset & !3;
        let shift = (offset & 3) * 8;
        let mask = (width.mask() as u32) << shift;
        let shifted = ((value as u32) << shift) & mask;
        if let 0x00..=0x10 = aligned {
            st.smi_status[(aligned / 4) as usize] &= !shifted;
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        Some(format!("fch_smi_sts[{offset:#x}]"))
    }
}

/// Port `0xcf9` Reset Control Register.
#[derive(Default)]
pub(crate) struct Cf9Reset {
    pub(crate) val: u8,
    pub(crate) triggered: bool,
}

impl Device for Cf9Reset {
    fn read(&mut self, _offset: u64, _width: Width) -> u64 {
        u64::from(self.val)
    }

    fn write(&mut self, _offset: u64, width: Width, value: u64) {
        if width != Width::B1 {
            return;
        }
        let v = value as u8;
        self.val = v;
        if (v & 0x06) == 0x06 {
            self.triggered = true;
        }
    }

    fn name(&self, _offset: u64) -> Option<String> {
        Some("cf9_reset".into())
    }
}

/// Read-only ROM2/ROM3 MMIO view backed directly by a shared [`NorFlash`].
pub(crate) struct FlashMmapView(pub(crate) NorFlash);

impl Device for FlashMmapView {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        let mut bytes = [0xffu8; 8];
        let n = width.bytes() as usize;
        self.0.read_raw(offset as u32, &mut bytes[..n]);
        u64::from_le_bytes(bytes) & width.mask()
    }

    fn write(&mut self, _offset: u64, _width: Width, _value: u64) {}

    fn name(&self, _offset: u64) -> Option<String> {
        Some("flash_rom".into())
    }
}

/// eSPI slave configuration register space (general + four channels).
///
/// Per the eSPI specification, only Channel 0 (Peripheral) is enabled and ready
/// out of reset; VW, OOB, and Flash channels start disabled until firmware
/// enables them via `SET_CONFIGURATION`.
pub(crate) struct EspiSlaveCfg {
    /// General Capabilities (`0x0008`): channel, frequency and I/O support.
    pub(crate) capabilities: u32,
    /// Negotiated mode, reset independently of the slave's capabilities.
    general: u32,
    /// Channel 0 Peripheral (`0x0010`).
    peripheral: u32,
    /// Channel 1 Virtual Wire (`0x0020`).
    vw: u32,
    /// Channel 2 OOB (`0x0030`).
    oob: u32,
    /// Channel 3 Flash (`0x0040`).
    flash: u32,
}

impl Default for EspiSlaveCfg {
    fn default() -> Self {
        Self {
            capabilities: 0x0304_000f,
            general: 0,
            peripheral: 0x0000_0001,
            vw: 0x0000_0000,
            oob: 0x0000_0000,
            flash: 0x0000_0000,
        }
    }
}

impl EspiSlaveCfg {
    pub(crate) const OPEN_DRAIN_SUPPORTED: u32 = 1 << 19;
    /// Channel 0 RO capabilities: Max Payload Size Supported = 256B (bits [6:4] = 3).
    const PERIPH_RO_CAPS: u32 = 0x0000_0030;
    const PERIPH_RO_MASK: u32 = (1 << 1) | (0x7 << 4);
    /// Channel 1 RO capabilities: Max Virtual Wire Count = 63 (bits [13:8] = 0x3f).
    const VW_RO_CAPS: u32 = 0x0000_3f00;
    const VW_RO_MASK: u32 = (1 << 1) | (0x3f << 8);
    /// Channel 2 RO capabilities: Max Payload Size Supported = 256B (bits [6:4] = 3).
    const OOB_RO_CAPS: u32 = 0x0000_0030;
    const OOB_RO_MASK: u32 = (1 << 1) | (0x7 << 4);
    /// Channel 3 RO capabilities: Block Erase Size = 4 KiB (bits [4:2] = 1),
    /// Max Payload Size Supported = 64B (bits [7:5] = 1).
    const FLASH_RO_CAPS: u32 = 0x0000_0024;
    const FLASH_RO_MASK: u32 = (1 << 1) | (0x7 << 2) | (0x7 << 5) | (1 << 11);

    fn read(&self, reg: u16) -> u32 {
        match reg {
            0x0008 => self.capabilities | self.general,
            0x0010 => Self::with_ready(self.peripheral) | Self::PERIPH_RO_CAPS,
            0x0020 => Self::with_ready(self.vw) | Self::VW_RO_CAPS,
            0x0030 => Self::with_ready(self.oob) | Self::OOB_RO_CAPS,
            0x0040 => Self::with_ready(self.flash) | Self::FLASH_RO_CAPS,
            _ => 0,
        }
    }

    /// Derives Channel Ready (bit 1) from Channel Enable (bit 0).
    fn with_ready(val: u32) -> u32 {
        if (val & 1) != 0 {
            val | (1 << 1)
        } else {
            val & !(1 << 1)
        }
    }

    fn write(&mut self, reg: u16, value: u32) -> u32 {
        match reg {
            0x0008 => {
                // Keep the advertised channel, frequency, ALERT# and I/O
                // capabilities independent of the host's selections.
                self.general = value & !0x030f_000f;
            }
            0x0010 => self.peripheral = value & !Self::PERIPH_RO_MASK,
            0x0020 => self.vw = value & !Self::VW_RO_MASK,
            0x0030 => self.oob = value & !Self::OOB_RO_MASK,
            0x0040 => self.flash = value & !Self::FLASH_RO_MASK,
            _ => return 0,
        }
        self.read(reg)
    }
}

/// FCH eSPI controller MMIO at `0xfec2_0000` (4 KiB).
///
/// Models downstream command framing (`DN_TXHDR_0..2`, `DN_TXDATA`,
/// `SLAVE0_INT_STS`) using AMD FCH `DN_TXHDR_0[2:0]` command types
/// (`0` = `SET_CONFIGURATION`, `1` = `GET_CONFIGURATION`, `2` = `IN_BAND_RESET`,
/// `4` = `PERIPHERAL`, `5` = `VW`, `6` = `OOB`, `7` = `FLASH`).
#[derive(Default)]
pub(crate) struct FchEspiMmio {
    regs: Latch<0x1000>,
    pub(crate) slave_cfg: EspiSlaveCfg,
    trace_events: Vec<String>,
}

impl FchEspiMmio {
    pub(crate) fn take_trace_events(&mut self) -> Vec<String> {
        std::mem::take(&mut self.trace_events)
    }

    // Slave 0 generic I/O ranges. Each bank contains four 16-bit bases
    // followed by four 8-bit inclusive limits relative to those bases.
    const IO_BANKS: [(u64, u8); 4] = [(0x44, 8), (0x80, 16), (0x8c, 20), (0xb0, 24)];

    pub(crate) fn decodes_port(&mut self, port: u16, width: Width) -> bool {
        let fixed = match (port, width) {
            (0x2e | 0x2f, Width::B1) | (0x2e, Width::B2) => 1,
            (0x60 | 0x64, Width::B1) => 2,
            (0x80, Width::B1) => 4,
            _ => 0,
        };
        self.regs.read(0x40, Width::B1) & fixed != 0 || self.io_windows(port, width) != 0
    }

    /// All enabled windows covering this access. More than one can match.
    pub(crate) fn io_windows(&mut self, port: u16, width: Width) -> u16 {
        let enable = self.regs.read(0x40, Width::B4);
        let mut matches = 0;
        for (bank, (base, bit)) in Self::IO_BANKS.into_iter().enumerate() {
            for i in 0..4u64 {
                if enable & (1 << (u64::from(bit) + i)) == 0 {
                    continue;
                }
                let start = self.regs.read(base + 2 * i, Width::B2);
                let end = start + self.regs.read(base + 8 + i, Width::B1);
                if start <= u64::from(port) && u64::from(port) + width.bytes() - 1 <= end {
                    matches |= 1 << (bank * 4 + i as usize);
                }
            }
        }
        matches
    }

    /// Pre-programs up to 3 slave0 I/O decode ranges `(base, size)` as ABL does.
    pub(crate) fn program_io_ranges(&mut self, ranges: &[(u16, u8)]) {
        if ranges.is_empty() {
            return;
        }
        let mut enable_bits = 0b110u32;
        for (i, &(base, size)) in ranges.iter().take(3).enumerate() {
            enable_bits |= 1u32 << (8 + i);
            self.regs
                .write(0x44 + (i as u64) * 2, Width::B2, u64::from(base));
            self.regs.write(
                0x4c + i as u64,
                Width::B1,
                u64::from(size.saturating_sub(1)),
            );
        }
        self.regs.write(0x40, Width::B4, u64::from(enable_bits));
    }

    fn execute_downstream(&mut self) {
        let hdr0 = self.regs.read(0x00, Width::B4) as u32;
        let hdr1 = self.regs.read(0x04, Width::B4) as u32;
        let cmd_type = (hdr0 & 0x07) as u8;
        let reg_addr = (((hdr0 >> 8) & 0xff) << 8 | ((hdr0 >> 16) & 0xff)) as u16;
        match cmd_type {
            // SET_CONFIGURATION
            0x00 => {
                let val = self.slave_cfg.write(reg_addr, hdr1);
                self.trace_events
                    .push(format!("eSPI SET_CFG reg={reg_addr:#06x} <= {val:#010x}"));
            }
            // GET_CONFIGURATION
            0x01 => {
                let val = self.slave_cfg.read(reg_addr);
                self.regs.write(0x04, Width::B4, u64::from(val));
                self.regs.write(0x0c, Width::B4, u64::from(val));
                self.trace_events
                    .push(format!("eSPI GET_CFG reg={reg_addr:#06x} => {val:#010x}"));
            }
            // IN_BAND_RESET
            0x02 => {
                self.slave_cfg = EspiSlaveCfg {
                    capabilities: self.slave_cfg.capabilities,
                    ..EspiSlaveCfg::default()
                };
                self.trace_events.push("eSPI IN_BAND_RESET".into());
            }
            0x04 => self.trace_events.push(format!(
                "eSPI PERIPHERAL hdr0={hdr0:#010x} hdr1={hdr1:#010x}"
            )),
            0x05 => self
                .trace_events
                .push(format!("eSPI VW hdr0={hdr0:#010x} hdr1={hdr1:#010x}")),
            0x06 => self
                .trace_events
                .push(format!("eSPI OOB hdr0={hdr0:#010x} hdr1={hdr1:#010x}")),
            0x07 => self
                .trace_events
                .push(format!("eSPI FLASH hdr0={hdr0:#010x} hdr1={hdr1:#010x}")),
            other => {
                self.trace_events.push(format!(
                    "eSPI cmd={other:#x} hdr0={hdr0:#010x} hdr1={hdr1:#010x}"
                ));
            }
        }
        // Clear DNCMD_STATUS (bit 3) and assert DNCMD_INT (bit 28) in SLAVE0_INT_STS.
        self.regs
            .write(0x00, Width::B4, u64::from(hdr0 & !(1 << 3)));
        let sts = self.regs.read(0x70, Width::B4);
        self.regs.write(0x70, Width::B4, sts | (1 << 28));
    }
}

impl Device for FchEspiMmio {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        self.regs.read(offset, width)
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        if offset == 0x70 && width == Width::B4 {
            // ESPI_SLAVE0_INT_STS: write-1-to-clear.
            let cur = self.regs.read(0x70, Width::B4);
            self.regs.write(0x70, Width::B4, cur & !value);
            return;
        }
        self.regs.write(offset, width, value);
        if offset == 0x00 && (value & (1 << 3)) != 0 {
            self.execute_downstream();
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        let name = match offset & !3 {
            0x00 => "espi[dn_txhdr_0]".into(),
            0x04 => "espi[dn_txhdr_1]".into(),
            0x08 => "espi[dn_txhdr_2]".into(),
            0x0c => "espi[dn_txdata]".into(),
            0x30 => "espi[global_ctrl0]".into(),
            0x34 => "espi[global_ctrl1]".into(),
            0x40 => "espi[slave0_decode_en]".into(),
            0x44 => "espi[slave0_io_base0]".into(),
            0x48 => "espi[slave0_io_base1]".into(),
            0x4c => "espi[slave0_io_size]".into(),
            0x68 => "espi[slave0_config]".into(),
            0x6c => "espi[slave0_int_en]".into(),
            0x70 => "espi[slave0_int_sts]".into(),
            _ => format!("espi[{offset:#x}]"),
        };
        Some(name)
    }
}

/// AMD FCH PIIX4-compatible SMBus host controller (`0xFED8_0A00` / I/O `0x0B00`, 32 bytes).
///
/// Backed by [`femu_smbus::Bus`]. Reading `SMBHSTCNT` (`+0x02`) resets the internal
/// 32-byte block FIFO index to 0 per AMD FCH PPR.
#[derive(Default)]
pub struct AmdSmbus {
    status: u8,
    control: u8,
    command: u8,
    address: u8,
    data0: u8,
    data1: u8,
    block_buf: [u8; 32],
    block_idx: usize,
    slave_ctrl: u8,
    aux_ctrl: u8,
    pub bus: SmbusBus,
}

impl AmdSmbus {
    pub const MMIO_BASE: u64 = 0xfed8_0a00;
    pub const IO_BASE: u16 = 0x0b00;
    pub const LEN: u64 = 0x20;

    const STS_INTR: u8 = 1 << 1;
    const STS_DEV_ERR: u8 = 1 << 2;
    const STS_FAILED: u8 = 1 << 4;
    const CNT_KILL: u8 = 1 << 1;
    const CNT_START: u8 = 1 << 6;

    fn execute(&mut self) {
        let addr = self.address >> 1;
        let is_read = (self.address & 1) != 0;
        let proto = (self.control >> 2) & 0x07;
        let Some(slave) = self.bus.slave(addr) else {
            self.status = Self::STS_DEV_ERR;
            return;
        };
        let ok = match proto {
            // Quick
            0 => slave.quick(is_read),
            // Byte
            1 => {
                if is_read {
                    if let Some(b) = slave.receive_byte() {
                        self.data0 = b;
                        true
                    } else {
                        false
                    }
                } else {
                    slave.send_byte(self.command)
                }
            }
            // Byte Data
            2 => {
                if is_read {
                    if let Some(b) = slave.read_byte_data(self.command) {
                        self.data0 = b;
                        true
                    } else {
                        false
                    }
                } else {
                    slave.write_byte_data(self.command, self.data0)
                }
            }
            // Word Data
            3 => {
                if is_read {
                    if let Some(w) = slave.read_word_data(self.command) {
                        self.data0 = w as u8;
                        self.data1 = (w >> 8) as u8;
                        true
                    } else {
                        false
                    }
                } else {
                    let w = u16::from(self.data0) | (u16::from(self.data1) << 8);
                    slave.write_word_data(self.command, w)
                }
            }
            // Block Data
            5 => {
                if is_read {
                    if let Some(bytes) = slave.read_block_data(self.command) {
                        let len = bytes.len().min(32);
                        self.data0 = len as u8;
                        self.block_buf[..len].copy_from_slice(&bytes[..len]);
                        self.block_idx = 0;
                        true
                    } else {
                        false
                    }
                } else {
                    let len = usize::from(self.data0).min(32);
                    slave.write_block_data(self.command, &self.block_buf[..len])
                }
            }
            _ => false,
        };
        self.status = if ok {
            Self::STS_INTR
        } else {
            Self::STS_DEV_ERR
        };
    }

    fn read_byte(&mut self, offset: u64) -> u8 {
        match offset {
            0x00 => self.status,
            0x02 => {
                self.block_idx = 0;
                self.control
            }
            0x03 => self.command,
            0x04 => self.address,
            0x05 => self.data0,
            0x06 => self.data1,
            0x07 => {
                let b = self.block_buf[self.block_idx & 0x1f];
                self.block_idx = (self.block_idx + 1) & 0x1f;
                b
            }
            0x08 => self.slave_ctrl,
            0x0e => self.aux_ctrl,
            _ => 0,
        }
    }

    fn write_byte(&mut self, offset: u64, value: u8) -> bool {
        match offset {
            0x00 => self.status &= !(value & 0xfe),
            0x02 => {
                self.control = value & !Self::CNT_START;
                if (value & Self::CNT_KILL) != 0 {
                    self.status = Self::STS_FAILED;
                } else if (value & Self::CNT_START) != 0 {
                    return true;
                }
            }
            0x03 => self.command = value,
            0x04 => self.address = value,
            0x05 => self.data0 = value,
            0x06 => self.data1 = value,
            0x07 => {
                self.block_buf[self.block_idx & 0x1f] = value;
                self.block_idx = (self.block_idx + 1) & 0x1f;
            }
            0x08 => self.slave_ctrl = value,
            0x0e => self.aux_ctrl = value,
            _ => {}
        }
        false
    }
}

impl Device for AmdSmbus {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        let mut out = 0u64;
        for i in 0..width.bytes() as usize {
            out |= u64::from(self.read_byte(offset + i as u64)) << (i * 8);
        }
        out
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        let mut trigger = false;
        for i in 0..width.bytes() as usize {
            trigger |= self.write_byte(offset + i as u64, ((value >> (i * 8)) & 0xff) as u8);
        }
        if trigger {
            self.execute();
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        Some(match offset {
            0x00 => "fch_smbus[hst_sts]".into(),
            0x02 => "fch_smbus[hst_cnt]".into(),
            0x03 => "fch_smbus[hst_cmd]".into(),
            0x04 => "fch_smbus[hst_add]".into(),
            0x05 => "fch_smbus[hst_dat0]".into(),
            0x06 => "fch_smbus[hst_dat1]".into(),
            0x07 => "fch_smbus[blk_dat]".into(),
            _ => format!("fch_smbus[{offset:#04x}]"),
        })
    }
}

/// Optional TPM 2.0 interface (CRB or TIS) attached at `0xFED4_0000` on AMD boards.
pub enum AmdTpm {
    Crb(Tpm2Crb),
    Tis(Tpm2Tis),
}

impl AmdTpm {
    pub const BASE: u64 = Tpm2Tis::BASE;

    pub fn crb(clock: Clock) -> Self {
        let engine = Rc::new(RefCell::new(Tpm2Engine::new(Tpm2Config::default())));
        let cfg = Tpm2CrbConfig {
            did_vid: 0x0001_1022, // AMD fTPM/CRB VID=0x1022, DID=0x0001
            ..Tpm2CrbConfig::default()
        };
        Self::Crb(Tpm2Crb::new(cfg, engine, clock))
    }

    pub fn tis(clock: Clock) -> Self {
        let engine = Rc::new(RefCell::new(Tpm2Engine::new(Tpm2Config::default())));
        Self::Tis(Tpm2Tis::new(Tpm2TisConfig::default(), engine, clock))
    }

    pub fn mmio_len(&self) -> u64 {
        match self {
            Self::Crb(_) => Tpm2Crb::LEN,
            Self::Tis(_) => Tpm2Tis::LEN,
        }
    }

    pub fn tick(&mut self, ram: &mut Ram) {
        match self {
            Self::Crb(crb) => crb.tick(ram),
            Self::Tis(tis) => tis.tick(),
        }
    }

    pub fn next_event_ns(&self) -> Option<u64> {
        match self {
            Self::Crb(crb) => crb.next_event_ns(),
            Self::Tis(tis) => tis.next_event_ns(),
        }
    }

    pub fn take_violations(&mut self) -> Vec<TpmViolation> {
        match self {
            Self::Crb(crb) => crb.take_violations(),
            Self::Tis(tis) => tis.take_violations(),
        }
    }
}

impl Device for AmdTpm {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        match self {
            Self::Crb(crb) => crb.read(offset, width),
            Self::Tis(tis) => tis.read(offset, width),
        }
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        match self {
            Self::Crb(crb) => crb.write(offset, width, value),
            Self::Tis(tis) => tis.write(offset, width, value),
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        match self {
            Self::Crb(crb) => crb.name(offset),
            Self::Tis(tis) => tis.name(offset),
        }
    }
}

/// Legacy PC speaker / DRAM refresh port `0x61` (bit 4 toggles every ~15.085 µs).
pub(crate) struct Port61 {
    val: u8,
    clock: Clock,
}

impl Port61 {
    pub(crate) fn new(clock: Clock) -> Self {
        Self { val: 0, clock }
    }
}

impl Device for Port61 {
    fn read(&mut self, _offset: u64, _width: Width) -> u64 {
        let refresh = if (self.clock.now() / 15_085) & 1 != 0 {
            0x10
        } else {
            0x00
        };
        u64::from((self.val & 0x0f) | refresh)
    }

    fn write(&mut self, _offset: u64, _width: Width, value: u64) {
        self.val = (value as u8) & 0x0f;
    }

    fn name(&self, _offset: u64) -> Option<String> {
        Some("port61".into())
    }
}

/// Standalone port `0xcd6`/`0xcd7` AMD FCH PMIO index/data pair.
pub(crate) struct FchPmioPort {
    index: u8,
    pub(crate) regs: [u8; 256],
}

impl FchPmioPort {
    pub(crate) fn with_sp3_defaults() -> Self {
        let mut p = Self::default();
        p.regs[0x04] = 0x02; // AcpiMmioDecodeEn
        p.regs[0x6a] = 0xb2; // SMI_CMD = 0xb2
        p
    }
}

impl Default for FchPmioPort {
    fn default() -> Self {
        let mut regs = [0u8; 256];
        regs[0x00] = 0x01; // DecodeEn / AcpiMmioEn
        regs[0x04] = 0x01; // AcpiMmioEn
        regs[0x60] = 0x00; // PM1_EVT = 0x0800
        regs[0x61] = 0x08;
        regs[0x62] = 0x04; // PM1_CNT = 0x0804
        regs[0x63] = 0x08;
        regs[0x64] = 0x08; // PM_TMR = 0x0808
        regs[0x65] = 0x08;
        Self { index: 0, regs }
    }
}

impl Device for FchPmioPort {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        match offset {
            0 => u64::from(self.index),
            1 => {
                let mut val = 0u64;
                for i in 0..width.bytes() {
                    let idx = self.index.wrapping_add(i as u8) as usize;
                    val |= u64::from(self.regs[idx]) << (8 * i);
                }
                val
            }
            _ => 0,
        }
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        match offset {
            0 => self.index = value as u8,
            1 => {
                for i in 0..width.bytes() {
                    let idx = self.index.wrapping_add(i as u8) as usize;
                    self.regs[idx] = (value >> (8 * i)) as u8;
                }
            }
            _ => {}
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        match offset {
            0 => Some("pmio_index".into()),
            1 => Some(format!("pmio[{:#04x}]", self.index)),
            _ => None,
        }
    }
}

/// Shared FCH ACPI MMIO block (`0xfed8_0000..0xfed8_2000`) covering SMI, PMIO
/// (`+0x300`, mirrored to `0xcd6`/`0xcd7` via [`SharedPmioPort`]), PMIO2,
/// IOMUX, MISC, and AOAC power-state mirroring.
pub(crate) struct SharedFchMmio {
    regs: BTreeMap<u64, u8>,
}

impl SharedFchMmio {
    pub(crate) fn new() -> Self {
        let mut regs = BTreeMap::new();
        // PMIO default ACPI base addresses:
        // PM1_EVT = 0x800, PM1_CNT = 0x804, PM_TMR = 0x808, GPE0 = 0x820, SMI_CMD = 0xb2
        regs.insert(0x360, 0x00);
        regs.insert(0x361, 0x08);
        regs.insert(0x362, 0x04);
        regs.insert(0x363, 0x08);
        regs.insert(0x364, 0x08);
        regs.insert(0x365, 0x08);
        regs.insert(0x368, 0x20);
        regs.insert(0x369, 0x08);
        regs.insert(0x36a, 0xb2);
        regs.insert(0x300, 0x01); // DecodeEn
        regs.insert(0x304, 0x01); // AcpiMmioEn
        regs.insert(0x374, 0x01); // AcpiEnable
        regs.insert(0xe40, 0x04); // MISC+0x40 clock control
        Self { regs }
    }
}

impl Device for SharedFchMmio {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        let mut out = 0u64;
        for i in 0..width.bytes() {
            let off = offset + i;
            let byte = if (0x1e40..0x1ec0).contains(&off) {
                // AOAC control/status pairs: even = DEVCTRL (default 0x08 PwrOnDev),
                // odd = DEVSTS (read-only, derived from control bit 3).
                let ctrl = self.regs.get(&(off & !1)).copied().unwrap_or(0x08);
                if (off & 1) == 0 {
                    ctrl
                } else if ctrl & 0x08 != 0 {
                    0x03 // IsSwPwrOn | IsSwRstB
                } else {
                    0x00
                }
            } else {
                self.regs.get(&off).copied().unwrap_or(0)
            };
            out |= u64::from(byte) << (i * 8);
        }
        out
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        for i in 0..width.bytes() {
            let off = offset + i;
            let byte = ((value >> (i * 8)) & 0xff) as u8;
            // FCH SMI EventStatus (0x200), SmiSciStatus (0x210), and PMxC0 S5_RESET_STATUS (0x3c0) are W1C.
            if (0x200..0x204).contains(&off)
                || (0x210..0x214).contains(&off)
                || (0x3c0..0x3c4).contains(&off)
            {
                let cur = self.regs.get(&off).copied().unwrap_or(0);
                self.regs.insert(off, cur & !byte);
                continue;
            }
            // AOAC odd bytes are read-only status derived from the even control byte;
            // ignoring writes prevents 16-bit control writes (e.g. 0x0008) from clobbering status.
            if (0x1e40..0x1ec0).contains(&off) && (off & 1) == 1 {
                continue;
            }
            self.regs.insert(off, byte);
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        Some(match offset {
            0x200..=0x2ff => format!("fch_smi+{:#x}", offset - 0x200),
            0x300..=0x3ff => format!("fch_pmio+{:#x}", offset - 0x300),
            0x400..=0x4ff => format!("fch_pmio2+{:#x}", offset - 0x400),
            0xd00..=0xdff => format!("fch_iomux+{:#x}", offset - 0xd00),
            0xe00..=0xeff => format!("fch_misc+{:#x}", offset - 0xe00),
            0x1e00..=0x1eff => format!("fch_aoac+{:#x}", offset - 0x1e00),
            _ => format!("fch+{offset:#x}"),
        })
    }
}

/// Port `0xcd6`/`0xcd7` FCH PMIO index/data pair backed by [`SharedFchMmio`] `+0x300`.
pub(crate) struct SharedPmioPort {
    index: u8,
    fch: Rc<RefCell<SharedFchMmio>>,
}

impl SharedPmioPort {
    pub(crate) fn new(fch: Rc<RefCell<SharedFchMmio>>) -> Self {
        Self { index: 0, fch }
    }
}

impl Device for SharedPmioPort {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        match offset {
            0 => u64::from(self.index),
            1 => {
                let mut fch = self.fch.borrow_mut();
                let mut val = 0u64;
                for i in 0..width.bytes() {
                    let idx = u64::from(self.index.wrapping_add(i as u8));
                    val |= fch.read(0x300 + idx, Width::B1) << (8 * i);
                }
                val
            }
            _ => 0xff,
        }
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        match offset {
            0 => self.index = value as u8,
            1 => {
                let mut fch = self.fch.borrow_mut();
                for i in 0..width.bytes() {
                    let idx = u64::from(self.index.wrapping_add(i as u8));
                    fch.write(0x300 + idx, Width::B1, (value >> (8 * i)) & 0xff);
                }
            }
            _ => {}
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        match offset {
            0 => Some("pmio_index".into()),
            1 => Some(format!("pmio[{:#04x}]", self.index)),
            _ => None,
        }
    }
}

/// Shared MMIO view over [`SharedFchMmio`].
pub(crate) struct SharedFchMmioView(pub(crate) Rc<RefCell<SharedFchMmio>>);

impl Device for SharedFchMmioView {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        self.0.borrow_mut().read(offset, width)
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        self.0.borrow_mut().write(offset, width, value);
    }

    fn name(&self, offset: u64) -> Option<String> {
        self.0.borrow().name(offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_routed_uart_interrupt_reaches_its_ioapic_input_and_legacy_decode_maps_com1() {
        let mut uarts = FchUarts::new(Box::new(std::io::sink()));
        let mut intr = PciIntr::default();
        let mut ioapic = IoApic::default();
        let pic: [Line; 16] = std::array::from_fn(|_| Line::new());
        // UART0 on IOAPIC input 3, unmasked with vector 0x33.
        intr.write(0, Width::B1, 0xf4);
        intr.write(1, Width::B1, 3);
        ioapic.write(0x00, Width::B1, 0x10 + 3 * 2);
        ioapic.write(0x10, Width::B4, 0x33);

        let (uart, offset) = uarts.memory(UART_BASES[0] + 4).unwrap();
        uart.write(offset, Width::B4, 0x02); // IER: THRE
        intr.deliver_uarts(&uarts, &mut ioapic, &pic);
        assert_eq!(ioapic.acknowledge(), Some(0x33));

        assert!(uarts.port(0x3f8).is_none(), "no legacy decode after reset");
        let (decode, offset) = uarts.memory(LEGACY_DECODE).unwrap();
        decode.write(offset, Width::B2, 1 << 3); // 3F8h, UART0
        let (uart, offset) = uarts.port(0x3fc).unwrap();
        assert_eq!(offset, 0x10, "MCR on the MMIO stride");
        uart.write(offset, Width::B1, 0x10);
        let (uart, offset) = uarts.memory(UART_BASES[0] + 0x10).unwrap();
        assert_eq!(uart.read(offset, Width::B4), 0x10, "the same UART");
    }

    #[test]
    fn pci_intr_resets_as_the_ppr_has_it() {
        let mut intr = PciIntr::default();
        let mut read = |index: u8| {
            intr.write(0, Width::B1, u64::from(index));
            intr.read(1, Width::B1)
        };
        assert_eq!(read(0x00), 0x1f, "INTA# unrouted");
        assert_eq!(read(0x09), 0xe7, "IntrMisc0Map");
        assert_eq!(read(0xf4), 0x1f, "UART0 IOAPIC unrouted");
        intr.write(0, Width::B1, 0xf4);
        intr.write(1, Width::B1, 0xff);
        assert_eq!(intr.read(1, Width::B1), 0x1f, "bits 7:5 reserved");
        assert!(!intr.legacy_timer_routed());
        intr.write(0, Width::B1, 0x09);
        intr.write(1, Width::B1, 0x91);
        assert!(intr.legacy_timer_routed(), "independent of PS/2 routing");
    }

    #[test]
    fn amd_smbus_reads_and_writes_eeprom_and_resets_block_index() {
        let mut smbus = AmdSmbus::default();
        let mut spd = vec![0u8; 64];
        spd[0] = 0x23;
        spd[1] = 0x11;
        spd[2] = 0x12; // DDR5
        smbus.bus.attach(0x50, femu_smbus::Eeprom::new(spd));

        // Byte Data read at offset 2 from 7-bit address 0x50.
        smbus.write(0x04, Width::B1, (0x50 << 1) | 1);
        smbus.write(0x03, Width::B1, 2);
        smbus.write(0x02, Width::B1, (2 << 2) | (1 << 6)); // ByteData + START
        assert_eq!(smbus.read(0x00, Width::B1), AmdSmbus::STS_INTR as u64);
        assert_eq!(smbus.read(0x05, Width::B1), 0x12);

        // Missing address sets DEV_ERR.
        smbus.write(0x00, Width::B1, 0xfe);
        smbus.write(0x04, Width::B1, (0x51 << 1) | 1);
        smbus.write(0x02, Width::B1, (2 << 2) | (1 << 6));
        assert_eq!(smbus.read(0x00, Width::B1), AmdSmbus::STS_DEV_ERR as u64);

        // Block read from 0x50 offset 0 + reading SMBHSTCNT resets block FIFO index.
        smbus.write(0x00, Width::B1, 0xfe);
        smbus.write(0x04, Width::B1, (0x50 << 1) | 1);
        smbus.write(0x03, Width::B1, 0);
        smbus.write(0x02, Width::B1, (5 << 2) | (1 << 6)); // Block + START
        assert_eq!(smbus.read(0x00, Width::B1), AmdSmbus::STS_INTR as u64);
        assert_eq!(smbus.read(0x07, Width::B1), 0x23);
        assert_eq!(smbus.read(0x07, Width::B1), 0x11);
        let _ = smbus.read(0x02, Width::B1); // resets block_idx
        assert_eq!(smbus.read(0x07, Width::B1), 0x23);
    }

    #[test]
    fn amd_tpm_crb_and_tis_expose_valid_interface_ids() {
        let clock = Clock::new();
        let mut crb = AmdTpm::crb(clock.clone());
        assert_eq!(crb.mmio_len(), 0x1000);
        // CRB Interface ID at +0x30 reports CRB interface type (1) in bits 3:0.
        assert_eq!(crb.read(0x30, Width::B4) & 0xf, 1);

        let mut tis = AmdTpm::tis(clock);
        assert_eq!(tis.mmio_len(), 0x5000);
        // TIS DID_VID at +0xF00 is non-zero and not all-ones.
        let did_vid = tis.read(0xf00, Width::B4);
        assert_ne!(did_vid, 0);
        assert_ne!(did_vid, 0xffff_ffff);
    }

    #[test]
    fn espi_decode_follows_live_enable_base_and_inclusive_size() {
        let mut espi = FchEspiMmio::default();
        espi.program_io_ranges(&[(0x62, 5)]);
        assert!(espi.decodes_port(0x60, Width::B1));
        assert!(!espi.decodes_port(0x2e, Width::B1));
        assert_eq!(espi.io_windows(0x66, Width::B1), 1);
        assert_eq!(espi.io_windows(0x66, Width::B2), 0);
        espi.write(0x82, Width::B2, 0x66);
        assert_eq!(espi.io_windows(0x66, Width::B1), 1);
        espi.write(0x42, Width::B2, 2);
        assert_eq!(espi.io_windows(0x66, Width::B1), 1 | (1 << 5));
        espi.write(0x44, Width::B2, 0x3f8);
        assert_eq!(espi.io_windows(0x62, Width::B1), 0);
        assert_eq!(espi.io_windows(0x66, Width::B1), 1 << 5);
    }

    #[test]
    fn shared_fch_mmio_aoac_16bit_write_derives_status_from_ctrl() {
        let mut fch = SharedFchMmio::new();
        assert_eq!(fch.read(0x1e40, Width::B2), 0x0308);
        // 16-bit write with high byte 0 must not clobber read-only status byte.
        fch.write(0x1e40, Width::B2, 0x0008);
        assert_eq!(fch.read(0x1e40, Width::B2), 0x0308);
        // Clearing PwrOnDev clears status.
        fch.write(0x1e40, Width::B2, 0x0000);
        assert_eq!(fch.read(0x1e40, Width::B2), 0x0000);
    }
}
