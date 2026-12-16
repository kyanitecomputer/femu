//! Composable multi-socket AMD server fabric primitives (`ServerFabric<S, D>`).
//!
//! Every AMD server generation (Naples, Rome, Milan, Genoa, Turin, Venice)
//! shares the same outer fabric structure:
//! - One Data Fabric PCI node per `(socket, die)` at `00:(0x18 + node).0..7`
//! - One SMN engine per node (`S: SmnNode`)
//! - One or more root bridges per node, keyed by `(segment, bus)` so multi-segment
//!   2P topologies never collide on 8-bit bus numbers
//! - Per-RB Host Bridge (`bus:00.0`, SMN index/data at `0x60`/`0xB8`/`0xC4`),
//!   IOMMU (`bus:00.2`, SMN-aliased capability block + MMIO), and NBIO IOAPIC
//! - Per-node PSP BAR MMIO and optional secondary FCH ACPI MMIO window.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use femu_bus::{Device, Hit, Latch, Ram, Width};
use femu_pc::CpuTopology;
use femu_pc::ioapic::IoApic;
use femu_pci::{Header, Identity, PcieFunction};

use crate::iommu::AmdIommu;

/// AMD PCI vendor ID.
pub const AMD_VENDOR: u16 = 0x1022;

/// Default AMD IOMMU capability header (type 0x0F, 64-bit, EFRSup).
pub const IOMMU_CAP_HEADER_DEFAULT: u32 = 0x0800_000f;
/// Default AMD IOMMU capability misc info (MSI num = 0).
pub const IOMMU_CAP_MISC_DEFAULT: u32 = 0x0000_0000;

/// Valid socket count for an AMD server machine (1P or 2P).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SocketCount {
    One = 1,
    Two = 2,
}

impl SocketCount {
    /// Parses `1` or `2`; rejects any other socket count.
    pub const fn new(n: u8) -> Option<Self> {
        match n {
            1 => Some(Self::One),
            2 => Some(Self::Two),
            _ => None,
        }
    }

    pub const fn get(self) -> u8 {
        self as u8
    }
}

/// Unique PCI `(segment, bus)` key preventing 8-bit bus wraparound on 2P/multi-segment topologies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PciSegBus {
    pub segment: u16,
    pub bus: u8,
}

impl PciSegBus {
    pub const fn new(segment: u16, bus: u8) -> Self {
        Self { segment, bus }
    }

    /// Constructs from a flat linear bus number (`segment = linear >> 8`, `bus = linear & 0xff`).
    pub const fn from_linear(linear_bus: u16) -> Self {
        Self {
            segment: linear_bus >> 8,
            bus: (linear_bus & 0xff) as u8,
        }
    }
}

/// Decoded PCIe ECAM address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcamAddr {
    pub segment: u16,
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub reg: u16,
}

/// Decodes a physical address inside an AMD `MMIO_CONF_BASE` ECAM aperture.
///
/// Supports `bus_bits` up to 12 (up to 4096 buses / 16 PCI segments).
pub fn decode_ecam(addr: u64, mmconf_base: u64, bus_bits: u8) -> Option<EcamAddr> {
    if bus_bits == 0 || bus_bits > 12 {
        return None;
    }
    let size = 1u64 << (u32::from(bus_bits) + 20);
    if addr < mmconf_base || addr >= mmconf_base.checked_add(size)? {
        return None;
    }
    let off = addr - mmconf_base;
    let linear_bus = (off >> 20) as u16;
    Some(EcamAddr {
        segment: linear_bus >> 8,
        bus: (linear_bus & 0xff) as u8,
        dev: ((off >> 15) & 0x1f) as u8,
        func: ((off >> 12) & 0x07) as u8,
        reg: (off & 0xfff) as u16,
    })
}

/// Validated per-socket/per-die core count (`1..=8`, 1 thread per core).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoreCount(usize);

impl CoreCount {
    pub const ONE: Self = Self(1);

    pub const fn new(count: usize) -> Option<Self> {
        if count >= 1 && count <= 8 {
            Some(Self(count))
        } else {
            None
        }
    }

    pub const fn get(self) -> usize {
        self.0
    }
}

impl Default for CoreCount {
    fn default() -> Self {
        Self::ONE
    }
}

/// Deterministic multi-socket AMD server topology description.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketTopology {
    pub sockets: SocketCount,
    pub dies_per_socket: u8,
    pub rbs_per_die: u8,
    pub buses_per_rb: u8,
    pub cores_per_die: usize,
    /// Bit shift for socket ID in the extended APIC ID (e.g. 6 -> Socket 1 starts at 0x40).
    pub apic_socket_shift: u8,
    /// Bit shift for die ID in the extended APIC ID (0 when single-die per socket).
    pub apic_die_shift: u8,
}

impl SocketTopology {
    pub const fn total_nodes(&self) -> usize {
        self.sockets.get() as usize * self.dies_per_socket as usize
    }

    pub const fn total_rbs(&self) -> usize {
        self.total_nodes() * self.rbs_per_die as usize
    }

    pub const fn total_cores(&self) -> usize {
        self.total_nodes() * self.cores_per_die
    }

    pub const fn node_index(&self, socket: u8, die: u8) -> usize {
        socket as usize * self.dies_per_socket as usize + die as usize
    }

    /// DF PCI device number on bus 0 (`0x18..=0x1f`).
    pub const fn df_pci_dev(&self, socket: u8, die: u8) -> u8 {
        0x18 + self.node_index(socket, die) as u8
    }

    /// Linear `(segment, bus)` base for `(socket, die, rb)`.
    pub const fn rb_seg_bus(&self, socket: u8, die: u8, rb: u8) -> PciSegBus {
        let global_rb = self.node_index(socket, die) as u16 * self.rbs_per_die as u16 + rb as u16;
        PciSegBus::from_linear(global_rb * self.buses_per_rb as u16)
    }

    /// Builds the per-CPU [`CpuTopology`] table for [`femu_pc::CpuModel::topology`].
    pub fn cpu_topologies(&self) -> Vec<CpuTopology> {
        let total = self.total_cores();
        let mut out = Vec::with_capacity(total);
        for socket in 0..self.sockets.get() {
            for die in 0..self.dies_per_socket {
                let base_apic = (u32::from(socket) << self.apic_socket_shift)
                    | (u32::from(die) << self.apic_die_shift);
                for local in 0..self.cores_per_die {
                    out.push(CpuTopology {
                        apic_id: base_apic | (local as u32),
                        cores: total,
                        socket,
                        die,
                        sockets: self.sockets.get(),
                        dies_per_socket: self.dies_per_socket,
                        apic_socket_shift: self.apic_socket_shift,
                    });
                }
            }
        }
        out
    }
}

/// Generation-specific SMN fabric engine for one `(socket, die)` node.
pub trait SmnNode {
    fn read(&mut self, addr: u32) -> u32;
    fn write(&mut self, addr: u32, value: u32);

    /// Sets the active root bridge on generations whose SMN registers depend on
    /// the host bridge that initiated the SMN access (e.g. Genoa/Turin).
    fn set_active_rb(&mut self, _rb: u8) {}

    /// Enabled PSP BAR MMIO window `(base, size)` for this node, if decoded.
    fn psp_bar(&self) -> Option<(u64, u64)> {
        None
    }

    /// SMN base address corresponding to offset 0 of this node's PSP BAR.
    fn psp_smn_base(&self) -> u32 {
        0x0380_0000
    }

    /// Enabled NBIO IOAPIC MMIO base for root bridge `rb` on this node, if decoded.
    fn nbio_ioapic_bar(&self, _rb: u8) -> Option<u64> {
        None
    }

    /// Pending/configured NBIO IOAPIC ID register value for root bridge `rb`, if non-zero.
    fn nbio_ioapic_id(&self, _rb: u8) -> Option<u32> {
        None
    }

    /// Enabled secondary FCH ACPI MMIO base (`0x2000` bytes) for this node, if decoded.
    fn secondary_fch_mmio(&self) -> Option<u64> {
        None
    }

    /// Appends logical CPU indices released by this node's SMU/CCX since the last call.
    fn drain_released_cores(&mut self, _base_cpu: usize, _out: &mut Vec<usize>) {}
}

/// Generation-specific Data Fabric PCI node (`00:(0x18 + node).0..7`).
pub trait DfNode {
    fn read_func(&mut self, func: u8, offset: u64, width: Width) -> u64;
    fn write_func(&mut self, func: u8, offset: u64, width: Width, value: u64);
    fn func_name(&self, _func: u8, _offset: u64) -> Option<String> {
        None
    }

    /// Resolves `(segment, bus)` through live `CfgAddressMap` registers to
    /// `(fabric_id, base_bus)`. Returns `Some(None)` when live routing is
    /// active and no enabled rule matches (master-abort); `None` uses static map.
    fn route_cfg(&mut self, _seg: u16, _bus: u8) -> Option<Option<(u16, u8)>> {
        None
    }

    /// Resolves `addr` through live DF MMIO rules to a destination fabric ID.
    /// Returns `Some(None)` when live routing is active and no enabled rule
    /// matches (master-abort); `None` uses static BAR matching.
    fn route_mmio(&mut self, _addr: u64) -> Option<Option<u16>> {
        None
    }
}

/// Generic AMD Host Bridge (`<rb_bus>:00.0`) forwarding SMN index/data pairs
/// (`0x60/0x64`, `0xB8/0xBC`, `0xC4/0xC8`) to its node's [`SmnNode`].
pub struct HostBridge<S: SmnNode> {
    header: Header,
    smn: Rc<RefCell<S>>,
    rb_on_node: u8,
    smn_idx_60: u32,
    smn_idx_b8: u32,
    smn_idx_c4: u32,
    extra: Latch<0xfc0>,
}

impl<S: SmnNode> HostBridge<S> {
    pub fn new(device_id: u16, smn: Rc<RefCell<S>>, rb_on_node: u8) -> Self {
        let header = Header::new(Identity {
            vendor: AMD_VENDOR,
            device: device_id,
            revision: 0x00,
            class: 0x06_00_00,
            header_type: 0x80,
        });
        Self {
            header,
            smn,
            rb_on_node,
            smn_idx_60: 0,
            smn_idx_b8: 0,
            smn_idx_c4: 0,
            extra: Latch::default(),
        }
    }
}

impl<S: SmnNode> Device for HostBridge<S> {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        if offset < 0x40 {
            return self.header.read(offset, width);
        }
        let aligned = offset & !3;
        let shift = (offset & 3) * 8;
        let val = match aligned {
            0x60 => self.smn_idx_60,
            0x64 => {
                let mut smn = self.smn.borrow_mut();
                smn.set_active_rb(self.rb_on_node);
                smn.read(self.smn_idx_60)
            }
            0x70 => u32::from(self.rb_on_node),
            0xb8 => self.smn_idx_b8,
            0xbc => {
                let mut smn = self.smn.borrow_mut();
                smn.set_active_rb(self.rb_on_node);
                smn.read(self.smn_idx_b8)
            }
            0xc4 => self.smn_idx_c4,
            0xc8 => {
                let mut smn = self.smn.borrow_mut();
                smn.set_active_rb(self.rb_on_node);
                smn.read(self.smn_idx_c4)
            }
            _ => return self.extra.read(offset - 0x40, width),
        };
        (u64::from(val) >> shift) & width.mask()
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        if offset < 0x40 {
            self.header.write(offset, width, value);
            return;
        }
        let aligned = offset & !3;
        let shift = (offset & 3) * 8;
        let mask = (width.mask() as u32) << shift;
        let shifted = ((value as u32) << shift) & mask;
        match aligned {
            0x60 => self.smn_idx_60 = (self.smn_idx_60 & !mask) | shifted,
            0x64 => {
                let mut smn = self.smn.borrow_mut();
                smn.set_active_rb(self.rb_on_node);
                let cur = if width == Width::B4 {
                    0
                } else {
                    smn.read(self.smn_idx_60)
                };
                smn.write(self.smn_idx_60, (cur & !mask) | shifted);
            }
            0xb8 => self.smn_idx_b8 = (self.smn_idx_b8 & !mask) | shifted,
            0xbc => {
                let mut smn = self.smn.borrow_mut();
                smn.set_active_rb(self.rb_on_node);
                let cur = if width == Width::B4 {
                    0
                } else {
                    smn.read(self.smn_idx_b8)
                };
                smn.write(self.smn_idx_b8, (cur & !mask) | shifted);
            }
            0xc4 => self.smn_idx_c4 = (self.smn_idx_c4 & !mask) | shifted,
            0xc8 => {
                let mut smn = self.smn.borrow_mut();
                smn.set_active_rb(self.rb_on_node);
                let cur = if width == Width::B4 {
                    0
                } else {
                    smn.read(self.smn_idx_c4)
                };
                smn.write(self.smn_idx_c4, (cur & !mask) | shifted);
            }
            _ => self.extra.write(offset - 0x40, width, value),
        }
    }

    fn name(&self, offset: u64) -> Option<String> {
        match offset & !3 {
            0x60 => Some("smn_index_60".into()),
            0x64 => Some(format!("smn[{:#010x}]", self.smn_idx_60)),
            0xb8 => Some("smn_index".into()),
            0xbc => Some(format!("smn[{:#010x}]", self.smn_idx_b8)),
            0xc4 => Some("smn_index_c4".into()),
            0xc8 => Some(format!("smn[{:#010x}]", self.smn_idx_c4)),
            _ if offset < 0x40 => self.header.name(offset),
            _ => None,
        }
    }
}

/// Generic PSP BAR MMIO window forwarding accesses to `S::psp_smn_base() + offset`.
pub struct PspBarMmio<S: SmnNode> {
    smn: Rc<RefCell<S>>,
}

impl<S: SmnNode> PspBarMmio<S> {
    pub fn new(smn: Rc<RefCell<S>>) -> Self {
        Self { smn }
    }
}

impl<S: SmnNode> Device for PspBarMmio<S> {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        let aligned = (offset & !3) as u32;
        let shift = (offset & 3) * 8;
        let mut smn = self.smn.borrow_mut();
        let base = smn.psp_smn_base();
        let val = smn.read(base.wrapping_add(aligned));
        (u64::from(val) >> shift) & width.mask()
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        let aligned = (offset & !3) as u32;
        let shift = (offset & 3) * 8;
        let mask = (width.mask() as u32) << shift;
        let mut smn = self.smn.borrow_mut();
        let base = smn.psp_smn_base();
        let addr = base.wrapping_add(aligned);
        let cur = if width == Width::B4 {
            0
        } else {
            smn.read(addr)
        };
        let next = (cur & !mask) | (((value as u32) << shift) & mask);
        smn.write(addr, next);
    }

    fn name(&self, offset: u64) -> Option<String> {
        Some(format!("psp_bar[{offset:#07x}]"))
    }
}

/// Generic AMD IOMMU PCI function (`<rb_bus>:00.2`) aliasing its capability block
/// (`0x40..0x54`) to its node's SMN.
pub struct IommuPci<S: SmnNode> {
    func: PcieFunction,
    smn: Rc<RefCell<S>>,
    smn_base: u32,
    mmio_size: u64,
}

impl<S: SmnNode> IommuPci<S> {
    pub fn new(device_id: u16, smn: Rc<RefCell<S>>, smn_base: u32, mmio_size: u64) -> Self {
        {
            let mut s = smn.borrow_mut();
            s.write(smn_base + 0x40, IOMMU_CAP_HEADER_DEFAULT);
            s.write(smn_base + 0x44, 0);
            s.write(smn_base + 0x48, 0);
            s.write(smn_base + 0x50, IOMMU_CAP_MISC_DEFAULT);
        }
        let mut func = PcieFunction::new(Identity {
            vendor: AMD_VENDOR,
            device: device_id,
            revision: 0x00,
            class: 0x08_06_00,
            header_type: 0x00,
        });
        for bar in 0..6 {
            func.header.set_unused_bar(bar);
        }
        func.header.status.set(0x0010); // Capabilities List
        func.header.capabilities_ptr.set(0x40);
        Self {
            func,
            smn,
            smn_base,
            mmio_size,
        }
    }

    pub fn mmio_base(&self) -> Option<u64> {
        let mut s = self.smn.borrow_mut();
        let lo = s.read(self.smn_base + 0x44);
        if lo & 1 == 0 {
            return None;
        }
        let hi = s.read(self.smn_base + 0x48);
        let mask = !(self.mmio_size - 1) as u32;
        let base = (u64::from(hi) << 32) | u64::from(lo & mask);
        (base != 0).then_some(base)
    }

    pub fn mmio_size(&self) -> u64 {
        self.mmio_size
    }
}

impl<S: SmnNode> Device for IommuPci<S> {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        if (0x40..0x54).contains(&offset) {
            let aligned = (offset as u32) & !3;
            let shift = (offset & 3) * 8;
            let val = self.smn.borrow_mut().read(self.smn_base + aligned);
            return (u64::from(val) >> shift) & width.mask();
        }
        self.func.read(offset, width)
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        if (0x40..0x54).contains(&offset) {
            let aligned = (offset as u32) & !3;
            let shift = (offset & 3) * 8;
            let mask = (width.mask() as u32).wrapping_shl(shift as u32);
            let shifted = (value as u32).wrapping_shl(shift as u32) & mask;
            let mut smn = self.smn.borrow_mut();
            let cur = if width == Width::B4 {
                0
            } else {
                smn.read(self.smn_base + aligned)
            };
            smn.write(self.smn_base + aligned, (cur & !mask) | shifted);
            return;
        }
        self.func.write(offset, width, value);
    }

    fn name(&self, offset: u64) -> Option<String> {
        Some(format!("iommu_pci[{offset:#x}]"))
    }
}

/// Combined IOMMU PCI function and MMIO controller for one root bridge.
pub struct IommuSlot<S: SmnNode> {
    pub pci: IommuPci<S>,
    pub iommu: AmdIommu,
}

/// One `(socket, die)` node in [`ServerFabric`].
pub struct FabricNode<S: SmnNode, D: DfNode> {
    pub socket: u8,
    pub die: u8,
    pub base_cpu: usize,
    pub smn: Rc<RefCell<S>>,
    pub df: Rc<RefCell<D>>,
    df_funcs: [DfFunc<D>; 8],
    pub psp_mmio: PspBarMmio<S>,
    pub secondary_fch: Latch<0x2000>,
}

/// Owned PCI function adapter (`0..8`) for a shared [`DfNode`].
struct DfFunc<D: DfNode> {
    df: Rc<RefCell<D>>,
    func: u8,
}

impl<D: DfNode> Device for DfFunc<D> {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        self.df.borrow_mut().read_func(self.func, offset, width)
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        self.df
            .borrow_mut()
            .write_func(self.func, offset, width, value);
    }

    fn name(&self, offset: u64) -> Option<String> {
        self.df.borrow().func_name(self.func, offset)
    }
}

/// One root bridge owned by a [`FabricNode`], keyed by [`PciSegBus`].
pub struct RootBridgeSlot<S: SmnNode> {
    pub node: usize,
    pub rb_on_node: u8,
    pub host_bridge: HostBridge<S>,
    pub iommu: Option<IommuSlot<S>>,
    pub ioapic: IoApic,
    pub ioapic_dev_id: u16,
}

/// Resolves a redirection entry of the IOAPIC with requester ID `dev_id`
/// through the root bridge's IOMMU, or passes the raw vector when it has none.
fn resolve_ioapic_vector<S: SmnNode>(
    iommu: Option<&IommuSlot<S>>,
    ram: &mut Ram,
    dev_id: u16,
    rte: u64,
) -> Option<u8> {
    match iommu {
        Some(slot) => slot.iommu.resolve_ioapic_vector(ram, dev_id, rte),
        None => Some((rte & 0xff) as u8),
    }
}

/// Source requester ID of the FCH IOAPIC (`00:14.0`). The IOMMU indexes its
/// device table with it to find the interrupt remapping table.
pub const FCH_IOAPIC_DEV_ID: u16 = 0x00a0;

/// PCI function view borrowing one [`DfNode`] function (`0..8`) as a [`Device`].
pub struct DfFuncView<'a, D: DfNode> {
    df: &'a mut D,
    func: u8,
}

impl<D: DfNode> Device for DfFuncView<'_, D> {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        self.df.read_func(self.func, offset, width)
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        self.df.write_func(self.func, offset, width, value);
    }

    fn name(&self, offset: u64) -> Option<String> {
        self.df.func_name(self.func, offset)
    }
}

enum MmioHit {
    Psp(usize, u64),
    SecondaryFch(usize, u64),
    Iommu(PciSegBus, u64),
    IoApic(PciSegBus, u64),
}

/// Reusable multi-socket AMD server fabric routing DF nodes, per-RB host
/// bridges, IOMMUs, NBIO IOAPICs, per-node PSP BARs, and secondary FCH MMIOs.
pub struct ServerFabric<S: SmnNode, D: DfNode> {
    pub nodes: Vec<FabricNode<S, D>>,
    pub rbs: BTreeMap<PciSegBus, RootBridgeSlot<S>>,
    fabric_ids: BTreeMap<u16, PciSegBus>,
    /// Optional external primary DF node used for live `route_cfg`/`route_mmio`
    /// when this fabric only owns peer sockets/dies (e.g. Phoenix / Zeppelin).
    routing_df: Option<Rc<RefCell<D>>>,
}

impl<S: SmnNode, D: DfNode> Default for ServerFabric<S, D> {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            rbs: BTreeMap::new(),
            fabric_ids: BTreeMap::new(),
            routing_df: None,
        }
    }
}

impl<S: SmnNode, D: DfNode> ServerFabric<S, D> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the primary DF node queried for live `CfgAddressMap` and MMIO rules.
    pub fn set_routing_df(&mut self, df: Rc<RefCell<D>>) {
        self.routing_df = Some(df);
    }

    fn routing_df(&self) -> Option<&Rc<RefCell<D>>> {
        self.routing_df
            .as_ref()
            .or_else(|| self.nodes.first().map(|n| &n.df))
    }

    pub fn add_node(
        &mut self,
        socket: u8,
        die: u8,
        base_cpu: usize,
        smn: Rc<RefCell<S>>,
        df: D,
    ) -> usize {
        let index = self.nodes.len();
        let psp_mmio = PspBarMmio::new(Rc::clone(&smn));
        let df = Rc::new(RefCell::new(df));
        let df_funcs = std::array::from_fn(|f| DfFunc {
            df: Rc::clone(&df),
            func: f as u8,
        });
        self.nodes.push(FabricNode {
            socket,
            die,
            base_cpu,
            smn,
            df,
            df_funcs,
            psp_mmio,
            secondary_fch: Latch::default(),
        });
        index
    }

    pub fn add_root_bridge(&mut self, seg_bus: PciSegBus, slot: RootBridgeSlot<S>) {
        self.rbs.insert(seg_bus, slot);
    }

    /// Registers a root bridge bound to its DF destination `fabric_id` so live
    /// `CfgAddressMap` and MMIO rules resolve directly to it.
    pub fn add_root_bridge_routed(
        &mut self,
        seg_bus: PciSegBus,
        fabric_id: u16,
        slot: RootBridgeSlot<S>,
    ) {
        self.fabric_ids.insert(fabric_id, seg_bus);
        self.rbs.insert(seg_bus, slot);
    }

    fn resolve_rb_key(&self, seg: u16, bus: u8) -> Option<PciSegBus> {
        if !self.fabric_ids.is_empty()
            && let Some(route) = self
                .routing_df()
                .and_then(|df| df.borrow_mut().route_cfg(seg, bus))
        {
            let (fid, base_bus) = route?;
            if bus != base_bus {
                return None;
            }
            return self.fabric_ids.get(&fid).copied();
        }
        let key = PciSegBus::new(seg, bus);
        self.rbs.contains_key(&key).then_some(key)
    }

    /// Returns true if `addr` targets a DF node, Host Bridge, or IOMMU owned by this fabric.
    pub fn has_pci(&self, addr: EcamAddr) -> bool {
        if addr.segment == 0
            && addr.bus == 0
            && addr.dev >= 0x18
            && usize::from(addr.dev - 0x18) < self.nodes.len()
            && usize::from(addr.func) < 8
        {
            return true;
        }
        let Some(key) = self.resolve_rb_key(addr.segment, addr.bus) else {
            return false;
        };
        let Some(slot) = self.rbs.get(&key) else {
            return false;
        };
        matches!((addr.dev, addr.func), (0, 0))
            || (matches!((addr.dev, addr.func), (0, 2)) && slot.iommu.is_some())
    }

    /// Returns a [`Hit`] for a PCI config access targeting a DF node
    /// (`00:18..1F.0..7`), a root-bridge Host Bridge (`<seg,bus>:00.0`), or
    /// an IOMMU PCI function (`<seg,bus>:00.2`).
    pub fn pci_hit(&mut self, addr: EcamAddr) -> Option<Hit<'_>> {
        let reg = u64::from(addr.reg);
        if addr.segment == 0
            && addr.bus == 0
            && addr.dev >= 0x18
            && usize::from(addr.dev - 0x18) < self.nodes.len()
        {
            let node = &mut self.nodes[usize::from(addr.dev - 0x18)];
            return node
                .df_funcs
                .get_mut(usize::from(addr.func))
                .map(|df| Hit::new(df, reg, "pci df"));
        }

        let key = self.resolve_rb_key(addr.segment, addr.bus)?;
        let slot = self.rbs.get_mut(&key)?;
        match (addr.dev, addr.func) {
            (0, 0) => Some(Hit::new(&mut slot.host_bridge, reg, "pci host_bridge")),
            (0, 2) => slot
                .iommu
                .as_mut()
                .map(|iommu| Hit::new(&mut iommu.pci, reg, "iommu_pci")),
            _ => None,
        }
    }

    /// Returns true if `addr` falls within any node's PSP BAR, secondary FCH
    /// ACPI MMIO, or any root bridge's IOMMU MMIO or NBIO IOAPIC.
    pub fn has_mmio(&self, addr: u64) -> bool {
        self.find_mmio(addr).is_some()
    }

    /// Returns a [`Hit`] for an MMIO access targeting any node's PSP BAR,
    /// secondary FCH ACPI MMIO, or any root bridge's IOMMU MMIO or NBIO IOAPIC.
    pub fn mmio_hit(&mut self, addr: u64) -> Option<Hit<'_>> {
        let (label, offset, dev) = self.mmio_device(addr)?;
        Some(Hit::new(dev, offset, label))
    }

    /// Handles a PCI config read/write for DF nodes (`00:18..1F.0..7`),
    /// root-bridge Host Bridges (`<seg,bus>:00.0`), or IOMMUs (`<seg,bus>:00.2`).
    /// Returns `Some((label, value))` if the fabric decoded the address.
    pub fn pci_access(
        &mut self,
        addr: EcamAddr,
        width: Width,
        write: Option<u64>,
    ) -> Option<(&'static str, u64)> {
        // Data Fabric nodes on segment 0, bus 0, devices 0x18..0x18 + nodes.len().
        if addr.segment == 0
            && addr.bus == 0
            && addr.dev >= 0x18
            && usize::from(addr.dev - 0x18) < self.nodes.len()
        {
            let node = &mut self.nodes[usize::from(addr.dev - 0x18)];
            let df_func = node.df_funcs.get_mut(usize::from(addr.func))?;
            let val = match write {
                Some(v) => {
                    df_func.write(u64::from(addr.reg), width, v);
                    v
                }
                None => df_func.read(u64::from(addr.reg), width),
            };
            return Some(("df", val));
        }

        let key = self.resolve_rb_key(addr.segment, addr.bus)?;
        let slot = self.rbs.get_mut(&key)?;
        match (addr.dev, addr.func) {
            (0, 0) => {
                let val = match write {
                    Some(v) => {
                        slot.host_bridge.write(u64::from(addr.reg), width, v);
                        v
                    }
                    None => slot.host_bridge.read(u64::from(addr.reg), width),
                };
                Some(("host_bridge", val))
            }
            (0, 2) => {
                let iommu = slot.iommu.as_mut()?;
                let val = match write {
                    Some(v) => {
                        iommu.pci.write(u64::from(addr.reg), width, v);
                        v
                    }
                    None => iommu.pci.read(u64::from(addr.reg), width),
                };
                Some(("iommu_pci", val))
            }
            _ => None,
        }
    }

    fn find_mmio(&self, addr: u64) -> Option<MmioHit> {
        let routed_key = if !self.fabric_ids.is_empty()
            && let Some(route) = self
                .routing_df()
                .and_then(|df| df.borrow_mut().route_mmio(addr))
        {
            let fid = route?;
            Some(self.fabric_ids.get(&fid).copied())
        } else {
            None
        };
        for (idx, node) in self.nodes.iter().enumerate() {
            let smn = node.smn.borrow();
            if let Some((base, size)) = smn.psp_bar()
                && addr >= base
                && addr < base.saturating_add(size)
            {
                let allowed = match routed_key {
                    None => true,
                    Some(Some(k)) => self.rbs.get(&k).is_some_and(|s| s.node == idx),
                    Some(None) => false,
                };
                if allowed {
                    return Some(MmioHit::Psp(idx, addr - base));
                }
            }
            if let Some(base) = smn.secondary_fch_mmio()
                && addr >= base
                && addr < base.saturating_add(0x2000)
            {
                let allowed = match routed_key {
                    None => true,
                    Some(Some(k)) => self.rbs.get(&k).is_some_and(|s| s.node == idx),
                    Some(None) => false,
                };
                if allowed {
                    return Some(MmioHit::SecondaryFch(idx, addr - base));
                }
            }
        }
        for (&key, slot) in &self.rbs {
            if let Some(expected) = routed_key
                && expected != Some(key)
            {
                continue;
            }
            if let Some(iommu_slot) = slot.iommu.as_ref()
                && let Some(base) = iommu_slot.pci.mmio_base()
                && addr >= base
                && addr < base.saturating_add(iommu_slot.pci.mmio_size())
            {
                return Some(MmioHit::Iommu(key, addr - base));
            }
            let ioapic_base = self.nodes[slot.node]
                .smn
                .borrow()
                .nbio_ioapic_bar(slot.rb_on_node);
            if let Some(base) = ioapic_base
                && addr >= base
                && addr < base.saturating_add(0x1000)
            {
                return Some(MmioHit::IoApic(key, addr - base));
            }
        }
        None
    }

    /// Resolves an MMIO access against every node's PSP BAR, secondary FCH
    /// ACPI MMIO, and every root bridge's IOMMU MMIO and NBIO IOAPIC.
    pub fn mmio_device(&mut self, addr: u64) -> Option<(&'static str, u64, &mut dyn Device)> {
        match self.find_mmio(addr)? {
            MmioHit::Psp(idx, off) => Some(("psp_bar", off, &mut self.nodes[idx].psp_mmio)),
            MmioHit::SecondaryFch(idx, off) => {
                Some(("fch_secondary", off, &mut self.nodes[idx].secondary_fch))
            }
            MmioHit::Iommu(key, off) => {
                let iommu = self.rbs.get_mut(&key)?.iommu.as_mut()?;
                Some(("iommu", off, &mut iommu.iommu))
            }
            MmioHit::IoApic(key, off) => {
                let slot = self.rbs.get_mut(&key)?;
                if let Some(id) = self.nodes[slot.node]
                    .smn
                    .borrow()
                    .nbio_ioapic_id(slot.rb_on_node)
                    && id != 0
                {
                    slot.ioapic.set_id(id);
                }
                Some(("nbio_ioapic", off, &mut slot.ioapic))
            }
        }
    }

    /// Processes queued IOMMU command-buffer entries on every root bridge in this fabric.
    pub fn tick_iommus(&mut self, ram: &mut Ram) {
        for slot in self.rbs.values_mut() {
            if let Some(iommu) = slot.iommu.as_mut() {
                iommu.iommu.process_commands(ram);
            }
        }
    }

    /// Resolves a redirection entry of the FCH IOAPIC through the IOMMU of
    /// the IOHC the FCH hangs off, registered at bus 0. Under interrupt
    /// remapping the entry's vector field holds an IRTE index, not a vector.
    pub fn resolve_fch_ioapic_vector(&self, ram: &mut Ram, rte: u64) -> Option<u8> {
        let iommu = self
            .rbs
            .get(&PciSegBus::new(0, 0))
            .and_then(|slot| slot.iommu.as_ref());
        resolve_ioapic_vector(iommu, ram, FCH_IOAPIC_DEV_ID, rte)
    }

    /// Returns true if any NBIO IOAPIC across any socket/die has a pending interrupt.
    pub fn interrupt_pending(&self, ram: &mut Ram) -> bool {
        self.rbs.values().any(|slot| {
            slot.ioapic
                .highest_pending_vector_with(|rte| {
                    resolve_ioapic_vector(slot.iommu.as_ref(), ram, slot.ioapic_dev_id, rte)
                })
                .is_some()
        })
    }

    /// Acknowledges the first pending NBIO IOAPIC interrupt across all nodes,
    /// translating its RTE through that root bridge's IOMMU if enabled.
    pub fn acknowledge_interrupt(&mut self, ram: &mut Ram) -> Option<u8> {
        for slot in self.rbs.values_mut() {
            let dev_id = slot.ioapic_dev_id;
            let iommu = slot.iommu.as_ref();
            if let Some(v) = slot
                .ioapic
                .acknowledge_with(|rte| resolve_ioapic_vector(iommu, ram, dev_id, rte))
            {
                return Some(v);
            }
        }
        None
    }

    /// Broadcasts EOI to every NBIO IOAPIC across all sockets/dies, resolving
    /// remapped RTE vectors through each root bridge's IOMMU if enabled.
    pub fn eoi(&mut self, vector: u8, ram: &mut Ram) {
        for slot in self.rbs.values_mut() {
            let dev_id = slot.ioapic_dev_id;
            let iommu = slot.iommu.as_ref();
            slot.ioapic
                .eoi_with(vector, |rte| resolve_ioapic_vector(iommu, ram, dev_id, rte));
        }
    }

    /// Drains released AP logical CPU indices from every node's SMN engine.
    pub fn drain_released_cores(&mut self, out: &mut Vec<usize>) {
        for node in &self.nodes {
            node.smn
                .borrow_mut()
                .drain_released_cores(node.base_cpu, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_ecam_handles_multi_segment_addresses() {
        let base = 0x3ffb_0000_0000u64;
        // 10 bus bits => 1024 buses (4 segments).
        let e = decode_ecam(
            base + (0x123 << 20) + (0x18 << 15) + (4 << 12) + 0x8c,
            base,
            10,
        )
        .unwrap();
        assert_eq!(e.segment, 1);
        assert_eq!(e.bus, 0x23);
        assert_eq!(e.dev, 0x18);
        assert_eq!(e.func, 4);
        assert_eq!(e.reg, 0x8c);
        assert!(decode_ecam(base + (1 << 30), base, 10).is_none());
    }

    #[test]
    fn socket_topology_builds_non_overlapping_segments_and_apics() {
        // 2P Venice B0: 2 sockets * 2 IODs * 3 RBs * 32 buses = 384 buses (segments 0 and 1).
        let topo = SocketTopology {
            sockets: SocketCount::Two,
            dies_per_socket: 2,
            rbs_per_die: 3,
            buses_per_rb: 0x20,
            cores_per_die: 2,
            apic_socket_shift: 7,
            apic_die_shift: 6,
        };
        assert_eq!(topo.total_nodes(), 4);
        assert_eq!(topo.total_rbs(), 12);
        assert_eq!(topo.df_pci_dev(1, 1), 0x1b);
        assert_eq!(topo.rb_seg_bus(0, 0, 0), PciSegBus::new(0, 0x00));
        assert_eq!(topo.rb_seg_bus(0, 1, 0), PciSegBus::new(0, 0x60));
        assert_eq!(topo.rb_seg_bus(1, 0, 2), PciSegBus::new(1, 0x00));
        assert_eq!(topo.rb_seg_bus(1, 1, 2), PciSegBus::new(1, 0x60));

        let cpus = topo.cpu_topologies();
        assert_eq!(cpus.len(), 8);
        assert_eq!(cpus[0].apic_id, 0x00);
        assert_eq!(cpus[2].apic_id, 0x40);
        assert_eq!(cpus[4].apic_id, 0x80);
        assert_eq!(cpus[6].apic_id, 0xc0);
        assert_eq!(cpus[4].socket, 1);
        assert_eq!(cpus[6].die, 1);
    }
}
