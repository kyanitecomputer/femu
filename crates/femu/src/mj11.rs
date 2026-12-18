//! Gigabyte MJ11-EC0 / MJ11-EC1: AMD EPYC Embedded 3151 (Zeppelin SP4r2) + AST2500 BMC + Intel GbE.

use std::error::Error;
use std::io::Write;
use std::ops::Range;

use femu_amd::fabric::{CoreCount, SocketCount};
use femu_amd::psp_boot::{self, PspBootSlot};
use femu_amd::zeppelin::{Zeppelin, ZeppelinConfig};
use femu_aspeed::host::Ast2500SuperIo;
use femu_bus::Clock;
use femu_net::{
    IntelGbE, IntelGbEConfig, LinkMode, LoopbackWire, MacFamily, NcsiConfig, NcsiNic, PxeConfig,
    PxeWire, WireBackend,
};
use femu_spi::amd::AmdSpi100Config;

use crate::cli::{BmcNcsi, BmcNet};

pub struct Mj11Options {
    pub cores: CoreCount,
    pub sockets: SocketCount,
    pub slot: Option<PspBootSlot>,
    pub spi_locked: bool,
    pub spi_protected_ranges: Vec<(String, Range<u32>)>,
    pub nic: Option<(MacFamily, Option<u16>)>,
    pub nic_link: LinkMode,
    pub pxe_payload: Option<(String, Vec<u8>)>,
}

pub fn chipset(
    flash: Vec<u8>,
    clock: Clock,
    console: Box<dyn Write>,
    opts: &Mj11Options,
) -> Result<Zeppelin, Box<dyn Error>> {
    let boot = psp_boot::load_psp_boot_image_with_slot(&flash, opts.slot)?;
    eprintln!(
        "mj11: PSP loaded 0x62 ({:#x} bytes) at {:#010x}, CS.base={:#010x}, $BL2 at {:#010x} (flash {:#x}, slot={:?}), APOB at {:?}, cores={}",
        boot.reset_image.len(),
        boot.reset_dst,
        boot.reset_cs_base,
        boot.bl2_ram_addr,
        boot.bios_dir_off,
        boot.boot_slot,
        boot.apob_dst.map(|a| format!("{a:#010x}")),
        opts.cores.get(),
    );
    let mut spi = AmdSpi100Config::zeppelin();
    spi.write_protected = opts.spi_locked;
    spi.protected_ranges = opts.spi_protected_ranges.clone();

    let mut zp = Zeppelin::with_config(
        flash,
        boot,
        clock,
        console,
        ZeppelinConfig {
            cores: opts.cores,
            sockets: opts.sockets,
            dies_per_socket: if opts.sockets == SocketCount::Two {
                4
            } else {
                1
            },
            spi,
            ..ZeppelinConfig::default()
        },
    );
    // MJ11 BMC_READY is GPIO149 (fstart polls pin_state == high): drive high so BMC is ready.
    zp.gpio.set_line(149, true);
    // AST2500 Super I/O at 0x2e/0x2f (SUART1 + iLPC2AHB).
    zp.io
        .map(0x2e, 2, "ast2500_sio", Ast2500SuperIo::default())?;

    // Attach onboard Intel GbE NIC behind 00:01.4 (with PxeWire if --pxe was given).
    let (family, dev_id) = opts.nic.unwrap_or((MacFamily::Discrete82574L, None));
    let mut cfg = IntelGbEConfig::new(family)
        .with_mac([0x00, 0x16, 0x3e, 0x4d, 0x4a, 0x11])
        .with_link(opts.nic_link);
    if let Some(id) = dev_id {
        cfg = cfg.with_device_id(id);
    }
    let wire: Box<dyn WireBackend> = match &opts.pxe_payload {
        Some((name, data)) => Box::new(PxeWire::new(PxeConfig::new(name.clone(), data.clone()))),
        None => Box::new(LoopbackWire::new()),
    };
    zp.attach_nic1(IntelGbE::new(cfg, wire));
    Ok(zp)
}

/// The cable on the AST2500 BMC's MAC2 for `--bmc-net`.
///
/// The DHCP wire answers ARP and DHCP like the host-side `--pxe` server, without a boot file.
pub fn bmc_wire(net: BmcNet) -> Box<dyn WireBackend> {
    match net {
        BmcNet::Dhcp => Box::new(PxeWire::new(PxeConfig::new("", Vec::new()))),
        BmcNet::Loopback => Box::new(LoopbackWire::new()),
        BmcNet::None => {
            let mut wire = LoopbackWire::new();
            wire.set_link_up(false);
            Box::new(wire)
        }
    }
}

/// The cable on the AST2500 BMC's MAC1 for `--bmc-ncsi`: the NC-SI sideband of the host NIC.
///
/// Port 0 of the NIC is cabled to a DHCP server on its own network (10.0.3.0/24), so that the
/// lease differs from the one MAC2 gets; the optional second port has no cable.
pub fn bmc_ncsi_wire(ncsi: BmcNcsi, ports: u8) -> Option<Box<dyn WireBackend>> {
    if ncsi == BmcNcsi::None {
        return None;
    }
    let mut lan = PxeConfig::new("", Vec::new());
    lan.server_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x03];
    lan.server_ip = [10, 0, 3, 2];
    lan.client_ip = [10, 0, 3, 15];
    let mut wires: Vec<Box<dyn WireBackend>> = vec![Box::new(PxeWire::new(lan))];
    if ports >= 2 {
        let mut unplugged = LoopbackWire::new();
        unplugged.set_link_up(false);
        wires.push(Box::new(unplugged));
    }
    Some(Box::new(NcsiNic::new(NcsiConfig::default(), wires)))
}
