//! Runs a firmware image from the reset vector and logs what it touches.
#![forbid(unsafe_code)]

mod ast2500;
mod b450;
mod cli;
mod drives;
mod dual;
mod fw16;
mod k11;
mod linux;
mod md25_cg0;
mod mj11;
mod phoenix;
mod report;
mod runner;
mod s8030;
mod setup;
mod sp5;
mod summary;
mod t480_ec;
mod thinkpad;
mod x220;
mod x60;
mod x61;

use std::error::Error;
use std::fs::File;
use std::io;
use std::ops::DerefMut;
use std::path::Path;
use std::process::ExitCode;

use cli::{Board, CliAction, NicSpec, Options, USAGE};
use femu_amd::psp_boot::Sp3Gen;
use femu_amd::smn::AmdSoc;
use femu_bus::Clock;
use femu_intel::ich::IchSouthbridge;
use femu_intel::{merom, model_206ax, yonah};
use femu_net::{
    HostForward, IntelGbE, IntelGbEConfig, LoopbackWire, NcsiConfig, NcsiNic, PxeConfig, PxeWire,
    UserWire, WireBackend,
};
use femu_pc::ata::AtaDrive;
use femu_pc::{Chipset, CpuModel, Machine, Trace};
use femu_pci::Bdf;
use femu_smbus::Eeprom;
use setup::SpdEntry;

/// The cable on the AST2500 BMC's MAC2 for `--bmc-net`.
///
/// The DHCP wire answers ARP and DHCP like the host-side `--pxe` server, without a boot file.
fn bmc_wire(
    net: cli::BmcNet,
    forwards: &[HostForward],
    clock: Clock,
) -> Result<Box<dyn WireBackend>, String> {
    Ok(match net {
        cli::BmcNet::Dhcp => Box::new(PxeWire::new(PxeConfig::new("", Vec::new()))),
        cli::BmcNet::User => {
            let cfg = PxeConfig::new("", Vec::new());
            let guest = cfg.client_ip;
            let wire =
                UserWire::new(cfg, clock, forwards).map_err(|e| format!("--bmc-hostfwd: {e}"))?;
            for f in forwards {
                eprintln!(
                    "femu: forwarding host {} to BMC {}.{}.{}.{}:{}",
                    f.bind, guest[0], guest[1], guest[2], guest[3], f.guest_port
                );
            }
            Box::new(wire)
        }
        cli::BmcNet::Loopback => Box::new(LoopbackWire::new()),
        cli::BmcNet::None => {
            let mut wire = LoopbackWire::new();
            wire.set_link_up(false);
            Box::new(wire)
        }
    })
}

/// The cable on the AST2500 BMC's MAC1 for `--bmc-ncsi`: the NC-SI sideband of the host NIC.
///
/// Port 0 of the NIC is cabled to a DHCP server on its own network (10.0.3.0/24), so that the
/// lease differs from the one MAC2 gets; the optional second port has no cable.
fn bmc_ncsi_wire(ncsi: cli::BmcNcsi, ports: u8) -> Option<Box<dyn WireBackend>> {
    if ncsi == cli::BmcNcsi::None {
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

/// Cables the BMC's MAC2 as `--bmc-net` asks (an in-process DHCP server by default) and its
/// MAC1 as `--bmc-ncsi` asks (nothing by default).
fn attach_bmc_net(
    soc: &mut femu_aspeed::Ast2500,
    options: &Options,
    clock: Clock,
) -> Result<(), Box<dyn Error>> {
    // Forwarded ports need the stack of the user net, which they therefore imply.
    let net = options
        .bmc
        .net
        .unwrap_or(if options.bmc.hostfwd.is_empty() {
            cli::BmcNet::default()
        } else {
            cli::BmcNet::User
        });
    soc.mac2
        .attach_wire(bmc_wire(net, &options.bmc.hostfwd, clock)?);
    if let Some(wire) = bmc_ncsi_wire(options.bmc.ncsi, options.bmc.ncsi_ports) {
        soc.mac1.attach_wire(wire);
    }
    Ok(())
}

fn read_spds(entries: &[(u8, std::path::PathBuf)]) -> Result<Vec<SpdEntry>, Box<dyn Error>> {
    let mut spds = Vec::with_capacity(entries.len());
    for (address, file) in entries {
        let contents = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
        if contents.is_empty() {
            return Err(format!("{}: empty SPD image", file.display()).into());
        }
        spds.push((*address, contents));
    }
    Ok(spds)
}

fn run_machine<C>(
    mut chipset: C,
    spds: Vec<(u8, Vec<u8>)>,
    cpu: CpuModel,
    clock: Clock,
    trace: Trace,
    options: &Options,
) -> Result<(), Box<dyn Error>>
where
    C: Chipset + DerefMut<Target = IchSouthbridge>,
{
    for (address, contents) in spds {
        chipset.smbus.bus.attach(address, Eeprom::new(contents));
    }
    if let Some(path) = &options.cmos {
        let image = runner::read_cmos_file(path)?;
        chipset.cmos.load(&image);
    }
    if let Some(path) = &options.disk
        && !chipset.pci_endpoints.contains_key(&Bdf::new(0, 0x1f, 2))
    {
        let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        chipset
            .ata_primary
            .attach(0, AtaDrive::new(data, "FEMU HDD"));
    }
    if let Some(nic_spec) = options.nic {
        let nic_bdf = Bdf::new(0, 0x19, 0);
        let mac = [0x00, 0x16, 0x3E, 0x52, 0x54, 0x01];
        let endpoint: Box<dyn femu_pci::PciEndpoint> = match nic_spec {
            NicSpec::IntelGbE { family, device_id } => {
                let mut cfg = IntelGbEConfig::new(family)
                    .with_mac(mac)
                    .with_link(options.nic_link)
                    .with_bar0_base(0xE000_0000)
                    .with_bar1_base(0xE002_0000)
                    .with_interrupt_line(11);
                if let Some(id) = device_id {
                    cfg = cfg.with_device_id(id);
                }
                Box::new(
                    IntelGbE::new(cfg, Box::new(LoopbackWire::new()))
                        .with_irq_line(chipset.endpoint_irq_line(nic_bdf)),
                )
            }
            NicSpec::I40e => Box::new(femu_i40e::I40e::new(
                0x1572,
                mac,
                Box::new(LoopbackWire::new()),
            )),
        };
        chipset.attach_pci_endpoint(nic_bdf, endpoint);
    }
    if let Some(path) = &options.sd {
        let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut cfg = femu_sdhci::SdhciConfig::pci_v2();
        if matches!(options.board, Board::X60 | Board::X61) {
            cfg.personality = femu_sdhci::SdhciPersonality::Pci {
                vendor: 0x1180,
                device: 0x0822,
            };
        }
        let card = femu_sdhci::Card::Sd(femu_sdhci::SdCard::sdhc(data));
        let ctrl = femu_sdhci::SdhciController::new(cfg, clock.clone(), Some(card));
        if matches!(options.board, Board::X60 | Board::X61) {
            chipset.attach_endpoint_behind_pci_bridge(0, 2, Box::new(ctrl));
        } else {
            chipset.attach_pci_endpoint(Bdf::new(0, 0x1e, 0), Box::new(ctrl));
        }
    }
    let usb_bus = chipset
        .pci_endpoints
        .get(&Bdf::new(0, 0x1d, 7))
        .and_then(|ep| ep.as_any().downcast_ref::<femu_usb::EhciController>())
        .map(|ehci| ehci.bus.clone());
    if let Some(ref bus) = usb_bus {
        let usb_disk = setup::read_usb_disk(options)?;
        setup::attach_usb_devices(bus, usb_disk.as_deref(), !options.keys.is_empty())?;
    }
    let mut machine = Machine::new(chipset, cpu, clock, trace);
    if let Some(path) = &options.kernel {
        let bzimage = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let initrd = match &options.initrd {
            Some(p) => Some(std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?),
            None => None,
        };
        linux::load_bzimage(
            &mut machine,
            &bzimage,
            initrd.as_deref(),
            &options.cmdline,
            256 << 20,
        )?;
    }
    let mut keys = options.keys.clone();
    keys.sort_by_key(|&(when, _)| when);
    let mut next_key = 0;
    let outcome = runner::execute(&mut machine, options, options.max_instructions, |machine| {
        while next_key < keys.len() && machine.system.instructions >= keys[next_key].0 {
            let scancode = keys[next_key].1;
            machine.system.chipset.i8042.push_scancode(scancode);
            if let Some(ref bus) = usb_bus
                && let Some(usage) = femu_usb::ps2_set1_to_hid_usage(scancode)
            {
                bus.borrow_mut()
                    .inject_key(&femu_usb::PortPath(vec![2]), 0, usage);
            }
            next_key += 1;
        }
        false
    })?;
    if let Some(path) = &options.save_flash {
        std::fs::write(path, machine.system.chipset.flash.snapshot())
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    if let Some(path) = &options.save_cmos {
        std::fs::write(path, machine.system.chipset.cmos.dump())
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    if let Some(path) = &options.save_disk {
        let sata_bdf = Bdf::new(0, 0x1f, 2);
        let disk_bytes = machine
            .system
            .chipset
            .pci_endpoints
            .get(&sata_bdf)
            .and_then(|ep| ep.as_any().downcast_ref::<femu_ahci::AhciController>())
            .and_then(|ahci| ahci.port_disk_bytes(0))
            .or_else(|| {
                machine
                    .system
                    .chipset
                    .ata_primary
                    .drive(0)
                    .map(AtaDrive::data)
            });
        if let Some(bytes) = disk_bytes {
            std::fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
    let vga = machine.system.chipset.vga_text();
    if !vga.is_empty() {
        eprintln!("vga text:");
        for line in &vga {
            eprintln!("  {line}");
        }
    }
    for (&bdf, ep) in &mut machine.system.chipset.pci_endpoints {
        let violations = ep.take_violations(bdf);
        if !violations.is_empty() {
            eprintln!("pci endpoint {bdf} violations ({}):", violations.len());
            for v in &violations {
                eprintln!("  {v}");
            }
        }
    }
    for (&(dev, func), ep) in &mut machine.system.chipset.pci_bridge_endpoints {
        let bdf = Bdf::new(1, dev, func);
        let violations = ep.take_violations(bdf);
        if !violations.is_empty() {
            eprintln!(
                "pci bridge endpoint {bdf} violations ({}):",
                violations.len()
            );
            for v in &violations {
                eprintln!("  {v}");
            }
        }
    }
    if options.routes {
        let routes = machine.system.chipset.interrupt_routes();
        for route in &routes {
            eprintln!("route: {route}");
        }
        if let Some(prt) = femu_pc::acpi::read_prt_from_ram(machine.system.chipset.ram_bytes()) {
            let mismatches = femu_pc::acpi::verify_root_routes(&routes, &prt);
            eprintln!(
                "acpi _PRT: {} entries parsed, {} mismatches",
                prt.len(),
                mismatches.len()
            );
            for mismatch in mismatches {
                eprintln!("  mismatch: {mismatch:?}");
            }
        }
    }
    outcome.check(options, &machine.system.trace)
}

fn run(options: &Options) -> Result<(), Box<dyn Error>> {
    let flash = match &options.image {
        Some(path) => std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?,
        None => vec![0xff; 64 * 1024],
    };
    let mut trace = if options.no_trace {
        Trace::discard()
    } else {
        match &options.trace {
            Some(path) if path == Path::new("/dev/null") => Trace::discard(),
            Some(path) => Trace::new(Box::new(File::create(path)?)),
            None => Trace::new(Box::new(io::stdout())),
        }
    };
    if let Some(path) = &options.event_log {
        trace.set_event_log(Box::new(File::create(path)?));
    }
    let clock = Clock::new();
    trace.audit = options.report.audit();
    let spds = read_spds(&options.spd)?;

    match options.board {
        Board::X60 => {
            let mut chipset = x60::chipset(flash, clock.clone(), options.console.writer());
            if options.x60_ahci {
                let disk = options.disk.as_ref().map(std::fs::read).transpose()?;
                x60::attach_ahci(&mut chipset, clock.clone(), disk);
            }
            if options.x60_tpm {
                x60::attach_tpm(&mut chipset);
            }
            if options.kernel.is_some() {
                chipset.enable_direct_ram(256);
            } else {
                x60::configure_memory(&mut chipset, &spds, options.x60_preamble.unwrap_or(8))?;
            }
            run_machine(chipset, spds, yonah::t2400(), clock, trace, options)
        }
        Board::X61 => {
            let mut chipset = x61::chipset(
                flash,
                clock.clone(),
                options.console.writer(),
                options.nic_link,
            );
            if options.kernel.is_some() {
                chipset.enable_direct_ram(256);
            }
            run_machine(chipset, spds, merom::t7300(), clock, trace, options)
        }
        Board::X220 => {
            let disk = match &options.disk {
                Some(p) => Some(std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?),
                None => None,
            };
            let mut chipset = x220::chipset(
                flash,
                clock.clone(),
                options.console.writer(),
                x220::X220Options {
                    disk,
                    pxe: setup::read_pxe(options, "boot.efi")?,
                    nic_link: options.nic_link,
                },
            );
            if options.kernel.is_some() {
                chipset.enable_direct_ram(256);
            }
            run_machine(
                chipset,
                spds,
                model_206ax::i5_2540m(),
                clock,
                trace,
                options,
            )
        }
        Board::K11 => k11::run(options, flash, trace, &spds),
        Board::Fw16 => fw16::run(options, flash, trace, &spds),
        Board::S8040 => sp5::run(options, flash, trace, &spds, AmdSoc::Siena, sp5::tyan_s8040),
        Board::S4056Genoa => sp5::run(options, flash, trace, &spds, AmdSoc::Genoa, sp5::msi_s4056),
        Board::S4056Turin => sp5::run(options, flash, trace, &spds, AmdSoc::Turin, sp5::msi_s4056),
        Board::T480Ec => t480_ec::run(options, flash, trace),
        Board::Ast2500 => ast2500::run(options, flash, trace),
        Board::Mj11 => mj11::run(options, flash, trace),
        Board::S8030Rome => s8030::run(options, flash, trace, Sp3Gen::Rome),
        Board::S8030Milan => s8030::run(options, flash, trace, Sp3Gen::Milan),
        Board::Md25Cg0 => md25_cg0::run(options, flash, trace, &spds),
        Board::B450(cpu) => b450::run(options, flash, trace, cpu),
    }
}

fn main() -> ExitCode {
    let options = match cli::parse(std::env::args().skip(1)) {
        Ok(CliAction::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(CliAction::Version) => {
            println!("femu {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Ok(CliAction::Run(options)) => options,
        Err(message) => {
            eprintln!("femu: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(&options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("femu: {error}");
            ExitCode::FAILURE
        }
    }
}
