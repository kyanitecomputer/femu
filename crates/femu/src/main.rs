//! Runs a firmware image from the reset vector and logs what it touches.
#![forbid(unsafe_code)]

mod ast2500;
mod ast2700;
mod b450;
mod cli;
mod drives;
mod fw16;
mod k11;
mod leopard;
mod linux;
mod md25_cg0;
mod mj11_run;
mod pch;
mod phoenix;
mod report;
mod runner;
mod s8030;
mod setup;
mod sp5;
mod summary;
mod t430;
mod t480;
mod t480_ec;
mod thinkpad;
mod x220;
mod x60;
mod x61;

use std::cell::RefCell;
use std::error::Error;
use std::fs::File;
use std::io;
use std::ops::DerefMut;
use std::path::Path;
use std::process::ExitCode;
use std::rc::Rc;

use cli::{Board, CliAction, NicSpec, Options, USAGE};
use femu_amd::psp_boot::Sp3Gen;
use femu_amd::smn::AmdSoc;
use femu_bus::Clock;
use femu_intel::ich::IchSouthbridge;
use femu_intel::{merom, model_206ax, model_306fx, yonah};
use femu_net::{
    IntelGbE, IntelGbEConfig, LoopbackWire, NcsiConfig, NcsiNic, PxeConfig, PxeWire, UserWire,
    WireBackend,
};
use femu_pc::ata::AtaDrive;
use femu_pc::uart::Uart;
use femu_pc::{Chipset, CpuModel, Machine, Trace};
use femu_pci::Bdf;
use femu_smbus::Eeprom;
use setup::SpdEntry;

/// The cable on the BMC's management port for `--bmc-net`, an in-process DHCP server by default.
///
/// The DHCP wire answers ARP and DHCP like the host-side `--pxe` server, without a boot file.
fn bmc_wire(options: &Options, clock: Clock) -> Result<Box<dyn WireBackend>, String> {
    let default = cli::BmcNet::default();
    Ok(match options.bmc.net.as_ref().unwrap_or(&default) {
        cli::BmcNet::Dhcp => Box::new(PxeWire::new(PxeConfig::new("", Vec::new()))),
        cli::BmcNet::User(forwards) => {
            let cfg = PxeConfig::new("", Vec::new());
            let guest = std::net::Ipv4Addr::from(cfg.client_ip);
            let wire =
                UserWire::new(cfg, clock, forwards).map_err(|e| format!("--bmc-hostfwd: {e}"))?;
            for f in forwards {
                eprintln!(
                    "femu: forwarding host {} to BMC {guest}:{}",
                    f.bind, f.guest_port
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

/// The NC-SI sideband of the host NIC for `--bmc-ncsi dhcp`.
///
/// Its LAN port is cabled to a DHCP server on a network of its own (10.0.3.0/24), so that the
/// lease differs from the one MAC2 gets.
fn bmc_ncsi_nic() -> NcsiNic {
    let mut lan = PxeConfig::new("", Vec::new());
    lan.server_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x03];
    lan.server_ip = [10, 0, 3, 2];
    lan.client_ip = [10, 0, 3, 15];
    NcsiNic::new(NcsiConfig::default(), vec![Box::new(PxeWire::new(lan))])
}

/// Cables the BMC's MAC2 as `--bmc-net` asks (an in-process DHCP server by default) and its
/// MAC1 as `--bmc-ncsi` asks (nothing by default). The AST2400 board only has MAC1, so there
/// `--bmc-net` is the network behind the host NIC.
fn attach_bmc_net(
    soc: &mut femu_aspeed::Ast2500,
    options: &Options,
    clock: Clock,
) -> Result<(), Box<dyn Error>> {
    let wire = bmc_wire(options, clock)?;
    if options.board == cli::Board::Ast2400 {
        let nic = NcsiNic::new(NcsiConfig::default(), vec![wire]);
        soc.mac1.attach_wire(Box::new(nic));
        return Ok(());
    }
    soc.mac2.attach_wire(wire);
    if options.bmc.ncsi == cli::BmcNcsi::Dhcp {
        soc.mac1.attach_wire(Box::new(bmc_ncsi_nic()));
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

/// `serial` is the console if `--serial-send` can type on it.
fn run_machine<C>(
    mut chipset: C,
    spds: Vec<SpdEntry>,
    cpu: CpuModel,
    clock: Clock,
    trace: Trace,
    options: &Options,
    serial: Option<Rc<RefCell<Uart>>>,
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
    // Devices go on the first EHCI controller, which has the highest address.
    let usb_bus = chipset
        .pci_endpoints
        .values()
        .rev()
        .find_map(|ep| ep.as_any().downcast_ref::<femu_usb::EhciController>())
        .map(|ehci| ehci.bus.clone());
    if let Some(ref bus) = usb_bus {
        let usb_disk = setup::read_usb_disk(options)?;
        setup::attach_usb_devices(bus, usb_disk.as_deref(), !options.keys.is_empty())?;
    }
    let mut machine = Machine::new(chipset, cpu, clock, trace);
    load_optional_kernel(&mut machine, options, 256 << 20)?;
    let mut keys = options.keys.clone();
    keys.sort_by_key(|&(when, _)| when);
    let mut next_key = 0;
    let outcome = runner::execute(&mut machine, options, options.max_instructions, |machine| {
        if let Some(uart) = &serial {
            options.console.type_on(&mut uart.borrow_mut());
        }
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
    let sata_bdf = Bdf::new(0, 0x1f, 2);
    let flash_snap = if options.save_flash.is_some() {
        machine.system.chipset.flash.snapshot()
    } else {
        Vec::new()
    };
    let cmos_dump = machine.system.chipset.cmos.dump().to_vec();
    let disk_bytes = options.save_disk.as_ref().and_then(|_| {
        machine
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
            })
    });
    save_run_outputs(options, &flash_snap, &cmos_dump, disk_bytes)?;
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
        print_and_verify_routes(&routes, Some(machine.system.chipset.ram_bytes()));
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
            let (mut chipset, uart) = x60::chipset(flash, clock.clone(), options.console.writer());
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
            run_machine(
                chipset,
                spds,
                yonah::t2400(),
                clock,
                trace,
                options,
                Some(uart),
            )
        }
        Board::X61 => {
            let (mut chipset, uart) = x61::chipset(
                flash,
                clock.clone(),
                options.console.writer(),
                options.nic_link,
            );
            if options.kernel.is_some() {
                chipset.enable_direct_ram(256);
            }
            run_machine(
                chipset,
                spds,
                merom::t7300(),
                clock,
                trace,
                options,
                Some(uart),
            )
        }
        Board::Leopard => {
            let disk = match &options.disk {
                Some(p) => Some(std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?),
                None => None,
            };
            let (chipset, com1) = leopard::chipset(
                flash,
                clock.clone(),
                options.console.writer(),
                spds,
                leopard::LeopardOptions {
                    disk,
                    cores: options.cores,
                },
            )?;
            let cpu = model_306fx::e5_2620_v3(options.cores);
            // The modules are on the processor's SMBus, not the PCH's.
            let spds = Vec::new();
            run_machine(chipset, spds, cpu, clock, trace, options, Some(com1))
        }
        Board::X220 | Board::T430 => {
            let (spec, cpu) = if options.board == Board::X220 {
                (&x220::SPEC, model_206ax::i5_2540m())
            } else {
                (&t430::SPEC, model_206ax::i5_3320m())
            };
            let disk = match &options.disk {
                Some(p) => Some(std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?),
                None => None,
            };
            let mut chipset = thinkpad::build_snb_thinkpad(
                spec,
                flash,
                clock.clone(),
                options.console.writer(),
                thinkpad::SnbThinkPadOptions {
                    disk,
                    pxe: setup::read_pxe(options, "boot.efi")?,
                    nic_link: options.nic_link,
                },
            );
            if options.kernel.is_some() {
                chipset.enable_direct_ram(256);
            }
            run_machine(chipset, spds, cpu, clock, trace, options, None)
        }
        Board::K11 => k11::run(options, flash, trace, &spds),
        Board::Fw16 => fw16::run(options, flash, trace, &spds),
        Board::S8040 => sp5::run(options, flash, trace, &spds, AmdSoc::Siena, sp5::tyan_s8040),
        Board::S4056Genoa => sp5::run(options, flash, trace, &spds, AmdSoc::Genoa, sp5::msi_s4056),
        Board::S4056Turin => sp5::run(options, flash, trace, &spds, AmdSoc::Turin, sp5::msi_s4056),
        Board::Turin2d24tm3 => sp5::run(
            options,
            flash,
            trace,
            &spds,
            AmdSoc::Turin,
            sp5::asrock_turin2d24tm3,
        ),
        Board::T480 => t480::run(options, flash, trace, &spds),
        Board::T480Ec => t480_ec::run(options, flash, trace),
        Board::Ast2400 | Board::Ast2500 => ast2500::run(options, flash, trace),
        Board::Ast2600 | Board::Kommando => ast2500::run_ast2600(options, flash, trace),
        Board::Ast2700 => ast2700::run(options, flash, trace),
        Board::Mj11 => mj11_run::run(options, flash, trace),
        Board::S8030Rome => s8030::run(options, flash, trace, Sp3Gen::Rome),
        Board::S8030Milan => s8030::run(options, flash, trace, Sp3Gen::Milan),
        Board::Md25Cg0 => md25_cg0::run(options, flash, trace, &spds),
        Board::B450(board, cpu) => b450::run(options, flash, trace, board, cpu),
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

pub(crate) fn load_optional_kernel<C: femu_pc::Chipset>(
    machine: &mut Machine<C>,
    options: &Options,
    ram_bytes: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(path) = &options.kernel {
        let bzimage = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let initrd = match &options.initrd {
            Some(p) => Some(std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?),
            None => None,
        };
        linux::load_bzimage(
            machine,
            &bzimage,
            initrd.as_deref(),
            &options.cmdline,
            ram_bytes,
        )?;
    }
    Ok(())
}

pub(crate) fn save_run_outputs(
    options: &Options,
    flash: &[u8],
    cmos: &[u8],
    disk: Option<&[u8]>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(path) = &options.save_flash {
        std::fs::write(path, flash).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    if let Some(path) = &options.save_cmos {
        std::fs::write(path, cmos).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    if let Some(path) = &options.save_disk
        && let Some(bytes) = disk
    {
        std::fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

pub(crate) fn print_and_verify_routes(routes: &[femu_pci::Route], ram: Option<&[u8]>) {
    for route in routes {
        eprintln!("route: {route}");
    }
    if let Some(ram) = ram
        && let Some(prt) = femu_pc::acpi::read_prt_from_ram(ram)
    {
        let mismatches = femu_pc::acpi::verify_root_routes(routes, &prt);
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
