//! Runs a firmware image from the reset vector and logs what it touches.
#![forbid(unsafe_code)]

mod b450;
mod cli;
mod drives;
mod dual;
mod fw16;
mod k11;
mod linux;
mod md25_cg0;
mod mj11;
mod report;
mod runner;
mod s8030;
mod sp5;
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

use cli::{Board, CliAction, NicSpec, Options, TpmKind, USAGE};
use femu_amd::fabric::CoreCount;
use femu_amd::smn::AmdSoc;
use femu_bus::Clock;
use femu_intel::ich::IchSouthbridge;
use femu_intel::{merom, model_206ax, yonah};
use femu_net::{
    HostForward, IntelGbE, IntelGbEConfig, LoopbackWire, MacFamily, NcsiConfig, NcsiNic, PxeConfig,
    PxeWire, UserWire, WireBackend,
};
use femu_pc::ata::AtaDrive;
use femu_pc::{Chipset, CpuModel, Machine, Trace};
use femu_pci::Bdf;
use femu_smbus::Eeprom;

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

fn read_pxe_file(path: &Path, default_name: &str) -> Result<(String, Vec<u8>), Box<dyn Error>> {
    let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| default_name.to_owned());
    Ok((name, data))
}

type SpdEntry = (u8, Vec<u8>);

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

fn attach_usb_devices(
    bus: &femu_usb::SharedBus,
    usb_disk: Option<&[u8]>,
    attach_kbd: bool,
) -> Result<(), Box<dyn Error>> {
    let mut b = bus.borrow_mut();
    if let Some(data) = usb_disk {
        b.attach(
            &femu_usb::PortPath(vec![1]),
            Box::new(femu_usb::MassStorage::new(
                femu_usb::UsbSpeed::High,
                data.to_vec(),
            )),
        )
        .map_err(|e| format!("usb-disk attach: {e}"))?;
    }
    if attach_kbd {
        b.attach(
            &femu_usb::PortPath(vec![2]),
            Box::new(femu_usb::HidKeyboard::new(
                femu_usb::KeyboardProfile::default(),
            )),
        )
        .map_err(|e| format!("usb-kbd attach: {e}"))?;
    }
    Ok(())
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
        let usb_disk = options
            .usb_disk
            .as_deref()
            .map(|p| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display())))
            .transpose()?;
        attach_usb_devices(bus, usb_disk.as_deref(), !options.keys.is_empty())?;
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
            let pxe_payload = options
                .pxe
                .as_deref()
                .map(|p| read_pxe_file(p, "boot.efi"))
                .transpose()?;
            let mut chipset = x220::chipset(
                flash,
                clock.clone(),
                options.console.writer(),
                x220::X220Options {
                    disk,
                    pxe: pxe_payload,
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
        Board::K11 | Board::Fw16 | Board::S8040 | Board::S4056Genoa | Board::S4056Turin => {
            let soc_kind = match options.board {
                Board::K11 | Board::Fw16 => AmdSoc::Phoenix,
                Board::S8040 => AmdSoc::Siena,
                Board::S4056Genoa => AmdSoc::Genoa,
                Board::S4056Turin => AmdSoc::Turin,
                _ => unreachable!(),
            };
            let phoenix_cores = CoreCount::new(options.cores).expect("validated by cli");
            let pxe_payload = options
                .pxe
                .as_deref()
                .map(|p| read_pxe_file(p, "bootx64.efi"))
                .transpose()?;
            let usb_disk = options
                .usb_disk
                .as_deref()
                .map(|p| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display())))
                .transpose()?;
            runner::rebooting(
                options,
                flash,
                trace,
                |current_flash, clock| {
                    let console_writer = || options.console.writer();
                    let mut chipset = match options.board {
                        Board::K11 => k11::chipset(
                            current_flash,
                            clock.clone(),
                            options.console.writer(),
                            phoenix_cores,
                        )?,
                        Board::Fw16 => fw16::chipset(
                            current_flash,
                            clock.clone(),
                            options.console.writer(),
                            phoenix_cores,
                            &options.ec_script,
                            options.bay,
                            options.phoenix_map,
                        )?,
                        Board::S8040 => sp5::tyan_s8040(
                            current_flash,
                            clock.clone(),
                            &console_writer,
                            sp5::Sp5BoardOptions {
                                soc: AmdSoc::Siena,
                                sockets: femu_amd::fabric::SocketCount::One,
                                cores: phoenix_cores,
                                slot: options.boot_slot,
                                spi_lock: options.spi_lock,
                                spi_protected_ranges: options.spi_protect.clone(),
                                mmconf_base: options.mmconf_base,
                            },
                        )?,
                        Board::S4056Genoa | Board::S4056Turin => sp5::msi_s4056(
                            current_flash,
                            clock.clone(),
                            &console_writer,
                            sp5::Sp5BoardOptions {
                                soc: soc_kind,
                                sockets: options.sockets,
                                cores: phoenix_cores,
                                slot: options.boot_slot,
                                spi_lock: options.spi_lock,
                                spi_protected_ranges: options.spi_protect.clone(),
                                mmconf_base: options.mmconf_base,
                            },
                        )?,
                        _ => unreachable!(),
                    };
                    if options.nic.is_some() || pxe_payload.is_some() {
                        let wire: Box<dyn WireBackend> = match &pxe_payload {
                            Some((name, data)) => {
                                Box::new(PxeWire::new(PxeConfig::new(name.clone(), data.clone())))
                            }
                            None => Box::new(LoopbackWire::new()),
                        };
                        let mac = [0x00, 0x16, 0x3E, 0x52, 0x54, 0x01];
                        let nic_spec = options.nic.unwrap_or(NicSpec::IntelGbE {
                            family: MacFamily::Discrete82574L,
                            device_id: None,
                        });
                        let endpoint: Box<dyn femu_pci::PciEndpoint> = match nic_spec {
                            NicSpec::IntelGbE { family, device_id } => {
                                let mut cfg = IntelGbEConfig::new(family)
                                    .with_mac(mac)
                                    .with_link(options.nic_link)
                                    .with_interrupt_line(11);
                                if let Some(id) = device_id {
                                    cfg = cfg.with_device_id(id);
                                }
                                Box::new(IntelGbE::new(cfg, wire))
                            }
                            NicSpec::I40e => Box::new(femu_i40e::I40e::new(0x1572, mac, wire)),
                        };
                        chipset.attach_nic(endpoint);
                    }
                    if options.cxl {
                        chipset.attach_cxl(4 * 1024 * 1024 * 1024);
                    }
                    if let Some(kind) = options.tpm {
                        let dev = match kind {
                            TpmKind::Crb => femu_amd::fch::AmdTpm::crb(clock.clone()),
                            TpmKind::Tis => femu_amd::fch::AmdTpm::tis(clock.clone()),
                        };
                        chipset.attach_tpm(dev);
                    }
                    for (addr, data) in &spds {
                        chipset.smbus.bus.attach(*addr, Eeprom::new(data.clone()));
                    }
                    attach_usb_devices(
                        &chipset.xhci.bus,
                        usb_disk.as_deref(),
                        !options.keys.is_empty(),
                    )?;
                    Ok((
                        chipset,
                        femu_amd::phoenix::cpu_model_for_sockets(
                            soc_kind,
                            options.sockets,
                            phoenix_cores,
                        ),
                    ))
                },
                |machine| {
                    let cs = &mut machine.system.chipset;
                    let spi_stats = cs.spi.stats();
                    if spi_stats.commands != 0 || cs.spi.is_write_protected() {
                        eprintln!(
                            "spi100: {} cmds ({} reads, {} progs, {} 4k-erases, {} 64k-erases, {} illegal, rom_page={}, locked={})",
                            spi_stats.commands,
                            spi_stats.reads,
                            spi_stats.programs,
                            spi_stats.erases_4k,
                            spi_stats.erases_64k,
                            spi_stats.illegal_accesses,
                            cs.spi.rom_page(),
                            cs.spi.is_write_protected(),
                        );
                    }
                    for v in cs.spi.take_violations() {
                        eprintln!("spi100 violation: {v}");
                    }
                    let nic_bdf = cs.nic_bridge();
                    if let Some(nic) = &mut cs.nic {
                        for v in nic.take_violations(nic_bdf) {
                            eprintln!("nic violation: {v}");
                        }
                    }
                    for (slot, nvme) in cs.drives() {
                        eprintln!(
                            "nvme: {} reads, {} writes ({} dma violations) slot={slot}",
                            nvme.reads,
                            nvme.writes,
                            nvme.dma_violations().len()
                        );
                    }
                    for v in cs.gpio.take_violations() {
                        eprintln!("gpio violation: {v}");
                    }
                    for v in cs.xhci.take_violations() {
                        eprintln!("xhci violation: {v}");
                    }
                    if let Some(cxl) = cs.cxl_state() {
                        let cxl = cxl.borrow();
                        eprintln!(
                            "cxl(T3): dvsec_ctrl={:#06x} hdm0(base={:#x},size={:#x},committed={}) hdm1(base={:#x},size={:#x},committed={})",
                            cxl.dvsec_ctrl,
                            cxl.decoders[0].base,
                            cxl.decoders[0].size,
                            cxl.decoders[0].committed(),
                            cxl.decoders[1].base,
                            cxl.decoders[1].size,
                            cxl.decoders[1].committed(),
                        );
                    }
                },
            )
        }
        Board::Ast2500 => {
            let clock = Clock::new();
            let mut soc = femu_aspeed::Ast2500::mj11(
                flash,
                None,
                clock.clone(),
                options.console.writer(),
                None,
                None,
            );
            attach_bmc_net(&mut soc, options, clock.clone())?;
            for (bus, addr, path) in &options.bmc.eeproms {
                let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
                soc.i2c.attach_eeprom(*bus, *addr, data);
            }
            if let Some((n, fraction)) = options.bmc.flash_cut {
                soc.fmc.plan_power_cut(n, fraction);
            }
            let fmc = soc.fmc.clone();
            let mut machine = femu_arm::Machine::new(soc, clock, trace);
            if let Some(path) = &options.bmc.load {
                femu_aspeed::snapshot::load(&mut machine, path)?;
            }
            let outcome = runner::execute(&mut machine, options, options.max_instructions, |m| {
                if m.soc.uart5.rx_empty()
                    && let Some(byte) = options.console.next_input()
                {
                    m.soc.uart5.receive(&[byte]);
                }
                fmc.cut_happened()
            })?;
            let cut = fmc.cut_happened();
            if cut {
                fmc.power_off();
            }
            if let Some(path) = &options.bmc.save
                && !cut
            {
                femu_aspeed::snapshot::save(&machine, path)?;
                eprintln!("[bmc] saved snapshot to {}", path.display());
            }
            // The end of the run is the power going away.
            fmc.power_off();
            if let Some(path) = &options.save_flash {
                std::fs::write(path, fmc.image())
                    .map_err(|e| format!("{}: {e}", path.display()))?;
            }
            let violations = fmc.take_violations();
            for v in &violations {
                eprintln!("[bmc] flash violation: {v}");
            }
            if !violations.is_empty() {
                options.report.finish(&machine.trace)?;
                return Err("flash violations".into());
            }
            if cut {
                options.report.finish(&machine.trace)?;
                eprintln!("[bmc] power cut during the planned flash write");
                return Ok(());
            }
            outcome.check(options, &machine.trace)
        }
        Board::Mj11 => {
            let pxe_payload = options
                .pxe
                .as_deref()
                .map(|p| read_pxe_file(p, "bootx64.efi"))
                .transpose()?;
            let mj11_cores = CoreCount::new(options.cores).expect("validated by cli");
            let mj11_opts = mj11::Mj11Options {
                cores: mj11_cores,
                sockets: options.sockets,
                slot: options.boot_slot,
                spi_locked: options.spi_lock,
                spi_protected_ranges: options.spi_protect.clone(),
                nic: match options.nic {
                    Some(NicSpec::IntelGbE { family, device_id }) => Some((family, device_id)),
                    _ => None,
                },
                nic_link: options.nic_link,
                pxe_payload,
            };
            if let Some(bmc_path) = &options.bmc.flash {
                let bmc_flash =
                    std::fs::read(bmc_path).map_err(|e| format!("{}: {e}", bmc_path.display()))?;
                let clock = Clock::new();
                let mut host_chipset =
                    mj11::chipset(flash, clock.clone(), options.console.writer(), &mj11_opts)?;
                let shared_host_flash = host_chipset.flash.clone();
                let bmc_out: Box<dyn std::io::Write> = match &options.bmc.console {
                    Some(p) => {
                        Box::new(File::create(p).map_err(|e| format!("{}: {e}", p.display()))?)
                    }
                    None => Box::new(io::stderr()),
                };
                let bmc_ready_flag = options
                    .bmc
                    .wait_serial
                    .as_ref()
                    .map(|_| std::rc::Rc::new(std::cell::Cell::new(false)));
                let bmc_writer: Box<dyn std::io::Write> =
                    match (&options.bmc.wait_serial, &bmc_ready_flag) {
                        (Some(needle), Some(flag)) if !needle.is_empty() => {
                            let ready = flag.clone();
                            runner::on_serial(bmc_out, [((), needle.clone())], move |()| {
                                ready.set(true);
                            })
                        }
                        _ => bmc_out,
                    };
                let mut bmc_soc = femu_aspeed::Ast2500::mj11(
                    bmc_flash,
                    Some(shared_host_flash),
                    clock.clone(),
                    bmc_writer,
                    None,
                    None,
                );
                attach_bmc_net(&mut bmc_soc, options, clock.clone())?;
                for (bus, addr, path) in &options.bmc.eeproms {
                    let data =
                        std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
                    bmc_soc.i2c.attach_eeprom(*bus, *addr, data);
                }
                let kcs = femu_core::KcsChannel::new(bmc_soc.lpc_irq_line());
                bmc_soc.lpc.attach_kcs3(kcs.bmc_side());
                host_chipset.attach_live_kcs(kcs.host_side());
                if options.bmc.headstart > 0 || bmc_ready_flag.is_some() {
                    host_chipset.gpio.set_line(149, false);
                }
                let reset_base = host_chipset.boot.reset_cs_base;
                let mut host_machine = Machine::new(
                    host_chipset,
                    femu_amd::zeppelin::epyc_3151_with_cores(mj11_cores),
                    clock.clone(),
                    trace,
                );
                host_machine.set_reset_cs_base(reset_base);
                let mut bmc_machine = femu_arm::Machine::new(bmc_soc, clock, Trace::discard());
                if let Some(path) = &options.bmc.load {
                    femu_aspeed::snapshot::load(&mut bmc_machine, path)?;
                    eprintln!(
                        "[dual] loaded BMC snapshot {} (at {} BMC instrs)",
                        path.display(),
                        bmc_machine.instructions,
                    );
                }
                let mut dual = dual::DualMachine::new(
                    host_machine,
                    bmc_machine,
                    options.bmc.headstart,
                    bmc_ready_flag,
                );
                let outcome = runner::execute(&mut dual, options, options.max_instructions, |d| {
                    d.host.system.chipset.reset_pending()
                })?;
                if let Some(path) = &options.bmc.save {
                    femu_aspeed::snapshot::save(&dual.bmc, path)?;
                    eprintln!("[dual] saved BMC snapshot to {}", path.display());
                }
                return outcome.check(options, &dual.host.system.trace);
            }
            runner::rebooting(
                options,
                flash,
                trace,
                |current_flash, clock| {
                    let chipset = mj11::chipset(
                        current_flash,
                        clock.clone(),
                        options.console.writer(),
                        &mj11_opts,
                    )?;
                    Ok((
                        chipset,
                        if options.sockets == femu_amd::fabric::SocketCount::Two {
                            femu_amd::zeppelin::naples_with_sockets(options.sockets, mj11_cores)
                        } else {
                            femu_amd::zeppelin::epyc_3151_with_cores(mj11_cores)
                        },
                    ))
                },
                |machine| {
                    let spi_stats = machine.system.chipset.spi.stats();
                    eprintln!(
                        "spi100: {} cmds ({} reads, {} progs, {} 4k-erases, {} 64k-erases, {} illegal, locked={})",
                        spi_stats.commands,
                        spi_stats.reads,
                        spi_stats.programs,
                        spi_stats.erases_4k,
                        spi_stats.erases_64k,
                        spi_stats.illegal_accesses,
                        machine.system.chipset.spi.is_write_protected(),
                    );
                    for v in machine.system.chipset.spi.take_violations() {
                        eprintln!("spi100 violation: {v}");
                    }
                    if let Some(nic) = &mut machine.system.chipset.nic1 {
                        eprintln!(
                            "nic1: {} tx, {} rx, {} resets",
                            nic.tx_frames(),
                            nic.rx_frames(),
                            nic.resets(),
                        );
                        for v in nic.take_violations() {
                            eprintln!("nic1 violation: {v}");
                        }
                    }
                    if let Some(nvme) = &machine.system.chipset.nvme {
                        eprintln!(
                            "nvme: {} reads, {} writes ({} dma violations)",
                            nvme.reads,
                            nvme.writes,
                            nvme.dma_violations().len()
                        );
                    }
                    for v in machine.system.chipset.gpio.take_violations() {
                        eprintln!("gpio violation: {v}");
                    }
                },
            )
        }
        Board::S8030Rome | Board::S8030Milan => {
            let s8030_cores = CoreCount::new(options.cores).expect("validated by cli");
            let generation = match options.board {
                Board::S8030Rome => femu_amd::psp_boot::Sp3Gen::Rome,
                Board::S8030Milan => femu_amd::psp_boot::Sp3Gen::Milan,
                _ => unreachable!(),
            };
            let pxe_payload = options
                .pxe
                .as_deref()
                .map(|p| read_pxe_file(p, "bootx64.efi"))
                .transpose()?;
            let s8030_opts = s8030::S8030Options {
                generation,
                sockets: options.sockets,
                cores: s8030_cores,
                spi_locked: options.spi_lock,
                spi_protected_ranges: options.spi_protect.clone(),
                nic: match options.nic {
                    Some(NicSpec::IntelGbE { family, device_id }) => Some((family, device_id)),
                    _ => None,
                },
                nic_link: options.nic_link,
                pxe_payload,
            };
            runner::rebooting(
                options,
                flash,
                trace,
                |current_flash, clock| {
                    let chipset = s8030::chipset(
                        current_flash,
                        clock.clone(),
                        options.console.writer(),
                        &s8030_opts,
                    )?;
                    Ok((
                        chipset,
                        match generation {
                            femu_amd::psp_boot::Sp3Gen::Rome => {
                                femu_amd::sp3::epyc_7502p_with_sockets(options.sockets, s8030_cores)
                            }
                            femu_amd::psp_boot::Sp3Gen::Milan => {
                                femu_amd::sp3::epyc_7543p_with_sockets(options.sockets, s8030_cores)
                            }
                        },
                    ))
                },
                |machine| {
                    let spi_stats = machine.system.chipset.spi.stats();
                    eprintln!(
                        "spi100: {} cmds ({} reads, {} progs, {} 4k-erases, {} 64k-erases, {} illegal, rom_page={}, locked={})",
                        spi_stats.commands,
                        spi_stats.reads,
                        spi_stats.programs,
                        spi_stats.erases_4k,
                        spi_stats.erases_64k,
                        spi_stats.illegal_accesses,
                        machine.system.chipset.spi.rom_page(),
                        machine.system.chipset.spi.is_write_protected(),
                    );
                    for v in machine.system.chipset.spi.take_violations() {
                        eprintln!("spi100 violation: {v}");
                    }
                    if let Some(nic) = &mut machine.system.chipset.nic {
                        eprintln!(
                            "nic: {} tx, {} rx, {} resets",
                            nic.tx_frames(),
                            nic.rx_frames(),
                            nic.resets(),
                        );
                        for v in nic.take_violations() {
                            eprintln!("nic violation: {v}");
                        }
                    }
                    if let Some(nvme) = &machine.system.chipset.nvme {
                        eprintln!(
                            "nvme: {} reads, {} writes ({} dma violations)",
                            nvme.reads,
                            nvme.writes,
                            nvme.dma_violations().len()
                        );
                    }
                    for v in machine.system.chipset.gpio.take_violations() {
                        eprintln!("gpio violation: {v}");
                    }
                },
            )
        }
        Board::Md25Cg0 => {
            let pxe_payload = options
                .pxe
                .as_deref()
                .map(|p| read_pxe_file(p, "boot.efi"))
                .transpose()?;
            let usb_disk = options
                .usb_disk
                .as_deref()
                .map(|p| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display())))
                .transpose()?;
            let mailbox_log_path = options.mailbox_log.clone();
            runner::rebooting(
                options,
                flash,
                trace,
                |current_flash, clock| {
                    let mut chipset = md25_cg0::chipset(
                        current_flash,
                        clock.clone(),
                        options.console.writer(),
                        &md25_cg0::Md25Cg0Options {
                            sockets: options.sockets,
                            cores: options.cores,
                            slot: options.boot_slot,
                            spi_locked: options.spi_lock,
                            nic_link: options.nic_link,
                            pxe_payload: pxe_payload.clone(),
                            cxl: options.cxl,
                        },
                    )?;
                    if let Some(kind) = options.tpm {
                        let dev = match kind {
                            TpmKind::Crb => femu_amd::fch::AmdTpm::crb(clock),
                            TpmKind::Tis => femu_amd::fch::AmdTpm::tis(clock),
                        };
                        chipset.attach_tpm(dev);
                    }
                    for (addr, data) in &spds {
                        chipset.smbus.bus.attach(*addr, Eeprom::new(data.clone()));
                    }
                    attach_usb_devices(
                        &chipset.xhci.bus,
                        usb_disk.as_deref(),
                        !options.keys.is_empty(),
                    )?;
                    Ok((
                        chipset,
                        femu_amd::venice::venice_cpu_with_sockets(options.sockets, options.cores),
                    ))
                },
                |machine| {
                    let cs = &mut machine.system.chipset;
                    let spi = cs.spi.stats();
                    let mbox = cs.mailbox_log();
                    let smu_n = mbox.iter().filter(|e| e.target == "SMU").count();
                    let mpio_n = mbox.iter().filter(|e| e.target == "MPIO").count();
                    let psp_n = mbox.iter().filter(|e| e.target.starts_with("PSP")).count();
                    let (mm_en, mm_base, mm_len) = cs.mmconf();
                    eprintln!(
                        "venice: slot={:?} mmconf=({mm_en},{mm_base:#x}+{mm_len:#x}) spi(cmds={},rd={},wr={},e4k={},e64k={},illegal={},locked={}) mbox(smu={smu_n},mpio={mpio_n},psp={psp_n})",
                        cs.boot.boot_slot,
                        spi.commands,
                        spi.reads,
                        spi.programs,
                        spi.erases_4k,
                        spi.erases_64k,
                        spi.illegal_accesses,
                        cs.spi.is_write_protected(),
                    );
                    for v in cs.spi.take_violations() {
                        eprintln!("venice spi100 violation: {v}");
                    }
                    if let Some(ref mut nic) = cs.nic {
                        eprintln!(
                            "venice nic(82574L): tx_frames={} rx_frames={} resets={}",
                            nic.tx_frames(),
                            nic.rx_frames(),
                            nic.resets(),
                        );
                        for v in nic.take_violations() {
                            eprintln!("venice nic violation: {v}");
                        }
                    }
                    if let Some(ref nvme) = cs.nvme {
                        eprintln!(
                            "venice nvme: {} reads, {} writes ({} dma violations)",
                            nvme.reads,
                            nvme.writes,
                            nvme.dma_violations().len()
                        );
                    }
                    if let Some((offers, acks, tftp_s, tftp_c)) = cs.pxe_stats()
                        && (offers | acks | tftp_s | tftp_c) != 0
                    {
                        eprintln!(
                            "venice pxe: dhcp_offers={offers} dhcp_acks={acks} tftp_started={tftp_s} tftp_completed={tftp_c}"
                        );
                    }
                    if let Some(cxl) = cs.cxl_state() {
                        let cxl = cxl.borrow();
                        eprintln!(
                            "venice cxl(T3): dvsec_ctrl={:#06x} hdm0(base={:#x},size={:#x},committed={}) hdm1(base={:#x},size={:#x},committed={})",
                            cxl.dvsec_ctrl,
                            cxl.decoders[0].base,
                            cxl.decoders[0].size,
                            cxl.decoders[0].committed(),
                            cxl.decoders[1].base,
                            cxl.decoders[1].size,
                            cxl.decoders[1].committed(),
                        );
                    }
                    if let Some(ref path) = mailbox_log_path
                        && let Err(e) = write_venice_mailbox_log(path, cs)
                    {
                        eprintln!("venice mailbox log error: {e}");
                    }
                    for v in cs.fch_gpio.take_violations() {
                        eprintln!("venice gpio violation: {v}");
                    }
                    for v in cs.xhci.take_violations() {
                        eprintln!("venice xhci violation: {v}");
                    }
                },
            )
        }
        Board::B450(cpu) => {
            let b450_cores = CoreCount::new(options.cores).expect("validated by cli");
            let b450_opts = b450::B450Options {
                cpu,
                cores: b450_cores,
                spi_locked: options.spi_lock,
                spi_protected_ranges: options.spi_protect.clone(),
            };
            runner::rebooting(
                options,
                flash,
                trace,
                |current_flash, clock| {
                    let chipset = b450::chipset(
                        current_flash,
                        clock.clone(),
                        options.console.writer(),
                        &b450_opts,
                    )?;
                    Ok((chipset, femu_amd::am4::am4_cpu(cpu, b450_cores)))
                },
                |machine| {
                    let cs = &mut machine.system.chipset;
                    let spi_stats = cs.spi.stats();
                    eprintln!(
                        "b450 spi100: {} cmds ({} reads, {} progs, {} 4k-erases, {} 64k-erases, {} illegal, locked={})",
                        spi_stats.commands,
                        spi_stats.reads,
                        spi_stats.programs,
                        spi_stats.erases_4k,
                        spi_stats.erases_64k,
                        spi_stats.illegal_accesses,
                        cs.spi.is_write_protected(),
                    );
                    if let Some(pt) = &cs.promontory {
                        eprintln!(
                            "b450 promontory: fw_loaded={} uploaded_dwords={}",
                            pt.xhci.fw_loaded(),
                            pt.xhci.uploaded_dwords(),
                        );
                    }
                    if let Some(ref nvme) = cs.nvme {
                        eprintln!(
                            "b450 nvme: {} reads, {} writes ({} dma violations)",
                            nvme.reads,
                            nvme.writes,
                            nvme.dma_violations().len()
                        );
                    }
                    for v in cs.gpio.take_violations() {
                        eprintln!("b450 gpio violation: {v}");
                    }
                },
            )
        }
    }
}

fn write_venice_mailbox_log(path: &Path, cs: &femu_amd::venice::Venice) -> Result<(), String> {
    use std::fmt::Write as _;
    let mut out = String::new();
    for line in cs.boot_log() {
        let _ = writeln!(out, "[boot] {line}");
    }
    let mbox = cs.mailbox_log();
    for e in &mbox {
        let _ = writeln!(
            out,
            "[mbox] iod{} {:<6} op={:#05x} ({}) in=[{:#x},{:#x},{:#x},{:#x},{:#x},{:#x}] => resp={:#x} out0={:#x}",
            e.iod,
            e.target,
            e.opcode,
            e.name,
            e.args_in[0],
            e.args_in[1],
            e.args_in[2],
            e.args_in[3],
            e.args_in[4],
            e.args_in[5],
            e.response,
            e.args_out[0],
        );
    }
    if let Some(cxl) = cs.cxl_state() {
        for line in cxl.borrow().log() {
            let _ = writeln!(out, "[cxl] {line}");
        }
    }
    if let Some((offers, acks, tftp_s, tftp_c)) = cs.pxe_stats() {
        let _ = writeln!(
            out,
            "[pxe] dhcp_offers={offers} dhcp_acks={acks} tftp_started={tftp_s} tftp_completed={tftp_c}"
        );
    }
    std::fs::write(path, &out).map_err(|e| format!("{}: {e}", path.display()))?;
    eprintln!(
        "venice mailbox log: wrote {} entries to {}",
        mbox.len(),
        path.display()
    );
    Ok(())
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
