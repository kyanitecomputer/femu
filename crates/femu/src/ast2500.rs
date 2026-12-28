//! AST2500 BMC of the Gigabyte MJ11 and AST2400 BMC of the OCP Leopard, running their flash on
//! their own.

use std::error::Error;

use femu_aspeed::fmc::Fmc;
use femu_aspeed::{Ast2500, Ast2500Config};
use femu_bus::Clock;
use femu_pc::Trace;

use femu::mj11_sensors::Sensors;

use crate::cli::{Board, Options};
use crate::runner;

/// Cables the network and fits the `--bmc-eeprom` parts.
pub fn attach_devices(
    soc: &mut Ast2500,
    options: &Options,
    clock: Clock,
) -> Result<(), Box<dyn Error>> {
    crate::attach_bmc_net(soc, options, clock)?;
    for (bus, addr, path) in &options.bmc.eeproms {
        let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        soc.i2c.attach_eeprom(*bus, *addr, data);
    }
    Ok(())
}

pub fn run(options: &Options, flash: Vec<u8>, trace: Trace) -> Result<(), Box<dyn Error>> {
    let clock = Clock::new();
    let leopard = options.board == Board::Ast2400;
    let config = if leopard {
        Ast2500Config::leopard()
    } else {
        Ast2500Config::mj11()
    };
    let mut soc = Ast2500::new(
        config,
        flash,
        None,
        clock.clone(),
        options.console.writer(),
        None,
        None,
    );
    let mut sensors = (!leopard).then(|| Sensors::attach(&mut soc, clock.clone()));
    // After the board's parts, which an option may replace.
    attach_devices(&mut soc, options, clock.clone())?;
    if let Some((n, fraction)) = options.bmc.flash_cut {
        soc.fmc.plan_power_cut(n, fraction);
    }
    let fmc = soc.fmc.clone();
    let mut machine = if leopard {
        femu_arm::Machine::new_arm926(soc, clock, trace)
    } else {
        femu_arm::Machine::new(soc, clock, trace)
    };
    if let Some(path) = &options.bmc.load {
        femu_aspeed::snapshot::load(&mut machine, path)?;
    }
    let outcome = runner::execute(&mut machine, options, options.max_instructions, |m| {
        if let Some(sensors) = &mut sensors {
            sensors.tick(&mut m.soc);
        }
        options.console.type_on(&mut m.soc.uart5);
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
    end_flash(&fmc, options, &machine.trace)?;
    if cut {
        options.report.finish(&machine.trace)?;
        eprintln!("[bmc] power cut during the planned flash write");
        return Ok(());
    }
    outcome.check(options, &machine.trace)
}

/// Takes the power from the flash, as the end of the run does, saves it if asked
/// to and fails if firmware broke the rules of the chip.
pub(crate) fn end_flash(fmc: &Fmc, options: &Options, trace: &Trace) -> Result<(), Box<dyn Error>> {
    fmc.power_off();
    if let Some(path) = &options.save_flash {
        std::fs::write(path, fmc.image()).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let violations = fmc.take_violations();
    for v in &violations {
        eprintln!("[bmc] flash violation: {v}");
    }
    if violations.is_empty() {
        return Ok(());
    }
    options.report.finish(trace)?;
    Err("flash violations".into())
}

/// Runs an ASPEED AST2600 BMC image (Cortex-A7 + GIC-400) on its own.
pub fn run_ast2600(options: &Options, flash: Vec<u8>, trace: Trace) -> Result<(), Box<dyn Error>> {
    use femu::ast2600_sensors::Ast2600Sensors;
    use femu::board::BoardSurroundings;
    use femu::s4056::S4056Board;
    use femu_aspeed::ast2600::{Ast2600, Ast2600Config, GIC_BASE};
    let clock = Clock::new();
    let is_kommando = matches!(options.board, crate::cli::Board::Kommando);
    let is_s4056 = !is_kommando && flash.len() > 64 * 1024 * 1024;
    let cfg = if is_kommando {
        Ast2600Config::kommando()
    } else if is_s4056 {
        Ast2600Config::s4056()
    } else {
        Ast2600Config::s8040()
    };
    let mut soc = Ast2600::new(
        cfg,
        flash,
        None,
        clock.clone(),
        options.console.writer(),
        None,
        None,
    );
    let mut sensors: Option<Box<dyn BoardSurroundings<Ast2600>>> = if is_kommando {
        None
    } else if is_s4056 {
        Some(Box::new(S4056Board::attach(&mut soc, clock.clone())))
    } else {
        Some(Box::new(Ast2600Sensors::attach_s8040(
            &mut soc,
            clock.clone(),
        )))
    };
    for (bus, addr, path) in &options.bmc.eeproms {
        let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        soc.i2c.attach_eeprom(*bus, *addr, data);
    }
    let wire = crate::bmc_wire(options, clock.clone())?;
    soc.management_mac().attach_wire(wire);
    let fmc = soc.fmc.clone();
    let mut machine = femu_arm::Machine::new_cortex_a7(soc, clock, trace, GIC_BASE);
    machine.soc.attach_cpu_timers(&mut machine.cpu);
    if let Some(path) = &options.bmc.load {
        femu_aspeed::snapshot::load_ast2600(&mut machine, path)?;
    }
    let outcome = runner::execute(&mut machine, options, options.max_instructions, |m| {
        if let Some(sensors) = &mut sensors {
            sensors.tick(&mut m.soc);
        }
        options.console.type_on(&mut m.soc.uart5);
        false
    })?;
    if let Some(path) = &options.bmc.save {
        femu_aspeed::snapshot::save_ast2600(&machine, path)?;
        eprintln!("[bmc] saved AST2600 snapshot to {}", path.display());
    }
    end_flash(&fmc, options, &machine.trace)?;
    outcome.check(options, &machine.trace)
}
