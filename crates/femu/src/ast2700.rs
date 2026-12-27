//! ASPEED's AST2700 DC-SCM reference card, running its flash on its own.

use std::error::Error;

use std::io::{self, Write};

use femu_aspeed::ast2700::{Ast2700, Config, Consoles, Machine, rom};
use femu_bus::Clock;
use femu_core::{Runnable, Trace};

use crate::ast2500::end_flash;
use crate::cli::Options;
use crate::runner;

/// Prints whole lines of a second console with the name of who wrote them.
struct Prefixed {
    name: &'static str,
    line: Vec<u8>,
}

impl Prefixed {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            line: Vec::new(),
        }
    }
}

impl Write for Prefixed {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        for &byte in bytes {
            if byte != b'\n' {
                self.line.push(byte);
                continue;
            }
            let line = String::from_utf8_lossy(&self.line);
            eprintln!("[{}] {}", self.name, line.trim_end());
            self.line.clear();
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn run(options: &Options, mut flash: Vec<u8>, trace: Trace) -> Result<(), Box<dyn Error>> {
    let revision = rom::revision_of(&flash)
        .ok_or("no AST2700 boot image: expected an A2 container or an A1 firmware header")?;
    let config = Config::dcscm(revision);
    if flash.len() > config.flash_size {
        return Err("the image does not fit the 128 MiB flash of the card".into());
    }
    // What the image does not cover stays erased.
    flash.resize(config.flash_size, 0xff);
    let clock = Clock::new();
    let mut soc = Ast2700::new(
        config,
        flash,
        clock.clone(),
        Consoles {
            main: options.console.writer(),
            ssp: Box::new(Prefixed::new("ssp")),
            tsp: Box::new(Prefixed::new("tsp")),
        },
    );
    // The only MAC of the card with a PHY.
    soc.mac[0].attach_wire(crate::bmc_wire(options, clock.clone())?);
    let mut machine = Machine::new(soc, clock, trace)?;
    let outcome = runner::execute(&mut machine, options, options.max_instructions, |m| {
        options.console.type_on(m.soc().console());
        false
    })?;
    let flash = machine.soc().flash().clone();
    end_flash(&flash, options, machine.trace())?;
    outcome.check(options, machine.trace())
}
