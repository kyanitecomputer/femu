//! Fast sparse compressed snapshot save/load for [`femu_arm::Machine<Ast2500>`].

use std::fs;
use std::path::Path;

use femu_arm::Machine;
use femu_bus::Device;

use crate::Ast2500;

const MAGIC_V1: &[u8; 8] = b"FEMUBMC1";
const MAGIC_V2: &[u8; 8] = b"FEMUBMC2";
const MAGIC_V3: &[u8; 8] = b"FEMUBMC3";
const MAGIC_V4: &[u8; 8] = b"FEMUBMC4";
const PAGE: usize = 4096;

fn w32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn w64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn r32(d: &mut &[u8]) -> Result<u32, String> {
    if d.len() < 4 {
        return Err("truncated snapshot (u32)".into());
    }
    let v = u32::from_le_bytes(d[..4].try_into().unwrap());
    *d = &d[4..];
    Ok(v)
}

fn r64(d: &mut &[u8]) -> Result<u64, String> {
    if d.len() < 8 {
        return Err("truncated snapshot (u64)".into());
    }
    let v = u64::from_le_bytes(d[..8].try_into().unwrap());
    *d = &d[8..];
    Ok(v)
}

fn rbool(d: &mut &[u8]) -> Result<bool, String> {
    if d.is_empty() {
        return Err("truncated snapshot (bool)".into());
    }
    let v = d[0] != 0;
    *d = &d[1..];
    Ok(v)
}

/// Saves a full ARM1176 + AST2500 BMC machine state to `path`.
pub fn save(machine: &Machine<Ast2500>, path: &Path) -> Result<(), String> {
    let mut raw = Vec::with_capacity(64 * 1024);
    w64(&mut raw, machine.clock.now());
    w64(&mut raw, machine.instructions);
    machine.cpu.save_state(&mut raw);

    let soc = &machine.soc;
    // VIC
    for v in [
        soc.vic.edge_latched,
        soc.vic.soft,
        soc.vic.enable,
        soc.vic.select,
        soc.vic.sense,
        soc.vic.event,
        soc.vic.dual_edge,
    ] {
        w64(&mut raw, v);
    }
    // Timers
    w32(&mut raw, soc.timers.ctrl1);
    w32(&mut raw, soc.timers.ctrl2);
    for c in &soc.timers.ch {
        w32(&mut raw, c.status);
        w32(&mut raw, c.reload);
        w32(&mut raw, c.match1);
        w32(&mut raw, c.match2);
        raw.push(u8::from(c.enabled));
        raw.push(u8::from(c.ext_clk));
        raw.push(u8::from(c.overflow_irq_en));
        w64(&mut raw, c.last_tick_ns);
    }
    // SCU, SDMC, WDT, AHBC
    raw.push(u8::from(soc.scu.unlocked));
    w32(&mut raw, soc.scu.rng);
    for &r in &soc.scu.regs {
        w32(&mut raw, r);
    }
    raw.push(u8::from(soc.sdmc.unlocked));
    for &r in &soc.sdmc.regs {
        w32(&mut raw, r);
    }
    for &r in &soc.wdt.regs {
        w32(&mut raw, r);
    }
    for &t in &soc.wdt.last_ns {
        w64(&mut raw, t);
    }
    raw.push(u8::from(soc.ahbc.unlocked));
    for &r in &soc.ahbc.regs {
        w32(&mut raw, r);
    }
    // LPC, GPIO, FMC
    for &r in &soc.lpc.regs {
        w32(&mut raw, r);
    }
    for r in &soc.gpio.regs {
        w32(&mut raw, r.get());
    }
    soc.fmc.save_regs(&mut raw);
    // SRAM
    let sram = soc.sram.bytes().unwrap();
    w32(&mut raw, sram.len() as u32);
    raw.extend_from_slice(sram);

    // Sparse non-zero 4 KiB pages of SDRAM
    let sdram = soc.sdram.bytes().unwrap();
    let mut nonzero_pages = Vec::new();
    for (idx, chunk) in sdram.as_chunks::<PAGE>().0.iter().enumerate() {
        if chunk.iter().any(|&b| b != 0) {
            nonzero_pages.push(idx as u32);
        }
    }
    w32(&mut raw, nonzero_pages.len() as u32);
    for idx in nonzero_pages {
        w32(&mut raw, idx);
        let off = idx as usize * PAGE;
        raw.extend_from_slice(&sdram[off..off + PAGE]);
    }
    soc.fmc.save_dirty_flash(&mut raw);
    // V3 extended peripheral state: UART1..5, I2C, SPI1 regs, KCS3/KCS4 channels.
    soc.uart1.save_state(&mut raw);
    soc.uart2.save_state(&mut raw);
    soc.uart3.save_state(&mut raw);
    soc.uart4.save_state(&mut raw);
    soc.uart5.save_state(&mut raw);
    soc.i2c.save_state(&mut raw);
    soc.spi1.save_regs(&mut raw);
    for kcs in [&soc.lpc.kcs3, &soc.lpc.kcs4] {
        match kcs {
            Some(k) => {
                raw.push(1);
                k.save_state(&mut raw);
            }
            None => raw.push(0),
        }
    }
    // V4: Ethernet MACs (registers, ring pointers, PHY).
    soc.mac1.save_state(&mut raw);
    soc.mac2.save_state(&mut raw);

    let compressed = miniz_oxide::deflate::compress_to_vec(&raw, 1);
    let mut file_bytes = Vec::with_capacity(MAGIC_V4.len() + compressed.len());
    file_bytes.extend_from_slice(MAGIC_V4);
    file_bytes.extend_from_slice(&compressed);
    fs::write(path, file_bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// Restores a previously saved ARM1176 + AST2500 BMC machine state from `path`.
pub fn load(machine: &mut Machine<Ast2500>, path: &Path) -> Result<(), String> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() < MAGIC_V4.len() {
        return Err(format!("{}: invalid BMC snapshot magic", path.display()));
    }
    let version: u8 = match &bytes[..8] {
        m if m == MAGIC_V4 => 4,
        m if m == MAGIC_V3 => 3,
        m if m == MAGIC_V2 => 2,
        m if m == MAGIC_V1 => 1,
        _ => return Err(format!("{}: invalid BMC snapshot magic", path.display())),
    };
    let raw = miniz_oxide::inflate::decompress_to_vec(&bytes[8..])
        .map_err(|e| format!("{}: inflate failed: {e:?}", path.display()))?;
    let mut d = raw.as_slice();

    let clock_ns = r64(&mut d)?;
    let now = machine.clock.now();
    if clock_ns > now {
        machine.clock.advance(clock_ns - now);
    }
    machine.instructions = r64(&mut d)?;
    machine.cpu.load_state(&mut d)?;

    let soc = &mut machine.soc;
    soc.vic.edge_latched = r64(&mut d)?;
    soc.vic.soft = r64(&mut d)?;
    soc.vic.enable = r64(&mut d)?;
    soc.vic.select = r64(&mut d)?;
    soc.vic.sense = r64(&mut d)?;
    soc.vic.event = r64(&mut d)?;
    soc.vic.dual_edge = r64(&mut d)?;

    soc.timers.ctrl1 = r32(&mut d)?;
    soc.timers.ctrl2 = r32(&mut d)?;
    for c in &mut soc.timers.ch {
        c.status = r32(&mut d)?;
        c.reload = r32(&mut d)?;
        c.match1 = r32(&mut d)?;
        c.match2 = r32(&mut d)?;
        c.enabled = rbool(&mut d)?;
        c.ext_clk = rbool(&mut d)?;
        c.overflow_irq_en = rbool(&mut d)?;
        c.last_tick_ns = r64(&mut d)?;
    }

    soc.scu.unlocked = rbool(&mut d)?;
    soc.scu.rng = r32(&mut d)?;
    for r in &mut soc.scu.regs {
        *r = r32(&mut d)?;
    }
    soc.sdmc.unlocked = rbool(&mut d)?;
    for r in &mut soc.sdmc.regs {
        *r = r32(&mut d)?;
    }
    for r in &mut soc.wdt.regs {
        *r = r32(&mut d)?;
    }
    for t in &mut soc.wdt.last_ns {
        *t = r64(&mut d)?;
    }
    soc.ahbc.unlocked = rbool(&mut d)?;
    for r in &mut soc.ahbc.regs {
        *r = r32(&mut d)?;
    }

    for r in &mut soc.lpc.regs {
        *r = r32(&mut d)?;
    }
    soc.lpc.regs[0x84 / 4] &= !0x3; // Clear any stale W1C HICR6 snoop status bits
    soc.lpc.sync_kcs_irq_enables();
    for r in &mut soc.gpio.regs {
        r.set(r32(&mut d)?);
    }
    soc.fmc.load_regs(&mut d)?;

    let sram_len = r32(&mut d)? as usize;
    if d.len() < sram_len {
        return Err("truncated sram in snapshot".into());
    }
    let sram_dst = soc.sram.as_mut_slice();
    let n = sram_len.min(sram_dst.len());
    sram_dst[..n].copy_from_slice(&d[..n]);
    d = &d[sram_len..];

    let page_count = r32(&mut d)? as usize;
    let sdram = soc.sdram.as_mut_slice();
    sdram.fill(0);
    for _ in 0..page_count {
        let idx = r32(&mut d)? as usize;
        if d.len() < PAGE {
            return Err("truncated sdram page in snapshot".into());
        }
        let off = idx * PAGE;
        if off + PAGE <= sdram.len() {
            sdram[off..off + PAGE].copy_from_slice(&d[..PAGE]);
        }
        d = &d[PAGE..];
    }
    if version >= 2 {
        soc.fmc.load_dirty_flash(&mut d)?;
    }
    if version >= 3 {
        soc.uart1.load_state(&mut d)?;
        soc.uart2.load_state(&mut d)?;
        soc.uart3.load_state(&mut d)?;
        soc.uart4.load_state(&mut d)?;
        soc.uart5.load_state(&mut d)?;
        soc.i2c.load_state(&mut d)?;
        soc.spi1.load_regs(&mut d)?;
        for kcs in [&mut soc.lpc.kcs3, &mut soc.lpc.kcs4] {
            let present = rbool(&mut d)?;
            if present {
                if let Some(k) = kcs {
                    k.load_state(&mut d)?;
                } else {
                    if d.len() < 4 {
                        return Err("truncated KCS state in snapshot".into());
                    }
                    d = &d[4..];
                }
            }
        }
    }
    if version >= 4 {
        soc.mac1.load_state(&mut d)?;
        soc.mac2.load_state(&mut d)?;
    }
    if !d.is_empty() {
        return Err(format!(
            "{}: {} trailing bytes after snapshot decode",
            path.display(),
            d.len()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use femu_bus::{Clock, Width};
    use femu_core::{KcsChannel, Trace};

    #[test]
    fn snapshot_v3_roundtrip_preserves_uart_i2c_kcs_and_dirty_flash() {
        let clock = Clock::new();
        let bmc_flash = vec![0xffu8; 8192];
        let mut soc = Ast2500::mj11(
            bmc_flash.clone(),
            None,
            clock.clone(),
            Box::new(std::io::sink()),
            None,
            None,
        );
        let kcs_ch = KcsChannel::new(soc.lpc_irq_line());
        soc.lpc.attach_kcs3(kcs_ch.bmc_side());
        let mut m1 = Machine::new(soc, clock, Trace::discard());

        // Mutate UART5, I2C, LPC HICR2, KCS3, and SDRAM.
        m1.soc.uart5.write(4, Width::B1, 0x03); // IER
        m1.soc.i2c.write(0x30c, Width::B4, 0x1f); // bus 7 intr_ctrl
        m1.soc.lpc.write(0x08, Width::B4, 0x08); // HICR2 IBFIE3
        m1.soc.sdram.as_mut_slice()[0x2000] = 0x5a;
        m1.cpu.r[0] = 0x1234_5678;

        let path = std::env::temp_dir().join(format!("femu-snap-test-{}.snap", std::process::id()));
        save(&m1, &path).expect("save");

        let clock2 = Clock::new();
        let mut soc2 = Ast2500::mj11(
            bmc_flash,
            None,
            clock2.clone(),
            Box::new(std::io::sink()),
            None,
            None,
        );
        let kcs_ch2 = KcsChannel::new(soc2.lpc_irq_line());
        soc2.lpc.attach_kcs3(kcs_ch2.bmc_side());
        let mut m2 = Machine::new(soc2, clock2, Trace::discard());

        load(&mut m2, &path).expect("load");
        let _ = fs::remove_file(&path);

        assert_eq!(m2.cpu.r[0], 0x1234_5678);
        assert_eq!(m2.soc.sdram.as_mut_slice()[0x2000], 0x5a);
        assert_eq!(m2.soc.uart5.read(4, Width::B1), 0x03);
        assert_eq!(m2.soc.i2c.read(0x30c, Width::B4), 0x1f);
        assert_eq!(m2.soc.lpc.read(0x08, Width::B4), 0x08);
    }
}
