# femu

A firmware emulator: enough of a machine to run its boot firmware from the
reset vector and see what the firmware does to the hardware.

It is not a virtual machine for running operating systems. The goal is to boot
a vendor image and our own image on the same model and compare what each does
to the chipset, so the effort goes into peripheral models and tracing rather
than speed.

## Running

```
cargo run --release -- <flash image> --machine x60 --spd 50=dimm.bin --no-trace --expect-serial 'postcar: entered'
```

The default is a ThinkPad X60. The image is its flash part. Omit `--no-trace`
to log device accesses other than quiet mappings such as RAM. By default
an access nothing decodes is logged too and answered as an undriven bus would
(all ones on a read). What firmware prints on the serial port goes to stderr.

```
[f000:00009b4a] IO  writew 0cfc <= 1000  pci 00:1f.0 pmbase
[f000:00009be3] IO  writel 1180 <= 18481140  gpio +0
[f000:0000b010] IO  writeb 1104 <= b9  smbus slave_address
[f000:00009c91] IO  readb  1680 => ff  (unmapped)
```

Cache-as-RAM is modelled: bytes written inside a write-back memory type
range are kept while the cache is on, wherever the bus has no RAM to write
them back to. The log notes each time that area changes (`CAR ...`).

The run stops at an instruction limit, a HLT, a fault, code fetched from
unmapped memory, or an instruction the interpreter has no semantics for.

## Comparing firmware

Use the same hardware options for each image. Here both runs stop after the
first instruction that writes `0x48` to the SMBus control register. This
aligns a controller operation, not necessarily the same slave or boot stage.

```sh
cargo build --release
run() {
    target/release/femu "$@" --machine x60 --x60-tpm --spd 50=dimm.bin \
        --no-trace --coverage --expect-write 'smbus+00000002/1=48'
}
run vendor.rom --snapshot vendor.tsv
run fstart.rom --snapshot fstart.tsv --compare vendor.tsv
```

A snapshot stores the last **attempted write** at each device label, relative
hex offset and width in bytes. Values are hexadecimal. For unmapped addresses
the label is `IO` or `MEM` and the offset is absolute. MSRs include the CPU.
The report does not reconstruct final state, merge partial writes or distinguish
instances sharing a label. FIFO traffic, timers and write-one-to-clear registers
need the full trace. Differences go to stderr and do not fail a run.

`--expect-write` and `--expect-serial` are mutually exclusive. Missing the
milestone fails even on HLT or budget exhaustion. Without an expectation,
those two stops end exploration normally. Interpreter errors still fail.
Snapshots include partial runs, so check the exit code before comparing them.

`--coverage` counts uncompressed accesses including unmapped probes, passive
latches, unmodelled MSRs, ignored MSR writes and selected assumed mailbox
replies. `--strict` rejects any reported gap. `--allow-gaps path` implies
strict mode and accepts exact keys, one per line without the count, for example
`Unmapped write IO+00000080/1`. It does not check every device's internal
violations. A decoded access alone does not establish hardware fidelity.
Reports stop accepting new data at 65,536 combined entries and fail if truncated.

### Board assumptions

| Machine | Initial state and limits |
| --- | --- |
| `x60` | Yonah reset vector. Single-density DDR2 at `50` and `51`. The synthetic receive window moves with `--x60-preamble`. RAM is capped by installed capacity, not proof of JEDEC initialization. HPET timer 0 supports legacy IRQ0 replacement. Use `--x60-ahci` with `--disk` for native SATA. |
| `x61`, `x220` | Merom or Sandy Bridge reset vector. Legacy TIS. The X220 uses calibrated DDR3 training. |
| `k11`, `fw16`, `s8040`, `s4056-genoa`, `s4056-turin` | PSP handoff with preinitialized memory and synthetic platform data. |
| `mj11`, `s8030-rome`, `s8030-milan` | PSP handoff. Selected SMU and PSP acknowledgements appear as `AssumedSuccess` in coverage. |
| `md25-cg0` | Venice model with a separate mailbox log. |

[ThinkWiki lists the X60 under Atmel 97SC3203](https://www.thinkwiki.org/wiki/Embedded_Security_Subsystem).
A probe at `fed40000` does not identify a particular machine's configuration.
Use `--x60-tpm` for a partial TPM 1.2 TIS with static PCRs or omit it to test
an absent TPM. The direct kernel boot path bypasses firmware raminit.

`bash tests/boot.sh` assembles a small public reset ROM with GNU binutils.
`bash tests/x60.sh roms` runs local `x60-fstart.rom`, `x60-vendor-full.rom`
and `x60/spd-50.bin` after a release build. It checks the missing-DIMM path,
postcar, a timing perturbation, HPET, SMBus and both TPM configurations.

### Framework 16 hardware regressions

```sh
cargo build --release
bash tests/fw16.sh framework-lotus.rom disk.img
```

Use a local fstart Lotus image and a disk image to populate the NVMe slot.
The check stops at `starting the payload`. It requires a successful PSP
BootDone and checks the firmware settings that broke on unit 00516. It does
not run Linux or put the machine to sleep.

* The Phoenix APOB has one CCD. A firmware parser expecting eight fails
  before it can start the other CPUs.
* `--coverage` reports `FirmwareGap` for inconsistent AMD CPU routing,
  C-state ports that overlap a device, missing FCH legacy timer setup,
  and unsafe fingerprint SPI access. The timer check compares the programmed
  fields, not interrupt delivery. BootDone returns an error where the real
  PSP stops with code `8072`.
* At BootDone, Phoenix compares the transferred power table with the live
  mux for pins 19 and 20, checks the S0i3 entry and MMHUB restore settings,
  and records the EC windows, SMU buffers and trained NVMe lane in
  `--event-log`. The board test requires the tools buffer, EC ports that
  survive the reassignment of window 0 to COM1, and no MPIO retraining of
  the powered-off SSD. The K11 does not require that last setting.

`AssumedSuccess` marks mailbox acknowledgements without a model of the
operation. The script does not reject these. Use `--strict` for that.

## Writing a device

A device is a struct whose registers are fields; `#[derive(Device)]` supplies
the bus interface, the reset and the register names in the log.

```rust
#[derive(Device, Default)]
pub struct Smbus {
    #[reg(0x00, mask = 0, w1c = 0xfe, read = Self::read_status)]
    pub status: Reg<u8, HST_STS::Register>,
    #[reg(0x02, write = Self::control_written)]
    pub control: Reg<u8, HST_CNT::Register>,
    #[reg(0x03)]
    pub command: Reg<u8>,

    pub bus: Bus,
}
```

`Reg` holds a `tock-registers` value, so hooks work on named bitfields. The
options are listed in the `femu-bus` crate documentation, and
`crates/intel/src/i801.rs` is a complete example.

A chipset is the address decoder: it owns its devices as typed fields and
decodes each access against the base and enable registers as they are at that
moment (`crates/intel/src/i945.rs`). Nothing is remapped when firmware moves
a window. RAM is decoded the same way: it exists only up to what the memory
controller's rank boundaries and top-of-memory register say.

Devices are connected by `Line`s (an interrupt request, with its edges) and
share one `Clock`, which advances a fixed amount per instruction so a run is
reproducible.

## Adding a platform

An x86 platform implements `femu_pc::Chipset` (decode memory, decode ports,
supply code bytes, tick, interrupt request and acknowledge) and provides a
`CpuModel` (CPUID, model-specific registers, TSC rate). `femu_pc::Machine`
does the rest: the access log, cache-as-RAM, one local APIC per processor,
INIT, start-up and SMI delivery, and the interrupt request to the boot
processor. A board picks the chipset, the processor and what is
plugged in (`crates/femu/src/x60.rs`).

### Sandy Bridge memory training

coreboot trains DDR3 on every X220 boot (native raminit), so the DRAM
controller cannot just accept writes. `snb_dram.rs` runs the IOSAV command
sequences firmware submits and answers them from a `Calibration`: the true
receive-enable, read DQS, write DQS/DQ and command timings of each lane and
rank. Receive enable, write leveling, read and write eye scans, and command
training are then decided against those timings, so training converges on
the calibrated values. The X220 board uses the values trained on a real
X220 (`crates/femu/src/x220.rs`). Pass `--spd 0x50=… --spd 0x51=…` with
the DIMMs' SPD images.

## Layout

- `crates/bus`: `Device`, `Reg`, `Latch`, `Line`, `Clock`, RAM and ROM.
- `crates/derive`: the `Device` derive macro.
- `crates/x86`: the processor. `iced-x86` decodes; this crate implements the
  semantics and reaches the outside only through the `Env` trait.
- `crates/pc`: what every PC has: the machine around a chipset, the 8259
  pair, the 8254, the I/O APIC and local APIC registers, 16550 UART, 8042
  keyboard controller, CMOS/RTC, ACPI EC, Super I/O, ATA/IDE PIO channel,
  and ACPI `_PRT` verification.
- `crates/pci`: configuration header, BAR sizing, generic function, mechanism #1.
- `crates/smbus`: the bus at protocol level and a serial EEPROM.
- `crates/intel`: 945GM and GM965 with ICH7/ICH8, GMA950 display/GMBUS EDID,
  the ICH SMBus host, Yonah and Merom; Sandy Bridge (`sandybridge.rs`) with a
  6-series PCH (`bd82x6x.rs`: ME interface, HPET), its DRAM controller with a
  memory-training model (`snb_dram.rs`), graphics MMIO (`snb_igd.rs`) and the
  i5-2540M (`model_206ax.rs`).
- `crates/amd`: PSP image loading, SMN, FCH, BMC and Zen chipsets.
- `crates/nvme`, `ahci`, `sdhci`, `net`, `spi`, `usb`: peripheral models.
- `crates/femu`: board wiring, CLI, execution policy in `runner.rs` and comparison in `report.rs`.

## The x86 interpreter

Covers what firmware runs before an operating system exists: real mode,
protected mode at ring 0 with 16- and 32-bit segments, the integer
instructions, the system instructions used to move between modes, x87 control
word and MMX/XMM register moves/bitwise ops used by firmware, and
`MONITOR`/`MWAIT`.

The [X60 Linux boot test](tests/linux/README.md) runs fstart, SeaBIOS,
Syslinux and a 32-bit PAE Linux kernel through a userspace `int 0x80`.
The [AHCI variant](tests/linux/README.md#native-ahci-and-an-ext2-root) boots
without an initramfs and reads a file from the mounted ext2 root.
Protected-mode interrupt gates switch stacks through the TSS. Segment limit
and privilege checks remain incomplete.
System management mode is modelled: an SMI saves state below SMBASE and RSM
restores it (including I/O instruction restart). The interpreter supports
long mode and IA-32e paging. It does not implement full floating-point/SIMD
arithmetic. Unsupported instructions stop the run. Some device and CPU
operations are approximations, including microcode updates and cache timing.

A fault is reported to the caller with the processor state as it was before
the instruction, and the caller chooses whether to deliver it.

How it is checked:

- `tests/alu_native.rs` runs the arithmetic, shifts, rotates, multiplies and
  divides on the host processor and compares results and every defined flag.
  It needs an x86-64 host.
- `tests/programs.rs` assembles small programs for operand decoding, the
  stack, string instructions, the protected mode round trip, interrupts and
  faults.
