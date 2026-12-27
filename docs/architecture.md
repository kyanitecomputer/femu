# How femu models hardware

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
[the Intel SMBus controller](../crates/intel/src/i801.rs) is a complete example.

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
plugged in. See the [ThinkPad X60](../crates/femu/src/x60.rs) for an example.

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
- `crates/core`: architecture-agnostic runtime primitives: access tracing,
  coverage auditing, generic runnable machine interface, 16550A UART, and
  host-BMC links.
- `crates/derive`: the `Device` derive macro.
- `crates/arc600`: the ARCompact processor, independent of board devices.
- `crates/mec1653`: the T480 EC machine, peripherals and board signals.
- `crates/x86`: the processor. `iced-x86` decodes; this crate implements the
  semantics and reaches the outside only through the `Env` trait.
- `crates/arm`: ARMv5TE (`ARM926EJ-S`), ARMv6 (`ARM1176JZF-S`) and ARMv7-A
  (Cortex-A7) instruction interpreter, CP15, MMU, and SoC machine loop. `CortexM` runs the same Thumb-2
  instructions as a Cortex-M4F.
- `crates/aarch64`: the Cortex-A35 at EL0 to EL3 with its MMU, timers, SIMD
  and cryptographic instructions. AArch32 state and stage 2 translation stop
  the run.
- `crates/riscv`: RV32IMC with the machine mode of the lowRISC Ibex.
- `crates/aspeed`: the ASPEED BMC SoCs. The AST2500, with the AST2400 as a
  variant of it, and the AST2600 implement
  `femu_arm::Soc`. The [AST2700](#the-ast2700) has a machine loop of its own.
- `crates/web`: the MJ11 as a WebAssembly module, its host alone or with its
  BMC. The page calls `run` from a worker and moves consoles, pixels, keys and
  TCP bytes. CI builds it for `wasm32-unknown-unknown`.
- `crates/pc`: what every PC has: the machine around a chipset, the 8259
  pair, the 8254, the I/O APIC and local APIC registers, 16550 UART, 8042
  keyboard controller, CMOS/RTC, ACPI EC, Super I/O, ATA/IDE PIO channel,
  and ACPI `_PRT` verification.
- `crates/pci`: configuration header, BAR sizing, generic function, mechanism #1.
- `crates/smbus`: the bus at protocol level and a serial EEPROM.
- `crates/i2c`: DesignWare APB I2C controller, virtual `I2cBus`, HID-over-I2C
  slave, and native ELAN touchpad models.
- `crates/intel`: 945GM and GM965 with ICH7/ICH8, GMA950 display/GMBUS EDID,
  the ICH SMBus host, Yonah and Merom; Sandy Bridge (`sandybridge.rs`) with a
  6-series PCH (`bd82x6x.rs`: ME interface, HPET), its DRAM controller with a
  memory-training model (`snb_dram.rs`), graphics MMIO (`snb_igd.rs`) and the
  i5-2540M (`model_206ax.rs`).
- `crates/amd`: PSP image loading, SMN, FCH, BMC and Zen chipsets.
- `crates/storage`: storage command responses shared by IDE, AHCI and USB mass
  storage.
- `crates/i40e`: polled Intel 700-series PF model for firmware boot.
- `crates/nvme`, `ahci`, `sdhci`, `net`, `spi`, `usb`: peripheral models.
- `crates/femu`: board wiring, CLI, execution policy in `runner.rs` and comparison in `report.rs`.

## The AST2700

The chip has seven processors of three instruction sets, all in
`crates/aspeed/src/ast2700`:

| Processor | Interpreter | Runs |
|---|---|---|
| BootMCU (Ibex, RV32IMC) | `femu-riscv` | Zephyr boot firmware |
| SSP and TSP (Cortex-M4F) | `femu_arm::CortexM` | Zephyr |
| Four Cortex-A35 | `femu-aarch64` | TF-A, OP-TEE, U-Boot, Linux |

`rom.rs` stands in for the mask ROMs: it checks the BootMCU firmware against
its signed digest and copies it to SRAM. From there on the firmware does the
work. It calibrates the link between the dies, starts the DRAM, loads the
other images and releases their processors through SCU0.

`Machine` gives each processor a turn of 2 microseconds and then moves the
clock. A processor that only waits ends its turn early. If all of them wait,
the clock goes straight to the next event.

Each processor sees the devices through its own address map (`Ast2700::map`)
and its own bank of the interrupt controllers (`intc.rs`).

Stand-ins, which prove nothing about the hardware:

- The DDR PHY reports success without running its training firmware, and the
  DRAM controller finishes every command and self test at once.
- The mask ROMs check digests but neither signatures nor the checksums of the
  flash container.
- Caliptra compares image digests with the manifest. It does not check the
  signatures of the manifest, also not of one that the firmware brings, and it
  fails the commands that it does not model. Its self tests always hold.
- The link between the dies works inside a fixed window of pad delays. PLLs lock
  at once.
- The random number generators repeat the same numbers in every run.
- The software reset of a watchdog has no effect, and every watchdog reset is at
  least one of the SoC.
- The blocks in `PASSIVE` only store what is written. The log marks them
  `(storage)`.

`--coverage` counts what the DDR PHY, the DRAM controller and unchecked signatures
let pass as `AssumedSuccess`, and stored registers as `StorageOnly`. The other
stand-ins do not show up there.

The A35 cores keep to the architecture where software can go wrong, with these
exceptions: `IC` drops whole pages for all cores, so it hides a missing
invalidation of a neighbouring line, and `FPSR` only collects saturation. A
fault on a Cortex-M4 goes to its fault handler. A second one locks that core up,
which the event log shows, and the others run on.

## The x86 interpreter

Covers what firmware runs before an operating system exists: real mode,
protected mode at ring 0 with 16- and 32-bit segments, the integer
instructions, the system instructions used to move between modes, x87 control
word and MMX/XMM register moves/bitwise ops used by firmware, and
`MONITOR`/`MWAIT`.

The [X60 Linux boot test](../tests/linux/README.md) runs fstart, SeaBIOS,
Syslinux and a 32-bit PAE Linux kernel through a userspace `int 0x80`.
The [AHCI variant](../tests/linux/README.md#native-ahci-and-an-ext2-root) boots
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

- [alu_native.rs](../crates/x86/tests/alu_native.rs) runs the arithmetic, shifts, rotates, multiplies and
  divides on the host processor and compares results and every defined flag.
  It needs an x86-64 host.
- [programs.rs](../crates/x86/tests/programs.rs) assembles small programs for operand decoding, the
  stack, string instructions, the protected mode round trip, interrupts and
  faults.
