//! Command-line parsing and board-capability validation.

use std::ops::Range;
use std::path::PathBuf;

use femu_amd::am4_topology::Am4Topology;
use femu_amd::dram::Dram;
use femu_amd::psp_boot::{Am4Cpu, PspBootSlot};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use femu_net::{HostForward, LinkMode, MacFamily, MeMode, UlpBoot};

use crate::b450::B450Board;
use crate::{report, runner};

pub const USAGE: &str = "\
usage: femu [options] <flash image>

The image is the machine's flash part (or BIOS region), mapped below 4 GiB.

options:
  -h, --help               show this help message and exit
  -V, --version            show version and exit
  --machine <x60|x61|x220|t430|t480|t480-ec|leopard|k11|fw16|mj11|ast2400|ast2500|ast2600|kommando|ast2700|s8030-rome|s8030-milan|md25-cg0|s8040|s4056-genoa|s4056-turin|turin2d24tm3|b450-summit|b450-pinnacle|b450-raven|b450-picasso|b450-matisse|b450-renoir|b450-vermeer|b450-cezanne|b450-5950x|ms7b90-summit|ms7b90-pinnacle|ms7b90-raven|ms7b90-picasso|ms7b90-matisse|ms7b90-renoir|ms7b90-vermeer|ms7b90-cezanne|ms7b90-5950x>
                           machine to emulate (default x60)
  --cores <n>              CPU core count on AMD boards (1..=8, 1..=16 on md25-cg0, 1 or an
                           even count up to 16 on *-5950x) and leopard (1..=6); default 1
  --smt                    two threads per core (b450-*, ms7b90-*)
  --core-map <hex>[,<hex>] the physical cores that work, by physical CCD, instead of
                           --cores: 77 is a 3600, 0,3f a 5600X with its second CCD
                           (b450-*, ms7b90-*)
  --vga                    ASPEED VGA card in the x16 slot (b450-*, ms7b90-*)
  --sockets <1|2>          socket count on AMD server boards (default 1; 2 on turin2d24tm3)
  --mmconf-base <hex>      override initial ECAM (MMCONF) base on AMD SP5 boards
  --slot <auto|a|b>        PSP A/B recovery slot selection on mj11/md25-cg0/s8040/s4056
  --boot-slot <a|b>        alias for --slot <a|b>
  --save-flash <file>      save the (possibly modified) SPI flash image after the run
                           (also --machine ast2400, ast2500: a program or erase still running is cut short)
  --event-log <file>       write decoded firmware events (SMU/PSP/MPIO/SPI/IPMI/POST/PXE)
                           to a file (works even with --no-trace)
  --max-instructions <n>   stop after n instructions (default 100000000)
  --ec-button-ms <ms>      assert the ThinkEngine button wake latch at <ms> (t480-ec only)
  --ec-flash <file>        attach a live ARC600 MEC1653 EC image to --machine t480
  --trace <file>           write the access log to a file instead of stdout;
                           the serial console always goes to stderr
  --no-trace               discard the access log
  --coverage               count observable gaps even without tracing
  --strict                 fail on unaccepted gaps
  --allow-gaps <file>      exact gap keys, one per line (implies --strict)
  --snapshot <file>        save last attempted writes by device, offset and width
  --compare <file>         show differences against an earlier snapshot
  --expect-write <key=hex> stop at the first matching snapshot write
  --expect-serial <text>   stop successfully only when the console prints text
  --serial-send <after>=<text>
                           type text on the console once it printed after;
                           repeatable, in order (both sides take \\r \\n \\t
                           \\\\ \\xNN, e.g. '\\nlogin:=root\\r');
                           --expect-serial then counts only later output
                           (--machine ast2400, ast2500, ast2600, kommando, ast2700, leopard,
                           x60, x61, mj11, s8030-*, b450-*, ms7b90-*)
  --x60-preamble <n>       DDR2 preamble delay in quarter steps (1..=51, default 8)
  --x60-ahci               attach disk to ICH7-M SATA port 0 instead of IDE
  --x60-tpm                attach an Atmel TPM 1.2 TIS on X60 (default absent)
  --spd <address>=<file>   put a memory module's SPD EEPROM on the SMBus, for
                           example 0x50=dimm.bin; without one the slots are empty.
                           Leopard has every address twice: the second module at one
                           goes on channels 2 and 3
  --disk <file>            attach a raw disk image (ATA HDD0 on X60/X61, AHCI
                           port 0 on X220/T430/Leopard, NVMe on AMD boards); writes stay in memory
  --save-disk <file>       save the (possibly modified) primary disk after the run
  --fw16-bay <mode>        empty (default), dual-x4, gpu, gpu-timeout
  --fw16-lid <state>       open or close; append @text or +<ms>ms@text to any EC
                           input to trigger it on a serial marker (repeatable)
  --fw16-charger <state>   connected (default) or disconnected
  --fw16-battery <sample>  absent (default) or percent[:rate-in-mA]
  --fw16-temp <sensor>=<C> ambient, charger, apu or die, in whole degrees C
  --fw16-usbc <port>=<spec> port 1..4: unplug, charger[:mV:mA][:rev], device[:alt][:rev]
  --fw16-touch <x>,<y>@text tap the touchpad on a UART marker (0..3841, 0..2392)
  --fw16-compact-apob      exercise the 26-byte Phoenix core map instead of Lotus v24
  --nvme <slot>=<file>     repeat for fw16 2280/2230/bay1/bay2, SP5/SP6 m2-1/m2-2,
                           or K11 primary; --disk selects the first socket
  --save-nvme <slot>=<file> save one socket's disk image
  --nvme-fault <slot>=<fault> no-power, reset, training, x1 or x2
  --usb-disk <file>        attach a raw USB mass-storage image on port 1 (X60/MJ11/Phoenix/SP5/Venice)
  --sd <file>              attach a raw SDHC image to the ThinkPad SDHCI reader (x60/x61/x220)
  --cmos <file>            preload 256 bytes of CMOS NVRAM from a file
  --save-cmos <file>       save 256 bytes of CMOS NVRAM to a file after the run
  --dump <addr>+<len>=<file>  save guest memory to a file after the run (repeatable)
  --key <hex>@<n>          inject PS/2 set-1 scancode <hex> after <n> instructions
  --kernel <bzImage>       boot a Linux bzImage directly (skips firmware)
  --initrd <file>          attach an initramfs image for --kernel
  --cmdline <string>       kernel command line for --kernel
  --nic <model>            attach a PCIe/PCI NIC (82573l, 82574l, i210, 82566mm,
                           82567lm, 82577lm, 82579lm, i217lm, i219lm, i219v, i40e)
  --nic-link <down|10|100|1000>
                           link speed/state for the NIC (default 1000)
  --nic-ulp                enable SPT ULP boot mode for --nic i219lm/i219v
  --pxe, --pxe-file <file> serve <file> over in-process DHCP+ARP+TFTP (x220/t430/AMD server boards)
  --spi-lock               start SPI100 write-protected (mj11/s8030/md25-cg0/s8040/s4056)
  --spi-protect <start>+<len>  protect hex flash range from SPI writes (mj11/s8030/s8040/s4056)
  --mailbox-log <file>     write structured SMU/MPIO/PSP/CXL/PXE log (md25-cg0)
  --cxl                    attach a 4 GiB CXL 2.0/3.0 Type-3 expander on AMD SP5/SP6/SP7 boards
  --tpm <crb|tis>          attach a TPM 2.0 (CRB or TIS at 0xFED4_0000) on AMD boards
  --tpm ftpm               give the PSP a firmware TPM (b450-*, ms7b90-*)
  --bmc-flash <file>       attach an emulated AST2500 BMC running <file> alongside MJ11 host
  --bmc-console <file>     write BMC UART5 output to <file> (defaults to stderr)
  --bmc-headstart <n>      BMC standby instructions before releasing host from reset (default 0)
  --bmc-wait-serial <text> hold host in reset until BMC UART5 prints <text>
  --bmc-save <file>        save AST2500 BMC state snapshot after the run
  --bmc-load <file>        restore AST2500 BMC state snapshot before running
  --bmc-eeprom <bus>:<hex>=<file>  attach a 24Cxx EEPROM on AST2500 I2C <bus> at 7-bit <hex>
  --bmc-net <dhcp|user|loopback|none>
                           what the BMC's management port (the MAC with the RTL8211E, on
                           ast2400 the NC-SI sideband of the host NIC) is cabled to: an in-process DHCP server (default), the same with a
                           TCP/IP stack that forwards host ports (user, implied by
                           --bmc-hostfwd), a loopback wire, or an unplugged cable
  --bmc-hostfwd tcp:[<host-addr>]:<host-port>-:<guest-port>
                           forward connections to a host port to a TCP port of the BMC
                           (10.0.2.15); the host address defaults to 127.0.0.1; repeatable
  --bmc-ncsi <dhcp|none>   what AST2500 MAC1 (RMII, NC-SI) is cabled to: a host NIC's NC-SI
                           sideband bridging to an in-process DHCP server (10.0.3.0/24), or
                           nothing (default)
  --bmc-flash-cut <n>[:<percent>]  cut the AST2500 BMC's power during its <n>th flash program or
                           erase, <percent> (default 50) of which is done, and stop there
  --dram <GiB>[:<MiB>]     memory size on AMD boards, and how much of it is below 4 GiB
                           (default 2:2048). The host reserves up to 4 GiB more, but
                           only uses what is touched
  --dram-noise <seed>      fill the memory below 4 GiB with noise at power-on (AMD boards)
  --fast-forward           skip the time firmware only waits (AMD boards). Linux hangs
                           in its timer check with it
  --jitter <seed>          stall single processors at random, always the same way for
                           one seed (AMD boards)
  --fault <register>=<effect>[@<healthy>[+<broken>]]
                           break a register for the guest (AMD boards); repeatable.
                           The register is mem:, io:, msr: or smn: and its hex
                           address. The effect is the hex value it reads,
                           ^ and the hex bits that read inverted, stuck, or lost for
                           writes. It begins after <healthy> accesses and ends after
                           <broken> more
  --instructions           also log every instruction executed
  --routes                 after the run, print where the chipset routes the
                           interrupt pins of its functions";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmKind {
    Crb,
    Tis,
    /// The PSP's firmware TPM.
    Ftpm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NicSpec {
    IntelGbE {
        family: MacFamily,
        device_id: Option<u16>,
    },
    I40e,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Board {
    X60,
    X61,
    X220,
    T430,
    Leopard,
    K11,
    Fw16,
    Mj11,
    Ast2400,
    Ast2500,
    Ast2600,
    Kommando,
    Ast2700,
    T480,
    T480Ec,
    S8030Rome,
    S8030Milan,
    Md25Cg0,
    S8040,
    S4056Genoa,
    S4056Turin,
    Turin2d24tm3,
    B450(B450Board, Am4Cpu),
}

#[derive(Debug, Clone, Copy)]
pub struct BoardCaps {
    pub name: &'static str,
    pub max_cores: usize,
    pub smt: bool,
    pub vga_slot: bool,
    pub direct_kernel: bool,
    pub ps2_keys: bool,
    pub routes: bool,
    pub spd: bool,
    pub custom_nic: bool,
    pub i40e_nic: bool,
    pub integrated_nic: bool,
    pub pxe: bool,
    pub boot_slot: bool,
    pub spi_lock: bool,
    pub spi_protect: bool,
    pub cxl: bool,
    pub tpm: bool,
    pub ftpm: bool,
    pub mailbox_log: bool,
    pub x60_options: bool,
    pub usb_host: bool,
    pub sd_slot: bool,
    /// `--serial-send` types on its console.
    pub serial_input: bool,
    /// An AMD board, whose PSP starts it: `--dram`, `--fast-forward`,
    /// `--jitter` and `--fault`.
    pub amd: bool,
}

impl BoardCaps {
    /// A single-core board without any optional hardware.
    const NONE: Self = Self {
        name: "",
        max_cores: 1,
        smt: false,
        vga_slot: false,
        direct_kernel: false,
        ps2_keys: false,
        routes: false,
        spd: false,
        custom_nic: false,
        i40e_nic: false,
        integrated_nic: false,
        pxe: false,
        boot_slot: false,
        spi_lock: false,
        spi_protect: false,
        cxl: false,
        tpm: false,
        ftpm: false,
        mailbox_log: false,
        x60_options: false,
        usb_host: false,
        sd_slot: false,
        serial_input: false,
        amd: false,
    };
}

impl Board {
    /// Every machine `--machine` accepts, in the order of the help text.
    const ALL: [Self; 40] = [
        Self::X60,
        Self::X61,
        Self::X220,
        Self::T430,
        Self::T480,
        Self::T480Ec,
        Self::Leopard,
        Self::K11,
        Self::Fw16,
        Self::Mj11,
        Self::Ast2400,
        Self::Ast2500,
        Self::Ast2600,
        Self::Kommando,
        Self::Ast2700,
        Self::S8030Rome,
        Self::S8030Milan,
        Self::Md25Cg0,
        Self::S8040,
        Self::S4056Genoa,
        Self::S4056Turin,
        Self::Turin2d24tm3,
        Self::B450(B450Board::AsrockPro4, Am4Cpu::Summit),
        Self::B450(B450Board::AsrockPro4, Am4Cpu::Pinnacle),
        Self::B450(B450Board::AsrockPro4, Am4Cpu::Raven),
        Self::B450(B450Board::AsrockPro4, Am4Cpu::Picasso),
        Self::B450(B450Board::AsrockPro4, Am4Cpu::Matisse),
        Self::B450(B450Board::AsrockPro4, Am4Cpu::Renoir),
        Self::B450(B450Board::AsrockPro4, Am4Cpu::Vermeer),
        Self::B450(B450Board::AsrockPro4, Am4Cpu::Cezanne),
        Self::B450(B450Board::AsrockPro4, Am4Cpu::Vermeer5950X),
        Self::B450(B450Board::MsiMs7b90, Am4Cpu::Summit),
        Self::B450(B450Board::MsiMs7b90, Am4Cpu::Pinnacle),
        Self::B450(B450Board::MsiMs7b90, Am4Cpu::Raven),
        Self::B450(B450Board::MsiMs7b90, Am4Cpu::Picasso),
        Self::B450(B450Board::MsiMs7b90, Am4Cpu::Matisse),
        Self::B450(B450Board::MsiMs7b90, Am4Cpu::Renoir),
        Self::B450(B450Board::MsiMs7b90, Am4Cpu::Vermeer),
        Self::B450(B450Board::MsiMs7b90, Am4Cpu::Cezanne),
        Self::B450(B450Board::MsiMs7b90, Am4Cpu::Vermeer5950X),
    ];

    fn parse(name: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|board| board.caps().name == name)
            .ok_or_else(|| {
                let names = Self::ALL.map(|board| board.caps().name).join(", ");
                format!("unknown machine {name} (expected one of {names})")
            })
    }

    pub const fn caps(self) -> BoardCaps {
        match self {
            Self::X60 => BoardCaps {
                name: "x60",
                serial_input: true,
                direct_kernel: true,
                ps2_keys: true,
                routes: true,
                spd: true,
                custom_nic: true,
                i40e_nic: true,
                x60_options: true,
                usb_host: true,
                sd_slot: true,
                ..BoardCaps::NONE
            },
            Self::X61 => BoardCaps {
                name: "x61",
                serial_input: true,
                direct_kernel: true,
                ps2_keys: true,
                routes: true,
                spd: true,
                integrated_nic: true,
                sd_slot: true,
                ..BoardCaps::NONE
            },
            Self::X220 => BoardCaps {
                name: "x220",
                direct_kernel: true,
                ps2_keys: true,
                routes: true,
                spd: true,
                integrated_nic: true,
                pxe: true,
                sd_slot: true,
                ..BoardCaps::NONE
            },
            Self::T430 => BoardCaps {
                name: "t430",
                direct_kernel: true,
                ps2_keys: true,
                routes: true,
                spd: true,
                integrated_nic: true,
                pxe: true,
                ..BoardCaps::NONE
            },
            Self::Leopard => BoardCaps {
                name: "leopard",
                max_cores: femu_intel::grantley::CORES,
                serial_input: true,
                routes: true,
                spd: true,
                ..BoardCaps::NONE
            },
            Self::K11 => BoardCaps {
                name: "k11",
                amd: true,
                max_cores: 8,
                spd: true,
                custom_nic: true,
                i40e_nic: true,
                tpm: true,
                usb_host: true,
                ..BoardCaps::NONE
            },
            Self::Fw16 => BoardCaps {
                name: "fw16",
                amd: true,
                max_cores: 8,
                spd: true,
                custom_nic: true,
                i40e_nic: true,
                tpm: true,
                usb_host: true,
                ..BoardCaps::NONE
            },
            Self::Mj11 => BoardCaps {
                usb_host: true,
                name: "mj11",
                amd: true,
                serial_input: true,
                max_cores: 8,
                custom_nic: true,
                integrated_nic: true,
                pxe: true,
                boot_slot: true,
                spi_lock: true,
                spi_protect: true,
                ..BoardCaps::NONE
            },
            Self::T480 => BoardCaps {
                name: "t480",
                direct_kernel: true,
                ps2_keys: true,
                routes: true,
                spd: true,
                integrated_nic: true,
                pxe: true,
                usb_host: true,
                ..BoardCaps::NONE
            },
            Self::T480Ec => BoardCaps {
                name: "t480-ec",
                ..BoardCaps::NONE
            },
            Self::Ast2400 => BoardCaps {
                name: "ast2400",
                serial_input: true,
                ..BoardCaps::NONE
            },
            Self::Ast2500 => BoardCaps {
                name: "ast2500",
                serial_input: true,
                ..BoardCaps::NONE
            },
            Self::Ast2600 => BoardCaps {
                name: "ast2600",
                serial_input: true,
                ..BoardCaps::NONE
            },
            Self::Kommando => BoardCaps {
                name: "kommando",
                serial_input: true,
                ..BoardCaps::NONE
            },
            Self::Ast2700 => BoardCaps {
                name: "ast2700",
                serial_input: true,
                ..BoardCaps::NONE
            },
            Self::S8030Rome => BoardCaps {
                name: "s8030-rome",
                amd: true,
                serial_input: true,
                max_cores: 8,
                custom_nic: true,
                pxe: true,
                spi_lock: true,
                spi_protect: true,
                ..BoardCaps::NONE
            },
            Self::S8030Milan => BoardCaps {
                name: "s8030-milan",
                ..Self::S8030Rome.caps()
            },
            Self::Md25Cg0 => BoardCaps {
                name: "md25-cg0",
                amd: true,
                max_cores: 16,
                spd: true,
                integrated_nic: true,
                pxe: true,
                boot_slot: true,
                spi_lock: true,
                cxl: true,
                tpm: true,
                mailbox_log: true,
                usb_host: true,
                ..BoardCaps::NONE
            },
            Self::S8040 => BoardCaps {
                name: "s8040",
                amd: true,
                max_cores: 8,
                spd: true,
                custom_nic: true,
                i40e_nic: true,
                pxe: true,
                boot_slot: true,
                spi_lock: true,
                spi_protect: true,
                cxl: true,
                tpm: true,
                usb_host: true,
                ..BoardCaps::NONE
            },
            Self::S4056Genoa => BoardCaps {
                name: "s4056-genoa",
                amd: true,
                max_cores: 8,
                spd: true,
                custom_nic: true,
                i40e_nic: true,
                pxe: true,
                boot_slot: true,
                spi_lock: true,
                spi_protect: true,
                cxl: true,
                tpm: true,
                usb_host: true,
                ..BoardCaps::NONE
            },
            Self::S4056Turin => BoardCaps {
                name: "s4056-turin",
                ..Self::S4056Genoa.caps()
            },
            Self::Turin2d24tm3 => BoardCaps {
                name: "turin2d24tm3",
                ..Self::S4056Genoa.caps()
            },
            Self::B450(board, cpu) => BoardCaps {
                serial_input: true,
                name: match (board, cpu) {
                    (B450Board::AsrockPro4, Am4Cpu::Summit) => "b450-summit",
                    (B450Board::AsrockPro4, Am4Cpu::Pinnacle) => "b450-pinnacle",
                    (B450Board::AsrockPro4, Am4Cpu::Raven) => "b450-raven",
                    (B450Board::AsrockPro4, Am4Cpu::Picasso) => "b450-picasso",
                    (B450Board::AsrockPro4, Am4Cpu::Matisse) => "b450-matisse",
                    (B450Board::AsrockPro4, Am4Cpu::Renoir) => "b450-renoir",
                    (B450Board::AsrockPro4, Am4Cpu::Vermeer) => "b450-vermeer",
                    (B450Board::AsrockPro4, Am4Cpu::Cezanne) => "b450-cezanne",
                    (B450Board::AsrockPro4, Am4Cpu::Vermeer5950X) => "b450-5950x",
                    (B450Board::MsiMs7b90, Am4Cpu::Summit) => "ms7b90-summit",
                    (B450Board::MsiMs7b90, Am4Cpu::Pinnacle) => "ms7b90-pinnacle",
                    (B450Board::MsiMs7b90, Am4Cpu::Raven) => "ms7b90-raven",
                    (B450Board::MsiMs7b90, Am4Cpu::Picasso) => "ms7b90-picasso",
                    (B450Board::MsiMs7b90, Am4Cpu::Matisse) => "ms7b90-matisse",
                    (B450Board::MsiMs7b90, Am4Cpu::Renoir) => "ms7b90-renoir",
                    (B450Board::MsiMs7b90, Am4Cpu::Vermeer) => "ms7b90-vermeer",
                    (B450Board::MsiMs7b90, Am4Cpu::Cezanne) => "ms7b90-cezanne",
                    (B450Board::MsiMs7b90, Am4Cpu::Vermeer5950X) => "ms7b90-5950x",
                },
                max_cores: cpu.max_cores(),
                smt: true,
                vga_slot: true,
                spi_lock: true,
                spi_protect: true,
                ftpm: true,
                amd: true,
                ..BoardCaps::NONE
            },
        }
    }
}

pub enum CliAction {
    Help,
    Version,
    Run(Box<Options>),
}

/// What the BMC's management port is cabled to (`--bmc-net`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum BmcNet {
    /// In-process ARP + DHCP server answering with a fixed lease.
    #[default]
    Dhcp,
    /// The DHCP server plus a TCP/IP stack at its address that forwards these host ports to the
    /// BMC (`--bmc-hostfwd`).
    User(Vec<HostForward>),
    /// Every transmitted frame comes straight back.
    Loopback,
    /// No cable: the PHY reports link down.
    None,
}

/// What the AST2500 BMC's MAC1 is cabled to (`--bmc-ncsi`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BmcNcsi {
    /// Nothing: MAC1 has no wire.
    #[default]
    None,
    /// An NC-SI network controller whose port is cabled to an in-process DHCP server.
    Dhcp,
}

/// BMC configuration for the ASPEED machines or `--machine mj11 --bmc-flash`.
#[derive(Debug, Default)]
pub struct BmcOptions {
    /// Optional BMC SPI flash image for host+BMC co-simulation (MJ11 AST2500).
    pub flash: Option<PathBuf>,
    /// Optional separate log file for BMC UART5 serial output.
    pub console: Option<PathBuf>,
    /// BMC standby instructions before releasing host from reset.
    pub headstart: u64,
    /// Optional BMC serial readiness string before releasing host from reset.
    pub wait_serial: Option<String>,
    /// Optional path to save AST2500 BMC state snapshot after the run.
    pub save: Option<PathBuf>,
    /// Optional path to restore AST2500 BMC state snapshot before running.
    pub load: Option<PathBuf>,
    /// Power cut during the nth flash program or erase of the BMC, and how much
    /// of it is done: `(n, fraction)`.
    pub flash_cut: Option<(u32, f64)>,
    /// Optional 24Cxx EEPROMs attached to AST2500 I2C buses `(bus, addr, path)`.
    pub eeproms: Vec<(femu_aspeed::i2c::I2cBusId, femu_aspeed::i2c::Addr7, PathBuf)>,
    /// What the management port is cabled to; `None` when neither `--bmc-net` nor `--bmc-hostfwd` was given.
    pub net: Option<BmcNet>,
    /// What MAC1 is cabled to.
    pub ncsi: BmcNcsi,
}

impl BmcOptions {
    pub fn has_any_flag(&self) -> bool {
        self.net.is_some() || self.has_flag_besides_net()
    }

    pub fn has_flag_besides_net(&self) -> bool {
        self.flash.is_some()
            || self.console.is_some()
            || self.headstart > 0
            || self.wait_serial.is_some()
            || self.save.is_some()
            || self.load.is_some()
            || self.flash_cut.is_some()
            || !self.eeproms.is_empty()
            || self.ncsi != BmcNcsi::None
    }
}

pub struct Options {
    pub report: report::Report,
    pub console: runner::Console,
    pub board: Board,
    pub cores: usize,
    pub smt: bool,
    /// The physical cores of each AM4 CCD that work.
    pub core_map: Option<[u8; 2]>,
    pub dram: Dram,
    pub fast_forward: bool,
    pub jitter: Option<u64>,
    pub faults: femu_bus::Faults,
    pub vga: bool,
    pub sockets: femu_amd::fabric::SocketCount,
    pub mmconf_base: Option<u64>,
    pub spi_lock: bool,
    pub save_flash: Option<PathBuf>,
    pub event_log: Option<PathBuf>,
    pub image: Option<PathBuf>,
    pub kernel: Option<PathBuf>,
    pub initrd: Option<PathBuf>,
    pub cmdline: String,
    pub max_instructions: u64,
    pub trace: Option<PathBuf>,
    pub no_trace: bool,
    pub x60_tpm: bool,
    pub x60_ahci: bool,
    pub x60_preamble: Option<u8>,
    pub instructions: bool,
    pub routes: bool,
    /// SMBus address and contents of each SPD EEPROM.
    pub spd: Vec<(u8, PathBuf)>,
    /// Optional raw disk image attached as primary ATA master / AHCI / NVMe.
    pub disk: Option<PathBuf>,
    pub bay: crate::fw16::Bay,
    pub ec_script: crate::fw16::EcScript,
    pub phoenix_map: femu_amd::apob::PhoenixMap,
    pub drives: Vec<crate::drives::Drive>,
    /// Optional path to save the disk image after the run.
    pub save_disk: Option<PathBuf>,
    /// Optional raw USB mass-storage image attached to root port 1.
    pub usb_disk: Option<PathBuf>,
    /// Optional raw SDHC card image attached to the ThinkPad SDHCI controller.
    pub sd: Option<PathBuf>,
    /// Optional 256-byte CMOS NVRAM image.
    pub cmos: Option<PathBuf>,
    /// Optional path to save the 256-byte CMOS NVRAM image after the run.
    pub save_cmos: Option<PathBuf>,
    pub dumps: Vec<(u64, usize, PathBuf)>,
    /// Scheduled PS/2 set-1 scancode injections `(instruction_count, scancode)`.
    pub keys: Vec<(u64, u8)>,
    /// Optional PCI/PCIe NIC attached (loopback or PXE wire).
    pub nic: Option<NicSpec>,
    /// Link speed/state for the NIC.
    pub nic_link: LinkMode,
    /// Optional PXE bootfile served over in-process DHCP+ARP+TFTP (`--pxe` / `--pxe-file`).
    pub pxe: Option<PathBuf>,
    /// Optional preferred AMD PSP A/B slot (`--slot` / `--boot-slot`).
    pub boot_slot: Option<PspBootSlot>,
    /// Optional SPI100 write-protected flash byte ranges (`--spi-protect <start>+<len>`).
    pub spi_protect: Vec<(String, Range<u32>)>,
    /// Optional structured SMU/MPIO/PSP/CXL/PXE mailbox log output (`--mailbox-log <file>`).
    pub mailbox_log: Option<PathBuf>,
    /// Attach a 4 GiB CXL 2.0/3.0 Type-3 Memory Expander on AMD SP5/SP6/SP7 boards.
    pub cxl: bool,
    /// Optional TPM 2.0 interface (CRB or TIS) on AMD boards.
    pub tpm: Option<TpmKind>,
    /// AST2500 BMC options (`--bmc-*`).
    pub bmc: BmcOptions,
    pub ec_button_ms: Option<u32>,
    pub ec_flash: Option<PathBuf>,
}

impl Options {
    pub fn am4_topology(&self, cpu: Am4Cpu) -> Option<Am4Topology> {
        match self.core_map {
            Some(cores) => Am4Topology::with_cores(cpu, cores, self.smt),
            None => Am4Topology::new(cpu, self.cores, self.smt),
        }
    }
}

/// Parse `<hex>[,<hex>]` of `--core-map`.
fn parse_core_map(raw: &str) -> Result<[u8; 2], String> {
    let mask = |text: &str| {
        u8::from_str_radix(strip_hex(text), 16)
            .map_err(|_| format!("--core-map takes <hex>[,<hex>], not {raw}"))
    };
    let (first, second) = raw.split_once(',').unwrap_or((raw, "0"));
    Ok([mask(first)?, mask(second)?])
}

/// Parse `<GiB>[:<MiB>]` of `--dram`: all of it, and the most below 4 GiB.
fn parse_dram(raw: &str) -> Result<Dram, String> {
    let (size, below) = raw.split_once(':').unwrap_or((raw, "2048"));
    let number = |text: &str| text.parse::<u32>().ok().map(u64::from);
    number(size)
        .zip(number(below))
        .and_then(|(gib, mib)| Dram::new(gib << 30, mib << 20))
        .ok_or_else(|| {
            format!(
                "--dram takes <GiB>[:<MiB>], at most {} MiB below 4 GiB by the {}, not {raw}",
                Dram::MAX_BELOW_4G >> 20,
                Dram::UNIT >> 20,
            )
        })
}

/// Parse `<n>[:<percent>]` of `--bmc-flash-cut`.
fn parse_flash_cut(raw: &str) -> Result<(u32, f64), String> {
    let usage = || format!("--bmc-flash-cut takes <n>[:<percent>], not {raw}");
    let (n, percent) = raw.split_once(':').unwrap_or((raw, "50"));
    let n: u32 = n.parse().map_err(|_| usage())?;
    let percent: f64 = percent.parse().map_err(|_| usage())?;
    if n == 0 || !(0.0..=100.0).contains(&percent) {
        return Err(usage());
    }
    Ok((n, percent / 100.0))
}

pub(crate) fn strip_hex(v: &str) -> &str {
    v.strip_prefix("0x")
        .or_else(|| v.strip_prefix("0X"))
        .unwrap_or(v)
}

pub(crate) fn parse_nic(arg: &str, ulp: bool) -> Result<NicSpec, String> {
    let ulp_boot = if ulp {
        UlpBoot::Active
    } else {
        UlpBoot::Disabled
    };
    let gbe = |family, device_id| Ok(NicSpec::IntelGbE { family, device_id });
    match arg {
        "82573l" => gbe(MacFamily::Discrete82573L, None),
        "82574l" => gbe(MacFamily::Discrete82574L, None),
        "i210" => gbe(MacFamily::DiscreteI210, None),
        "82566mm" => gbe(MacFamily::Ich8, None),
        "82567lm" => gbe(MacFamily::Ich9, None),
        "82577lm" => gbe(MacFamily::Pch, None),
        "82579lm" => gbe(MacFamily::Pch2, None),
        "i217lm" => gbe(MacFamily::Lpt, None),
        "i219lm" => gbe(
            MacFamily::Spt {
                ulp: ulp_boot,
                me: MeMode::Absent,
            },
            Some(0x156F),
        ),
        "i219v" => gbe(
            MacFamily::Spt {
                ulp: ulp_boot,
                me: MeMode::Absent,
            },
            Some(0x1570),
        ),
        "i40e" => {
            if ulp {
                return Err("option --nic-ulp is not valid with --nic i40e".into());
            }
            Ok(NicSpec::I40e)
        }
        other => Err(format!(
            "unknown --nic {other} (expected 82573l, 82574l, i210, 82566mm, 82567lm, 82577lm, 82579lm, i217lm, i219lm, i219v, or i40e)"
        )),
    }
}

pub(crate) fn parse_nic_link(arg: &str) -> Result<LinkMode, String> {
    match arg {
        "down" => Ok(LinkMode::Down),
        "10" => Ok(LinkMode::Speed10Full),
        "100" => Ok(LinkMode::Speed100Full),
        "1000" => Ok(LinkMode::Speed1000Full),
        other => Err(format!(
            "unknown --nic-link {other} (expected down, 10, 100, or 1000)"
        )),
    }
}

/// Parses `<after>=<text>` for `--serial-send`. Both sides take the escapes
/// \\r \\n \\t \\\\ and \\xNN, so a trigger can pin the start of a line and an
/// `=` in it is written \\x3d.
pub(crate) fn parse_serial_send(arg: &str) -> Result<runner::SerialStep, String> {
    let (after, text) = arg
        .split_once('=')
        .ok_or("--serial-send takes <after>=<text>")?;
    Ok(runner::SerialStep {
        after: unescape(after)?,
        send: unescape(text)?,
    })
}

fn unescape(text: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            let mut buf = [0; 4];
            bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            continue;
        }
        match chars.next() {
            Some('r') => bytes.push(b'\r'),
            Some('n') => bytes.push(b'\n'),
            Some('t') => bytes.push(b'\t'),
            Some('\\') => bytes.push(b'\\'),
            Some('x') => {
                let hex: String = chars.by_ref().take(2).collect();
                let byte = u8::from_str_radix(&hex, 16)
                    .ok()
                    .filter(|_| hex.len() == 2)
                    .ok_or_else(|| format!("--serial-send: bad escape \\x{hex}"))?;
                bytes.push(byte);
            }
            other => {
                return Err(format!(
                    "--serial-send: unknown escape \\{}",
                    other.map(String::from).unwrap_or_default()
                ));
            }
        }
    }
    Ok(bytes)
}

pub(crate) fn parse_key(arg: &str) -> Result<(u64, u8), String> {
    let (code, at) = arg
        .split_once('@')
        .ok_or("--key takes <scancode>@<instruction>")?;
    let scancode =
        u8::from_str_radix(strip_hex(code), 16).map_err(|e| format!("--key {code}: {e}"))?;
    let when = at.parse().map_err(|e| format!("--key {at}: {e}"))?;
    Ok((when, scancode))
}

pub(crate) fn parse_dump(arg: &str) -> Result<(u64, usize, PathBuf), String> {
    let usage = || "--dump takes <addr>+<len>=<file>".to_string();
    let (range, file) = arg.split_once('=').ok_or_else(usage)?;
    let (addr, len) = range.split_once('+').ok_or_else(usage)?;
    let number = |text: &str| {
        u64::from_str_radix(strip_hex(text), 16).map_err(|e| format!("--dump {arg}: {e}"))
    };
    Ok((number(addr)?, number(len)? as usize, PathBuf::from(file)))
}

pub(crate) fn parse_spd(arg: &str) -> Result<(u8, PathBuf), String> {
    let (address, file) = arg.split_once('=').ok_or("--spd takes <address>=<file>")?;
    let address =
        u8::from_str_radix(strip_hex(address), 16).map_err(|e| format!("--spd {address}: {e}"))?;
    if address >= 0x80 {
        return Err(format!("--spd {address:#x}: SMBus addresses have 7 bits"));
    }
    Ok((address, file.into()))
}

pub(crate) fn parse_spi_protect(raw: &str, idx: usize) -> Result<(String, Range<u32>), String> {
    let (s, l) = raw
        .split_once('+')
        .ok_or("--spi-protect takes <hex_start>+<hex_len>")?;
    let start =
        u32::from_str_radix(strip_hex(s), 16).map_err(|e| format!("--spi-protect {raw}: {e}"))?;
    let len =
        u32::from_str_radix(strip_hex(l), 16).map_err(|e| format!("--spi-protect {raw}: {e}"))?;
    if len == 0 {
        return Err(format!("--spi-protect {raw}: length must be non-zero"));
    }
    Ok((format!("range{idx}"), start..start.saturating_add(len)))
}

pub fn parse(mut args: impl Iterator<Item = String>) -> Result<CliAction, String> {
    let mut board = Board::X60;
    let mut cores: usize = 1;
    let mut smt = false;
    let mut core_map = None;
    let mut dram = None;
    let mut dram_noise = None;
    let mut fast_forward = false;
    let mut jitter = None;
    let mut faults: Vec<femu_bus::Fault> = Vec::new();
    let mut vga = false;
    let mut sockets = None;
    let mut mmconf_base = None;
    let mut spi_lock = false;
    let mut save_flash = None;
    let mut event_log = None;
    let mut image = None;
    let mut kernel = None;
    let mut initrd = None;
    let mut cmdline = String::from("console=ttyS0 earlyprintk=serial,0x3f8,115200");
    let mut max_instructions = 100_000_000;
    let mut trace = None;
    let mut no_trace = false;
    let mut report = report::Report::default();
    let mut expect = None;
    let mut sends = Vec::new();
    let mut x60_tpm = false;
    let mut x60_ahci = false;
    let mut x60_preamble = None;
    let mut instructions = false;
    let mut spd = Vec::new();
    let mut disk = None;
    let mut bay = None;
    let mut ec_script = crate::fw16::EcScript::default();
    let mut phoenix_map = femu_amd::apob::PhoenixMap::Lotus;
    let mut placement = crate::drives::Placement::default();
    let mut save_disk = None;
    let mut usb_disk = None;
    let mut sd = None;
    let mut cmos = None;
    let mut save_cmos = None;
    let mut dumps = Vec::new();
    let mut keys = Vec::new();
    let mut routes = false;
    let mut nic_arg: Option<String> = None;
    let mut nic_ulp = false;
    let mut nic_link: Option<LinkMode> = None;
    let mut pxe = None;
    let mut boot_slot = None;
    let mut spi_protect = Vec::new();
    let mut mailbox_log = None;
    let mut cxl = false;
    let mut tpm = None;
    let mut bmc = BmcOptions::default();
    let mut hostfwd = Vec::new();
    let mut ec_button_ms = None;
    let mut ec_flash = None;

    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliAction::Help),
            "-V" | "--version" => return Ok(CliAction::Version),
            "--machine" => {
                board = Board::parse(&value()?)?;
            }
            "--slot" => {
                boot_slot = match value()?.as_str() {
                    "auto" => None,
                    "a" | "A" => Some(PspBootSlot::SlotA),
                    "b" | "B" => Some(PspBootSlot::SlotB),
                    other => {
                        return Err(format!("unknown --slot {other} (expected auto, a, or b)"));
                    }
                };
            }
            "--boot-slot" => {
                boot_slot = Some(match value()?.as_str() {
                    "a" | "A" => PspBootSlot::SlotA,
                    "b" | "B" => PspBootSlot::SlotB,
                    other => return Err(format!("unknown --boot-slot {other} (expected a or b)")),
                });
            }
            "--spi-lock" => spi_lock = true,
            "--save-flash" => save_flash = Some(PathBuf::from(value()?)),
            "--event-log" => event_log = Some(PathBuf::from(value()?)),
            "--smt" => smt = true,
            "--core-map" => core_map = Some(parse_core_map(&value()?)?),
            "--dram" => dram = Some(parse_dram(&value()?)?),
            "--dram-noise" => {
                dram_noise = Some(value()?.parse().map_err(|e| format!("{arg}: {e}"))?);
            }
            "--fast-forward" => fast_forward = true,
            "--jitter" => jitter = Some(value()?.parse().map_err(|e| format!("{arg}: {e}"))?),
            "--fault" => faults.push(value()?.parse()?),
            "--vga" => vga = true,
            "--cores" => {
                let n: usize = value()?.parse().map_err(|e| format!("{arg}: {e}"))?;
                if n == 0 {
                    return Err(format!("{arg}: must be at least 1"));
                }
                cores = n;
            }
            "--sockets" => {
                let n: u8 = value()?.parse().map_err(|e| format!("{arg}: {e}"))?;
                sockets = Some(
                    femu_amd::fabric::SocketCount::new(n)
                        .ok_or_else(|| format!("{arg}: must be 1 or 2"))?,
                );
            }
            "--mmconf-base" => {
                let raw = value()?;
                let trimmed = raw
                    .strip_prefix("0x")
                    .or_else(|| raw.strip_prefix("0X"))
                    .unwrap_or(&raw);
                mmconf_base =
                    Some(u64::from_str_radix(trimmed, 16).map_err(|e| format!("{arg}: {e}"))?);
            }
            "--ec-button-ms" => {
                ec_button_ms = Some(value()?.parse().map_err(|e| format!("{arg}: {e}"))?);
            }
            "--ec-flash" => {
                ec_flash = Some(PathBuf::from(value()?));
            }
            "--max-instructions" => {
                max_instructions = value()?.parse().map_err(|e| format!("{arg}: {e}"))?;
            }
            "--trace" => trace = Some(PathBuf::from(value()?)),
            "--no-trace" => no_trace = true,
            "--coverage" => report.coverage = true,
            "--strict" => report.strict = true,
            "--allow-gaps" => {
                report.allow = Some(value()?.into());
                report.strict = true;
            }
            "--snapshot" => report.snapshot = Some(value()?.into()),
            "--compare" => report.compare = Some(value()?.into()),
            "--expect-write" => {
                let arg = value()?;
                let (key, hex) = arg.rsplit_once('=').ok_or("expected snapshot key=hex")?;
                let n =
                    u64::from_str_radix(strip_hex(hex), 16).map_err(|_| "invalid write value")?;
                report.checkpoint = Some((key.to_owned(), n));
            }
            "--expect-serial" => expect = Some(value()?),
            "--serial-send" => sends.push(parse_serial_send(&value()?)?),
            "--x60-tpm" => x60_tpm = true,
            "--x60-ahci" => x60_ahci = true,
            "--x60-preamble" => {
                x60_preamble = Some(
                    value()?
                        .parse::<u8>()
                        .ok()
                        .filter(|n| (1..=51).contains(n))
                        .ok_or("expected preamble in 1..=51")?,
                )
            }
            "--instructions" => instructions = true,
            "--routes" => routes = true,
            "--spd" => spd.push(parse_spd(&value()?)?),
            "--disk" => {
                if disk.replace(PathBuf::from(value()?)).is_some() {
                    return Err("duplicate --disk".into());
                }
            }
            "--fw16-compact-apob" => phoenix_map = femu_amd::apob::PhoenixMap::Compact,
            "--fw16-lid" | "--fw16-battery" | "--fw16-charger" | "--fw16-temp" | "--fw16-usbc"
            | "--fw16-touch" => {
                ec_script.parse(&arg, &value()?)?;
            }
            "--fw16-bay" => {
                use crate::fw16::Bay;
                if bay.is_some() {
                    return Err("duplicate --fw16-bay".into());
                }
                bay = Some(match value()?.as_str() {
                    "empty" => Bay::Empty,
                    "dual-x4" => Bay::DualX4,
                    "gpu" => Bay::Gpu,
                    "gpu-timeout" => Bay::GpuTimeout,
                    other => return Err(format!("unknown --fw16-bay {other}")),
                });
            }
            "--nvme" | "--save-nvme" | "--nvme-fault" => placement.parse(&arg, &value()?)?,
            "--save-disk" => save_disk = Some(PathBuf::from(value()?)),
            "--usb-disk" => usb_disk = Some(PathBuf::from(value()?)),
            "--sd" => sd = Some(PathBuf::from(value()?)),
            "--cmos" => cmos = Some(PathBuf::from(value()?)),
            "--save-cmos" => save_cmos = Some(PathBuf::from(value()?)),
            "--dump" => dumps.push(parse_dump(&value()?)?),
            "--key" => keys.push(parse_key(&value()?)?),
            "--kernel" => kernel = Some(PathBuf::from(value()?)),
            "--initrd" => initrd = Some(PathBuf::from(value()?)),
            "--cmdline" => cmdline = value()?,
            "--nic" => nic_arg = Some(value()?),
            "--nic-ulp" => nic_ulp = true,
            "--nic-link" => nic_link = Some(parse_nic_link(&value()?)?),
            "--pxe" | "--pxe-file" => pxe = Some(PathBuf::from(value()?)),
            "--spi-protect" => {
                let raw = value()?;
                spi_protect.push(parse_spi_protect(&raw, spi_protect.len())?);
            }
            "--mailbox-log" => mailbox_log = Some(PathBuf::from(value()?)),
            "--cxl" => cxl = true,
            "--tpm" => {
                tpm = Some(match value()?.as_str() {
                    "crb" => TpmKind::Crb,
                    "tis" => TpmKind::Tis,
                    "ftpm" => TpmKind::Ftpm,
                    other => {
                        return Err(format!("unknown --tpm {other} (expected crb, tis or ftpm)"));
                    }
                });
            }
            "--bmc-flash" => bmc.flash = Some(PathBuf::from(value()?)),
            "--bmc-console" => bmc.console = Some(PathBuf::from(value()?)),
            "--bmc-headstart" => {
                bmc.headstart = value()?
                    .parse()
                    .map_err(|_| "expected integer for --bmc-headstart")?;
            }
            "--bmc-wait-serial" => bmc.wait_serial = Some(value()?),
            "--bmc-save" => bmc.save = Some(PathBuf::from(value()?)),
            "--bmc-load" => bmc.load = Some(PathBuf::from(value()?)),
            "--bmc-net" => {
                bmc.net = Some(match value()?.as_str() {
                    "dhcp" => BmcNet::Dhcp,
                    "user" => BmcNet::User(Vec::new()),
                    "loopback" => BmcNet::Loopback,
                    "none" => BmcNet::None,
                    other => {
                        return Err(format!(
                            "unknown --bmc-net {other} (expected dhcp, user, loopback or none)"
                        ));
                    }
                });
            }
            "--bmc-flash-cut" => bmc.flash_cut = Some(parse_flash_cut(&value()?)?),
            "--bmc-hostfwd" => hostfwd.push(parse_hostfwd(&value()?)?),
            "--bmc-ncsi" => {
                bmc.ncsi = match value()?.as_str() {
                    "dhcp" => BmcNcsi::Dhcp,
                    "none" => BmcNcsi::None,
                    other => {
                        return Err(format!(
                            "unknown --bmc-ncsi {other} (expected dhcp or none)"
                        ));
                    }
                };
            }
            "--bmc-eeprom" => {
                let raw = value()?;
                let (loc, path) = raw
                    .split_once('=')
                    .ok_or("--bmc-eeprom takes <bus>:<hex_addr>=<file>")?;
                let (bus_s, addr_s) = loc
                    .split_once(':')
                    .ok_or("--bmc-eeprom takes <bus>:<hex_addr>=<file>")?;
                let bus_raw: usize = bus_s
                    .parse()
                    .map_err(|_| format!("invalid I2C bus in --bmc-eeprom {raw}"))?;
                let bus = femu_aspeed::i2c::I2cBusId::try_from(bus_raw)
                    .map_err(|e| format!("--bmc-eeprom {raw}: {e}"))?;
                let addr_raw = u8::from_str_radix(strip_hex(addr_s), 16)
                    .map_err(|_| format!("invalid hex addr in --bmc-eeprom {raw}"))?;
                let addr = femu_aspeed::i2c::Addr7::try_from(addr_raw)
                    .map_err(|e| format!("--bmc-eeprom {raw}: {e}"))?;
                bmc.eeproms.push((bus, addr, PathBuf::from(path)));
            }
            _ if arg.starts_with('-') => return Err(format!("unknown option {arg}")),
            _ if image.is_some() => return Err("more than one image".into()),
            _ => image = Some(PathBuf::from(arg)),
        }
    }

    if image.is_none() && kernel.is_none() {
        return Err("no image or --kernel given".into());
    }
    if expect.is_some() && report.checkpoint.is_some() {
        return Err("choose one of --expect-write or --expect-serial".into());
    }
    if nic_ulp && nic_arg.is_none() {
        return Err("option --nic-ulp requires --nic".into());
    }

    let nic = match nic_arg {
        Some(ref s) => Some(parse_nic(s, nic_ulp)?),
        None => None,
    };

    if !ec_script.is_empty() && board != Board::Fw16 {
        return Err("Lotus EC inputs require --machine fw16".into());
    }
    if bay.is_some() && board != Board::Fw16 {
        return Err("--fw16-bay requires --machine fw16".into());
    }
    if matches!(phoenix_map, femu_amd::apob::PhoenixMap::Compact) && board != Board::Fw16 {
        return Err("--fw16-compact-apob requires --machine fw16".into());
    }
    let bay = bay.unwrap_or_default();
    let drives = placement.resolve(board, bay, disk.clone(), save_disk.clone())?;
    if !hostfwd.is_empty() {
        match bmc.net {
            None | Some(BmcNet::User(_)) => bmc.net = Some(BmcNet::User(hostfwd)),
            Some(_) => return Err("--bmc-hostfwd needs --bmc-net user".into()),
        }
    }
    let broken = !faults.is_empty();
    let options = Options {
        bay,
        ec_script,
        phoenix_map,
        drives,
        report,
        console: runner::Console::new(expect, sends)?,
        board,
        cores,
        smt,
        core_map,
        dram: dram.unwrap_or_default().with_noise(dram_noise),
        fast_forward,
        jitter,
        faults: femu_bus::Faults::new(faults),
        vga,
        sockets: sockets.unwrap_or(match board {
            Board::Turin2d24tm3 => femu_amd::fabric::SocketCount::Two,
            _ => femu_amd::fabric::SocketCount::One,
        }),
        mmconf_base,
        spi_lock,
        save_flash,
        event_log,
        image,
        kernel,
        initrd,
        cmdline,
        max_instructions,
        trace,
        no_trace,
        x60_tpm,
        x60_ahci,
        x60_preamble,
        instructions,
        routes,
        spd,
        disk,
        save_disk,
        usb_disk,
        sd,
        cmos,
        save_cmos,
        dumps,
        keys,
        nic,
        nic_link: nic_link.unwrap_or(LinkMode::Speed1000Full),
        pxe,
        boot_slot,
        spi_protect,
        mailbox_log,
        cxl,
        tpm,
        bmc,
        ec_button_ms,
        ec_flash,
    };
    let own_options = [
        (
            "--dram and --dram-noise",
            dram.is_some() || dram_noise.is_some(),
        ),
        ("--fast-forward", fast_forward),
        ("--jitter", jitter.is_some()),
        ("--fault", broken),
    ];
    if let Some((option, _)) = own_options.iter().find(|(_, given)| *given) {
        let caps = options.board.caps();
        if !caps.amd {
            return Err(format!("{option}: not on {}", caps.name));
        }
        if options.bmc.flash.is_some() {
            return Err(format!("{option}: not with --bmc-flash"));
        }
    }
    validate(&options, nic_link.is_some())?;
    Ok(CliAction::Run(Box::new(options)))
}

fn validate(options: &Options, nic_link_explicit: bool) -> Result<(), String> {
    let caps = options.board.caps();
    if options.ec_button_ms.is_some() && options.board != Board::T480Ec {
        return Err("--ec-button-ms requires --machine t480-ec".into());
    }
    if options.ec_flash.is_some() && options.board != Board::T480 {
        return Err("--ec-flash requires --machine t480".into());
    }
    let name = caps.name;

    if options.smt && !caps.smt {
        return Err(format!("--smt: {} models one thread per core", caps.name));
    }
    if options.vga && !caps.vga_slot {
        return Err(format!("--vga: {} has no slot for it", caps.name));
    }
    if let Board::B450(_, cpu) = options.board
        && options.cores <= caps.max_cores
        && options.core_map.is_none()
        && options.am4_topology(cpu).is_none()
    {
        return Err(format!(
            "--cores: the two CCDs of {} need the same number of cores (got {})",
            caps.name, options.cores
        ));
    }
    if options.cores > caps.max_cores {
        return Err(format!(
            "--cores: {name} supports 1..={} cores (got {})",
            caps.max_cores, options.cores
        ));
    }
    match options.board {
        Board::B450(_, cpu) if options.am4_topology(cpu).is_none() => {
            return Err(format!("--core-map: no {name} has these cores"));
        }
        Board::B450(..) => {}
        _ if options.core_map.is_some() => return Err(format!("--core-map: not on {name}")),
        _ => {}
    }
    if options.sockets == femu_amd::fabric::SocketCount::Two
        && !matches!(
            options.board,
            Board::Mj11
                | Board::S8030Rome
                | Board::S8030Milan
                | Board::S4056Genoa
                | Board::S4056Turin
                | Board::Turin2d24tm3
                | Board::Md25Cg0
        )
    {
        return Err(format!("--sockets 2 is not supported on {name}"));
    }
    if let Some(base) = options.mmconf_base {
        if !matches!(
            options.board,
            Board::S8040 | Board::S4056Genoa | Board::S4056Turin | Board::Turin2d24tm3
        ) {
            return Err(format!("--mmconf-base is not supported on {name}"));
        }
        if base & ((256 << 20) - 1) != 0 {
            return Err(format!("--mmconf-base {base:#x}: must be 256 MiB aligned"));
        }
    }
    if (options.kernel.is_some() || options.initrd.is_some()) && !caps.direct_kernel {
        return Err(format!(
            "options --kernel/--initrd are not supported on {name}"
        ));
    }
    if !options.keys.is_empty() && !caps.ps2_keys && !caps.usb_host {
        return Err(format!("option --key is not supported on {name}"));
    }
    if !options.keys.is_empty() && options.bmc.flash.is_some() {
        return Err("option --key is not supported together with --bmc-flash".into());
    }
    if options.usb_disk.is_some() && !caps.usb_host {
        return Err(format!("option --usb-disk is not supported on {name}"));
    }
    if options.sd.is_some() && !caps.sd_slot {
        return Err(format!("option --sd is not supported on {name}"));
    }
    if matches!(options.nic, Some(NicSpec::I40e)) && !caps.i40e_nic {
        return Err(format!("option --nic i40e is not supported on {name}"));
    }
    if options.console.scripted() && !caps.serial_input {
        return Err(format!("option --serial-send is not supported on {name}"));
    }
    if options.routes && !caps.routes {
        return Err(format!("option --routes is not supported on {name}"));
    }
    if !options.spd.is_empty() && !caps.spd {
        return Err(format!("option --spd is not supported on {name}"));
    }
    if options.nic.is_some() && !caps.custom_nic {
        return Err(format!(
            "option --nic is not supported on {name} (board has a fixed integrated NIC)"
        ));
    }
    if nic_link_explicit && !caps.integrated_nic && options.nic.is_none() && options.pxe.is_none() {
        return Err(format!(
            "option --nic-link requires an attached NIC on {name}"
        ));
    }
    if options.pxe.is_some() && !caps.pxe {
        return Err(format!("option --pxe is not supported on {name}"));
    }
    if options.boot_slot.is_some() && !caps.boot_slot {
        return Err(format!(
            "option --slot/--boot-slot is not supported on {name}"
        ));
    }
    if options.spi_lock && !caps.spi_lock {
        return Err(format!("option --spi-lock is not supported on {name}"));
    }
    if !options.spi_protect.is_empty() && !caps.spi_protect {
        return Err(format!("option --spi-protect is not supported on {name}"));
    }
    if options.cxl && !caps.cxl {
        return Err(format!("option --cxl is not supported on {name}"));
    }
    let tpm = match options.tpm {
        Some(TpmKind::Ftpm) => caps.ftpm,
        Some(_) => caps.tpm,
        None => true,
    };
    if !tpm {
        return Err(format!("option --tpm is not supported on {name}"));
    }
    if options.mailbox_log.is_some() && !caps.mailbox_log {
        return Err(format!("option --mailbox-log is not supported on {name}"));
    }
    if (options.x60_ahci || options.x60_tpm || options.x60_preamble.is_some()) && !caps.x60_options
    {
        return Err("X60 options require --machine x60".into());
    }
    if options.save_disk.is_some() && options.disk.is_none() && options.drives.is_empty() {
        return Err("option --save-disk requires --disk".into());
    }
    if options.bmc.flash.is_some() && !matches!(options.board, Board::Mj11) {
        return Err("option --bmc-flash is only supported on --machine mj11".into());
    }
    let has_bmc = matches!(
        options.board,
        Board::Ast2400 | Board::Ast2500 | Board::Ast2600 | Board::Kommando | Board::Ast2700
    ) || options.bmc.flash.is_some();
    if options.bmc.flash_cut.is_some() && !matches!(options.board, Board::Ast2400 | Board::Ast2500)
    {
        return Err(
            "option --bmc-flash-cut is only supported on --machine ast2400 and ast2500".into(),
        );
    }
    if matches!(options.board, Board::Ast2700) && options.bmc.has_flag_besides_net() {
        return Err(
            "of the options --bmc-*, --machine ast2700 takes only --bmc-net and --bmc-hostfwd"
                .into(),
        );
    }
    if !has_bmc && options.bmc.has_any_flag() {
        return Err(
            "options --bmc-* require --machine ast2400, ast2500, ast2600, kommando or ast2700, or --machine mj11 --bmc-flash"
                .into(),
        );
    }
    if options.bmc.ncsi != BmcNcsi::None {
        match options.board {
            Board::Ast2400 => {
                return Err("on ast2400, --bmc-net cables the NC-SI port, not --bmc-ncsi".into());
            }
            Board::Ast2600 | Board::Kommando => {
                return Err(format!(
                    "option --bmc-ncsi is not supported on {}",
                    options.board.caps().name
                ));
            }
            _ => {}
        }
    }
    if !matches!(options.board, Board::Ast2600 | Board::Kommando) {
        for (bus, _, _) in &options.bmc.eeproms {
            if bus.get() >= 14 {
                return Err(format!(
                    "--bmc-eeprom bus {} out of range for AST2500 (expected 0..14)",
                    bus.get()
                ));
            }
        }
    }
    Ok(())
}

/// Parses `tcp:[<host-addr>]:<host-port>-:<guest-port>`, the form of QEMU's hostfwd without a
/// guest address: the guest has the one the DHCP lease gives it.
fn parse_hostfwd(raw: &str) -> Result<HostForward, String> {
    let usage = "--bmc-hostfwd takes tcp:[<host-addr>]:<host-port>-:<guest-port>";
    let rest = raw.strip_prefix("tcp:").ok_or(usage)?;
    let (host, guest) = rest.split_once('-').ok_or(usage)?;
    let (addr, port) = host.rsplit_once(':').ok_or(usage)?;
    let guest_port = guest.strip_prefix(':').ok_or(usage)?;
    let addr = if addr.is_empty() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        let bare = addr.strip_prefix('[').and_then(|a| a.strip_suffix(']'));
        let addr = bare.unwrap_or(addr);
        addr.parse()
            .map_err(|_| format!("{usage}: bad address {addr:?}"))?
    };
    let parse_port = |what: &str, raw: &str| {
        raw.parse()
            .ok()
            .filter(|p: &u16| *p != 0)
            .ok_or_else(|| format!("{usage}: bad {what} port {raw:?}"))
    };
    let host_port = parse_port("host", port)?;
    let guest_port = parse_port("guest", guest_port)?;
    Ok(HostForward {
        bind: SocketAddr::new(addr, host_port),
        guest_port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> impl Iterator<Item = String> {
        list.iter().map(|s| (*s).to_string())
    }

    fn parse_ok(list: &[&str]) -> Options {
        match parse(args(list)).expect("expected parse success") {
            CliAction::Run(opts) => *opts,
            _ => panic!("expected CliAction::Run"),
        }
    }

    fn parse_err(list: &[&str]) -> String {
        match parse(args(list)) {
            Ok(_) => panic!("expected parse error for {list:?}"),
            Err(e) => e,
        }
    }

    #[test]
    fn lotus_disk_aliases_and_bay_selection_are_order_independent() {
        let opts = parse_ok(&[
            "--nvme",
            "bay2=boot.img",
            "--disk",
            "main.img",
            "--save-nvme",
            "2280=main.out",
            "--nvme-fault",
            "bay2=x2",
            "--fw16-bay",
            "dual-x4",
            "--machine",
            "fw16",
            "rom",
        ]);
        assert_eq!(opts.drives[0].name, "2280");
        assert_eq!(opts.drives[0].save, Some("main.out".into()));
        assert_eq!(opts.drives[1].name, "bay2");
        assert_eq!(opts.drives[1].fault, femu_amd::phoenix::pcie::LinkFault::X2);
        for extra in [
            ["--nvme", "bay1=orphan.img"],
            ["--nvme", "2280=duplicate.img"],
            ["--nvme-fault", "2230=reset"],
            ["--save-nvme", "2230=missing.img"],
        ] {
            parse_err(&[
                "--machine",
                "fw16",
                "--disk",
                "drive.img",
                extra[0],
                extra[1],
                "rom",
            ]);
        }
        parse_err(&["--machine", "s8040", "--fw16-bay", "dual-x4", "rom"]);
    }

    #[test]
    fn help_lists_every_machine() {
        let names = Board::ALL.map(|board| board.caps().name).join("|");
        assert!(USAGE.contains(&format!("--machine <{names}>")), "{names}");
    }

    #[test]
    fn help_and_version_actions() {
        assert!(matches!(parse(args(&["--help"])), Ok(CliAction::Help)));
        assert!(matches!(parse(args(&["-h"])), Ok(CliAction::Help)));
        assert!(matches!(
            parse(args(&["--version"])),
            Ok(CliAction::Version)
        ));
        assert!(matches!(parse(args(&["-V"])), Ok(CliAction::Version)));
    }

    #[test]
    fn hex_parsers_accept_0x_and_0x_upper_and_reject_double_prefix() {
        assert_eq!(parse_key("0x1c@10").unwrap(), (10, 0x1c));
        assert_eq!(parse_key("0X1C@10").unwrap(), (10, 0x1c));
        assert!(parse_key("0x0x1c@10").is_err());

        let (addr, len, path) = parse_dump("0X1000+0x20=out.bin").unwrap();
        assert_eq!((addr, len, path), (0x1000, 0x20, PathBuf::from("out.bin")));
        assert!(parse_dump("0x0x1000+0x20=out.bin").is_err());

        let (spd_addr, spd_path) = parse_spd("0X50=dimm.bin").unwrap();
        assert_eq!((spd_addr, spd_path), (0x50, PathBuf::from("dimm.bin")));
        assert!(parse_spd("0x80=dimm.bin").is_err());

        let (label, range) = parse_spi_protect("0X1000+0x400", 0).unwrap();
        assert_eq!(label, "range0");
        assert_eq!(range, 0x1000..0x1400);
        assert!(parse_spi_protect("0x1000+0", 0).is_err());
    }

    #[test]
    fn nic_parser_includes_i210_i40e_and_ulp() {
        assert_eq!(
            parse_nic("i210", false).unwrap(),
            NicSpec::IntelGbE {
                family: MacFamily::DiscreteI210,
                device_id: None,
            }
        );
        assert_eq!(parse_nic("i40e", false).unwrap(), NicSpec::I40e);
        assert!(parse_nic("i40e", true).is_err());
        assert_eq!(
            parse_nic("i219lm", true).unwrap(),
            NicSpec::IntelGbE {
                family: MacFamily::Spt {
                    ulp: UlpBoot::Active,
                    me: MeMode::Absent,
                },
                device_id: Some(0x156F),
            }
        );
        assert!(parse_nic("bogus", false).unwrap_err().contains("i40e"));
    }

    #[test]
    fn bmc_flash_cut_takes_a_count_and_a_percentage() {
        let cut = |arg: &str| parse_ok(&["--machine", "ast2500", "--bmc-flash-cut", arg, "b.bin"]);
        assert_eq!(cut("3").bmc.flash_cut, Some((3, 0.5)));
        assert_eq!(cut("7:25").bmc.flash_cut, Some((7, 0.25)));
        for bad in ["0", "x", "3:101", "3:x", ""] {
            let err = parse_err(&["--machine", "ast2500", "--bmc-flash-cut", bad, "b.bin"]);
            assert!(err.contains("--bmc-flash-cut"), "{bad}: {err}");
        }
    }

    #[test]
    fn board_capability_validation_rejects_unsupported_flags() {
        // --cores limits per board, with accurate board name in error
        assert!(parse_err(&["--machine", "x60", "--cores", "2", "rom.bin"]).contains("x60"));
        assert!(parse_err(&["--machine", "s8040", "--cores", "9", "rom.bin"]).contains("s8040"));
        assert_eq!(
            parse_ok(&["--machine", "md25-cg0", "--cores", "16", "rom.bin"]).cores,
            16
        );
        assert!(
            parse_err(&["--machine", "md25-cg0", "--cores", "17", "rom.bin"]).contains("md25-cg0")
        );

        // Fixed-NIC boards reject --nic but accept --nic-link
        assert!(parse_err(&["--machine", "x61", "--nic", "82574l", "rom.bin"]).contains("--nic"));
        assert!(parse_err(&["--machine", "x220", "--nic", "82574l", "rom.bin"]).contains("--nic"));
        assert!(
            parse_err(&["--machine", "md25-cg0", "--nic", "82574l", "rom.bin"]).contains("--nic")
        );
        assert_eq!(
            parse_ok(&["--machine", "x220", "--nic-link", "100", "rom.bin"]).nic_link,
            LinkMode::Speed100Full
        );
        assert_eq!(
            parse_ok(&["--machine", "md25-cg0", "--nic-link", "down", "rom.bin"]).nic_link,
            LinkMode::Down
        );

        // --nic-link on a board without an attached NIC is rejected
        assert!(
            parse_err(&["--machine", "x60", "--nic-link", "100", "rom.bin"]).contains("--nic-link")
        );
        assert_eq!(
            parse_ok(&[
                "--machine",
                "x60",
                "--nic",
                "82574l",
                "--nic-link",
                "100",
                "rom.bin"
            ])
            .nic_link,
            LinkMode::Speed100Full
        );

        // --kernel / --key / --routes / --spd rejected where unsupported
        assert!(
            parse_err(&["--machine", "s8030-rome", "--kernel", "bzImage"]).contains("--kernel")
        );
        assert!(
            parse_err(&["--machine", "s8030-rome", "--key", "0x1c@10", "rom.bin"])
                .contains("--key")
        );
        assert!(
            parse_ok(&["--machine", "md25-cg0", "--key", "0x1c@10", "rom.bin"])
                .keys
                .len()
                == 1
        );
        assert!(
            parse_err(&["--machine", "s8030-milan", "--routes", "rom.bin"]).contains("--routes")
        );
        assert!(
            parse_err(&["--machine", "s8030-rome", "--spd", "0x50=a.bin", "rom.bin"])
                .contains("--spd")
        );
        assert!(
            parse_err(&["--machine", "x220", "--usb-disk", "usb.img", "rom.bin"])
                .contains("--usb-disk")
        );
        assert_eq!(
            parse_ok(&["--machine", "x60", "--usb-disk", "usb.img", "rom.bin"]).usb_disk,
            Some(PathBuf::from("usb.img"))
        );
        assert_eq!(
            parse_ok(&["--machine", "s8040", "--usb-disk", "usb.img", "rom.bin"]).usb_disk,
            Some(PathBuf::from("usb.img"))
        );

        // --spi-protect is allowed on SP5/SP6 boards
        let opts = parse_ok(&[
            "--machine",
            "s8040",
            "--spi-protect",
            "0x1000+0x2000",
            "rom.bin",
        ]);
        assert_eq!(opts.spi_protect.len(), 1);

        // --cxl is allowed on SP5/SP6/SP7 and rejected elsewhere
        assert!(parse_ok(&["--machine", "md25-cg0", "--cxl", "rom.bin"]).cxl);
        assert!(parse_err(&["--machine", "k11", "--cxl", "rom.bin"]).contains("--cxl"));

        // --pxe without --nic is valid on SP5/SP6
        assert!(
            parse_ok(&["--machine", "s8040", "--pxe", "boot.efi", "rom.bin"])
                .pxe
                .is_some()
        );

        // --save-disk requires --disk
        assert!(parse_err(&["--save-disk", "out.img", "rom.bin"]).contains("--save-disk"));
        assert_eq!(
            parse_ok(&["--disk", "in.img", "--save-disk", "out.img", "rom.bin"]).save_disk,
            Some(PathBuf::from("out.img"))
        );

        // --nic i40e and --sd board validation
        assert_eq!(
            parse_ok(&["--machine", "s8040", "--nic", "i40e", "rom.bin"]).nic,
            Some(NicSpec::I40e)
        );
        assert!(parse_err(&["--machine", "mj11", "--nic", "i40e", "rom.bin"]).contains("i40e"));
        assert_eq!(
            parse_ok(&["--machine", "x60", "--sd", "card.img", "rom.bin"]).sd,
            Some(PathBuf::from("card.img"))
        );
        assert!(parse_err(&["--machine", "s8040", "--sd", "card.img", "rom.bin"]).contains("--sd"));
        assert!(
            parse_err(&[
                "--machine",
                "ast2500",
                "--bmc-eeprom",
                "0:a0=f.bin",
                "rom.bin"
            ])
            .contains("7-bit")
        );
        assert!(
            parse_err(&[
                "--machine",
                "ast2500",
                "--bmc-eeprom",
                "14:50=f.bin",
                "rom.bin"
            ])
            .contains("out of range")
        );
    }

    #[test]
    fn serial_send_unescapes_and_validates_board() {
        let step = parse_serial_send(r"cairn#=help\r\x03\\").unwrap();
        assert_eq!(step.after, b"cairn#");
        assert_eq!(step.send, b"help\r\x03\\");
        let eq = parse_serial_send("a=b=c").unwrap();
        assert_eq!(eq.after, b"a");
        assert_eq!(eq.send, b"b=c");
        let raw = parse_serial_send(r"\xff=ok").unwrap();
        assert_eq!(raw.after, [0xff]);
        assert_eq!(raw.send, b"ok");
        assert!(parse_serial_send("no-equals").is_err());
        assert!(parse_serial_send(r"a=\q").is_err());
        assert!(parse_serial_send(r"a=\x4").is_err());
        for machine in ["ast2500", "mj11", "s8030-milan", "b450-matisse"] {
            parse_ok(&["--machine", machine, "--serial-send", "#=x", "f.bin"]);
        }
        assert!(
            parse_err(&["--machine", "x220", "--serial-send", "#=x", "f.bin"])
                .contains("--serial-send")
        );
    }

    #[test]
    fn bmc_ncsi_is_off_by_default_and_needs_a_bmc() {
        let opts = parse_ok(&["--machine", "ast2500", "bmc.bin"]);
        assert_eq!(opts.bmc.ncsi, BmcNcsi::None);
        let opts = parse_ok(&["--machine", "ast2500", "--bmc-ncsi", "dhcp", "bmc.bin"]);
        assert_eq!(opts.bmc.ncsi, BmcNcsi::Dhcp);
        assert!(
            parse_err(&["--machine", "ast2500", "--bmc-ncsi", "rbt", "bmc.bin"]).contains("rbt")
        );
        assert!(
            parse_err(&["--machine", "x220", "--bmc-ncsi", "dhcp", "rom.bin"]).contains("--bmc")
        );
    }

    #[test]
    fn bmc_net_unset_uses_default_dhcp_and_needs_a_bmc() {
        let opts = parse_ok(&["--machine", "ast2500", "bmc.bin"]);
        assert_eq!(opts.bmc.net, None);
        assert_eq!(opts.bmc.net.unwrap_or_default(), BmcNet::Dhcp);
        let opts = parse_ok(&["--machine", "ast2500", "--bmc-net", "loopback", "bmc.bin"]);
        assert_eq!(opts.bmc.net, Some(BmcNet::Loopback));
        for machine in ["ast2400", "ast2600", "kommando", "ast2700"] {
            let opts = parse_ok(&["--machine", machine, "--bmc-net", "none", "bmc.bin"]);
            assert_eq!(opts.bmc.net, Some(BmcNet::None));
            assert!(
                parse_err(&["--machine", machine, "--bmc-ncsi", "dhcp", "bmc.bin"])
                    .contains(machine)
            );
        }
        assert!(
            parse_err(&["--machine", "ast2500", "--bmc-net", "tap", "bmc.bin"]).contains("tap")
        );
        assert!(
            parse_err(&["--machine", "x220", "--bmc-net", "none", "rom.bin"]).contains("--bmc")
        );
    }

    #[test]
    fn bmc_hostfwd_forms() {
        let opts = parse_ok(&[
            "--machine",
            "ast2500",
            "--bmc-hostfwd",
            "tcp::8443-:443",
            "--bmc-hostfwd",
            "tcp:[::1]:8080-:80",
            "bmc.bin",
        ]);
        let Some(BmcNet::User(hostfwd)) = opts.bmc.net else {
            panic!("--bmc-hostfwd implies the user net");
        };
        assert_eq!(hostfwd.len(), 2);
        assert_eq!(hostfwd[0].bind, "127.0.0.1:8443".parse().unwrap());
        assert_eq!(hostfwd[0].guest_port, 443);
        assert_eq!(hostfwd[1].bind, "[::1]:8080".parse().unwrap());
        for bad in [
            "8443-:443",
            "tcp:8443:443",
            "tcp::8443-443",
            "tcp::x-:443",
            "tcp::1-:0",
            "tcp::0-:1",
            "tcp:nope:1-:2",
            "udp::1-:2",
        ] {
            assert!(
                parse_err(&["--machine", "ast2500", "--bmc-hostfwd", bad, "bmc.bin"])
                    .contains("--bmc-hostfwd"),
                "{bad}"
            );
        }
        assert!(
            parse_err(&[
                "--machine",
                "ast2500",
                "--bmc-net",
                "loopback",
                "--bmc-hostfwd",
                "tcp::1-:2",
                "bmc.bin"
            ])
            .contains("--bmc-net user")
        );
        assert!(
            parse_err(&["--machine", "x220", "--bmc-hostfwd", "tcp::1-:2", "rom.bin"])
                .contains("--bmc")
        );
    }
}
