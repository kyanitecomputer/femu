//! Strict Intel GbE Ethernet controller models (82573/82574 and ICH8–SPT integrated LAN).

#![forbid(unsafe_code)]

pub mod frame;
pub mod mac;
pub mod model;
pub mod ncsi;
pub mod nvm;
pub mod phy;
pub mod pxe;
pub mod regs;
pub mod ring;
pub mod user;
pub mod violation;
pub mod wire;

pub use mac::IntelGbE;
pub use model::{
    IntelGbEConfig, LinkMode, MacFamily, MacSpec, MeMode, NvmBank, NvmKind, PhyGen, UlpBoot,
};
pub use ncsi::{NcsiConfig, NcsiNic, NcsiStats, PassthroughStats};
pub use pxe::{PxeConfig, PxeWire};
pub use user::{HostForward, UserWire};
pub use violation::NetViolation;
pub use wire::{LoopbackWire, QueueWire, WireBackend, WireQueues};
