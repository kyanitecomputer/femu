//! An x86 interpreter for running firmware from the reset vector.
//!
//! Supports real mode, protected mode, PAE and IA-32e paging, including
//! interrupt stack switches between userspace and the kernel.
//! Decoding is `iced-x86`; this crate
//! owns the semantics. Anything it has no semantics for stops execution with
//! [`Trap::Unimplemented`] instead of guessing.
//!
//! Segment limit and privilege checks are incomplete. Virtual-8086 mode,
//! hardware task switching and legacy non-PAE paging are not implemented.

#![forbid(unsafe_code)]

mod alu;
mod cpu;
mod crypto;
mod exec;
pub mod isa;
mod pcmpstr;
mod simd;
mod system;

pub use alu::{AF, CF, DF, IF, OF, PF, SF, STATUS, TF, ZF};
pub use cpu::{Cpu, CpuVendor, DecodeCache, Env, Fault, Outcome, Segment, SmmFormat, Table, Trap};
pub use femu_bus::Width;

pub mod arith {
    //! The flag-producing arithmetic, exposed for testing against hardware.
    pub use crate::alu::*;
}

/// Segment register indices, in encoding order.
pub mod seg {
    pub const ES: usize = 0;
    pub const CS: usize = 1;
    pub const SS: usize = 2;
    pub const DS: usize = 3;
    pub const FS: usize = 4;
    pub const GS: usize = 5;
}

/// General register indices, in encoding order.
pub mod gpr {
    pub const AX: usize = 0;
    pub const CX: usize = 1;
    pub const DX: usize = 2;
    pub const BX: usize = 3;
    pub const SP: usize = 4;
    pub const BP: usize = 5;
    pub const SI: usize = 6;
    pub const DI: usize = 7;
    pub const R8: usize = 8;
    pub const R9: usize = 9;
    pub const R10: usize = 10;
    pub const R11: usize = 11;
    pub const R12: usize = 12;
    pub const R13: usize = 13;
    pub const R14: usize = 14;
    pub const R15: usize = 15;
}
