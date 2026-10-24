//! The device recogniser as a static library: the C ABI of `fuaran_program::ffi`, declared by
//! `include/fuaran_program.h`, with the panic handler a bare-metal image needs.
//!
//! The library brings its own allocator (the fixed arena `fuaran_program::ffi` installs on a
//! bare-metal target) and its own panic handler, which stops the core: a panic in a recogniser is
//! a defect, and a device that stops acting is the safe side of it.

#![no_std]

pub use fuaran_program::ffi::*;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
