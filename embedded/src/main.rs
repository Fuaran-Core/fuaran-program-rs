//! The probe image: the smallest firmware that links the device recogniser the way a sketch does,
//! so the embedded gate (tools/embedded-gate.ps1) can measure what the recogniser costs a device in
//! flash, in static RAM and in stack.
//!
//! It boots (the data copied, the bss zeroed), then recognises whatever document the input buffer
//! holds, forever. The buffer and the verdict are volatile, so nothing the recogniser does is
//! optimised away: every path a received document can take is in the image.

#![no_std]
#![no_main]

use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};

use fuaran_program_device::{fuaran_program_recognise, fuaran_program_verdict_class};

/// The received document, as a link would leave it.
static mut INPUT: [u8; 256] = [0; 256];
static mut INPUT_LEN: usize = 0;
static mut RENDERING: u32 = 0;
static mut VERDICT: i32 = 0;
static mut CLASS: usize = 0;

unsafe extern "C" {
    static mut _sbss: u32;
    static mut _ebss: u32;
    static mut _sdata: u32;
    static mut _edata: u32;
    static _sidata: u32;
}

#[unsafe(link_section = ".vector_table.reset_vector")]
#[unsafe(no_mangle)]
#[used]
static __RESET_VECTOR: unsafe extern "C" fn() -> ! = Reset;

/// # Safety
///
/// Entered once, by the core, out of reset.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Reset() -> ! {
    // SAFETY: the linker script places these symbols; nothing else runs yet.
    unsafe {
        let mut bss = addr_of_mut!(_sbss);
        while bss < addr_of_mut!(_ebss) {
            write_volatile(bss, 0);
            bss = bss.add(1);
        }
        let mut data = addr_of_mut!(_sdata);
        let mut from = addr_of!(_sidata);
        while data < addr_of_mut!(_edata) {
            write_volatile(data, read_volatile(from));
            data = data.add(1);
            from = from.add(1);
        }
    }
    loop {
        // SAFETY: one thread of execution; the statics are only touched here.
        unsafe {
            let len = read_volatile(addr_of!(INPUT_LEN)).min(256);
            let rendering = read_volatile(addr_of!(RENDERING));
            let code = fuaran_program_recognise(addr_of!(INPUT).cast(), len, rendering);
            write_volatile(addr_of_mut!(VERDICT), code);
            write_volatile(
                addr_of_mut!(CLASS),
                fuaran_program_verdict_class(code) as usize,
            );
        }
    }
}
