//! The device build's arena, measured: every document within the declared limits fits
//! [`arena_bytes`], the bound the device's arena is sized by.
//!
//! The test binary's global allocator sends the measuring thread's allocations to a real
//! [`Arena`] (the device's own allocator code) and every other thread's to the system heap. Each
//! measurement runs one document end to end as the device does (the recogniser under the declared
//! limits and both profiles, then the toy subject's family reader) and reads the arena's
//! high-water mark. The host is 64-bit, so every pointer-bearing value is at least as large here as
//! on the 32-bit device: a figure measured here bounds the device's from above.
//!
//! The documents are the run's corpus vectors within the limits, and the adversarial shapes that
//! cost the arena most per byte: the densest arrays and objects of the smallest values, nesting to
//! the declared depth, and the largest valid handler of the smallest stages.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Mutex;

use common::run::selected;
use common::toy::{Toy, decode_effect};
use common::{manifest, read_fixture, str_field};
use fuaran_core::json::JVal;
use fuaran_program::arena::{ARENA_BASE_BYTES, ARENA_BYTES_PER_DOCUMENT_BYTE, Arena, arena_bytes};
use fuaran_program::device::{DEVICE_ARENA_BYTES, DEVICE_DEPTH, DEVICE_DOCUMENT_BYTES, recognise};
use fuaran_program::profile::Rendering;
use fuaran_program::wire::{
    decode_handler, decode_invocation, decode_logic_tree_ref, decode_outcome, decode_server_effect,
};

/// Far larger than any measurement, so the measurement, not the arena, is what is read.
static ARENA: Arena<{ 1 << 20 }> = Arena::new();

thread_local! {
    static MEASURING: Cell<bool> = const { Cell::new(false) };
}

struct Dispatch;

// SAFETY: each block is freed or grown by the allocator that made it, decided by address.
unsafe impl GlobalAlloc for Dispatch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if MEASURING.with(Cell::get) {
            unsafe { ARENA.alloc(layout) }
        } else {
            unsafe { System.alloc(layout) }
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARENA.owns(ptr) {
            unsafe { ARENA.dealloc(ptr, layout) }
        } else {
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if ARENA.owns(ptr) {
            unsafe { ARENA.realloc(ptr, layout, new_size) }
        } else {
            unsafe { System.realloc(ptr, layout, new_size) }
        }
    }
}

#[global_allocator]
static GLOBAL: Dispatch = Dispatch;

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// The arena bytes one run of `work` holds at most at once. Everything `work` allocates is dropped
/// inside it, which is what makes the reset sound.
fn measure(work: impl FnOnce()) -> usize {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let mark = ARENA.mark();
    let before = ARENA.used();
    ARENA.clear_high_water();
    MEASURING.with(|m| m.set(true));
    work();
    MEASURING.with(|m| m.set(false));
    let peak = ARENA.high_water() - before;
    // SAFETY: `work` has returned, and nothing it allocated outlives it.
    unsafe { ARENA.reset_to(mark) };
    peak
}

/// One document as the device reads it: recognised, then decoded by its family reader. Nothing is
/// re-encoded; a device acts on the decoded value.
fn device_read(document: &str, text: &str) {
    let Ok(value) = recognise(text, Rendering::of(document)) else {
        return;
    };
    let _ = match document {
        "handler" => decode_handler(&Toy, &value).map(drop),
        "server-effect" => decode_server_effect(&Toy, &value).map(drop),
        "client-effect" => decode_effect(&value).map(drop),
        "outcome" => decode_outcome(&Toy, &value).map(drop),
        "invocation" => decode_invocation(&value).map(drop),
        "logic-tree-ref" => decode_logic_tree_ref(&value).map(drop),
        other => panic!("no family reader for {other}"),
    };
}

/// A document of exactly `bytes` bytes: `open`, then `item` repeated with `sep`, then `close`.
fn dense(
    open: &str,
    item: impl Fn(usize) -> String,
    sep: &str,
    close: &str,
    bytes: usize,
) -> String {
    let mut out = String::from(open);
    let mut i = 0;
    loop {
        let next = item(i);
        let extra = if i == 0 { 0 } else { sep.len() };
        if out.len() + extra + next.len() + close.len() > bytes {
            break;
        }
        if i > 0 {
            out.push_str(sep);
        }
        out.push_str(&next);
        i += 1;
    }
    out.push_str(close);
    out
}

/// The adversarial shapes, each as large as the declared limits admit.
fn shapes() -> Vec<(&'static str, &'static str, String)> {
    let n = DEVICE_DOCUMENT_BYTES;
    let nest = |inner: &str| {
        let d = DEVICE_DEPTH - 1;
        format!("{}{}{}", "[".repeat(d), inner, "]".repeat(d))
    };
    let deep = dense(
        "[",
        |_| nest("0").replacen('[', "", 1).replacen(']', "", 1),
        ",",
        "]",
        n,
    );
    vec![
        (
            "integers",
            "handler",
            dense("[", |_| "0".into(), ",", "]", n),
        ),
        (
            "empty strings",
            "handler",
            dense("[", |_| "\"\"".into(), ",", "]", n),
        ),
        (
            "empty arrays",
            "handler",
            dense("[", |_| "[]".into(), ",", "]", n),
        ),
        (
            "empty objects",
            "handler",
            dense("[", |_| "{}".into(), ",", "]", n),
        ),
        (
            "members",
            "handler",
            dense("{", |i| format!("\"{:03}\":0", i), ",", "}", n),
        ),
        ("nesting", "handler", deep.clone()),
        (
            "payload nesting",
            "server-effect",
            format!(
                "{{\"$type\":\"Notify\",\"channel\":\"c\",\"payload\":{}}}",
                dense(
                    "[",
                    |_| nest("0").replacen('[', "", 3).replacen(']', "", 3),
                    ",",
                    "]",
                    n - 43
                )
            ),
        ),
        (
            "stage payload nesting",
            "handler",
            format!(
                "{{\"$type\":\"Handler\",\"name\":\"h\",\"stages\":[{{\"$type\":\"Effect\",\"effect\":{{\"$type\":\"Notify\",\"channel\":\"c\",\"payload\":{}}}}}]}}",
                dense(
                    "[",
                    |_| nest("0").replacen('[', "", 6).replacen(']', "", 6),
                    ",",
                    "]",
                    n - 104
                )
            ),
        ),
        (
            "stages",
            "handler",
            dense(
                "{\"$type\":\"Handler\",\"name\":\"h\",\"stages\":[",
                |_| {
                    "{\"$type\":\"Compute\",\"action\":{\"$type\":\"Put\",\"key\":\"k\",\"value\":1}}".into()
                },
                ",",
                "]}",
                n,
            ),
        ),
    ]
}

#[test]
fn every_document_within_the_declared_limits_fits_the_arena() {
    let mut worst = (0usize, String::new());
    let mut check = |name: String, bytes: usize, peak: usize| {
        assert!(
            peak <= arena_bytes(bytes),
            "{name}: {peak} arena bytes for a {bytes}-byte document, past the bound {}",
            arena_bytes(bytes)
        );
        assert!(peak <= DEVICE_ARENA_BYTES, "{name} fits the device's arena");
        if peak > worst.0 {
            worst = (peak, name);
        }
    };
    for (name, document, text) in shapes() {
        assert!(
            text.len() <= DEVICE_DOCUMENT_BYTES,
            "{name}: {} bytes",
            text.len()
        );
        assert!(
            recognise(&text, Rendering::Sorted).is_ok(),
            "{name}: the shape lies within the declared limits and both profiles"
        );
        let peak = measure(|| device_read(document, &text));
        println!("shape {name}: {} bytes -> {peak} arena bytes", text.len());
        check(format!("shape {name}"), text.len(), peak);
    }
    let manifest = manifest();
    for v in selected(&manifest) {
        let text = read_fixture(str_field(&v, "file").unwrap());
        if text.len() > DEVICE_DOCUMENT_BYTES {
            continue;
        }
        let document = str_field(&v, "document").unwrap().to_string();
        let peak = measure(|| device_read(&document, &text));
        check(str_field(&v, "id").unwrap().to_string(), text.len(), peak);
    }
    println!(
        "arena: worst {} bytes ({}); the device's arena is {DEVICE_ARENA_BYTES} bytes \
         ({ARENA_BYTES_PER_DOCUMENT_BYTE} per document byte + {ARENA_BASE_BYTES})",
        worst.0, worst.1
    );
}

/// The bound is close enough to the need to fail: at one and a half values' worth per byte, the
/// densest shape no longer fits, so the assertion above reads the arena rather than a constant.
#[test]
fn the_bound_is_not_vacuous() {
    let (_, document, text) = shapes()
        .into_iter()
        .find(|(name, _, _)| *name == "payload nesting")
        .unwrap();
    let peak = measure(|| device_read(document, &text));
    let looser = ARENA_BASE_BYTES + 3 * size_of::<JVal>() / 2 * text.len();
    assert!(
        peak > looser,
        "{peak} arena bytes; a factor of 1.5 values per byte ({looser}) would not hold it"
    );
    assert!(peak <= arena_bytes(text.len()));
}
