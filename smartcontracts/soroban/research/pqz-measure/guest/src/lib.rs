// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pqzl verifier (`Ctx::verify_fast`) with raw exports and a bump allocator that also tracks the live heap: `alloc`
//! a buffer, `verify` (fresh = 1: a new `Ctx`, the cold cost every chain call pays; 0: the previous `Ctx`'s caches),
//! `heap_peak` / `heap_total` / `heap_live` (bytes live at most / allocated in all / live now: after a verify, the
//! inputs and the `Ctx` caches).
#![no_std]
extern crate alloc;

use alloc::{boxed::Box, vec};
use core::alloc::{GlobalAlloc, Layout};
use core::arch::wasm32;

struct Bump;
static mut TOP: usize = 0;
static mut LIVE: usize = 0;
static mut PEAK: usize = 0;
static mut TOTAL: usize = 0;

unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if TOP == 0 {
            TOP = wasm32::memory_size(0) << 16;
        }
        let p = (TOP + l.align() - 1) & !(l.align() - 1);
        TOP = p + l.size();
        let have = wasm32::memory_size(0) << 16;
        if TOP > have && wasm32::memory_grow(0, (TOP - have).div_ceil(1 << 16)) == usize::MAX {
            return core::ptr::null_mut();
        }
        (LIVE, TOTAL) = (LIVE + l.size(), TOTAL + l.size());
        PEAK = PEAK.max(LIVE);
        p as *mut u8
    }
    unsafe fn dealloc(&self, _: *mut u8, l: Layout) {
        LIVE -= l.size();
    }
}

#[global_allocator]
static A: Bump = Bump;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    wasm32::unreachable()
}

static mut CTX: Option<Box<pqzl::Ctx>> = None;

#[no_mangle]
pub extern "C" fn alloc(n: u32) -> *mut u8 {
    Box::leak(vec![0u8; n as usize].into_boxed_slice()).as_mut_ptr()
}

/// 1 valid, 0 not
///
/// # Safety
/// `st` / `pf` point to `sn` / `pn` readable bytes (buffers from `alloc`).
#[no_mangle]
#[allow(static_mut_refs)]
pub unsafe extern "C" fn verify(
    op: u32,
    st: *const u8,
    sn: u32,
    pf: *const u8,
    pn: u32,
    fresh: u32,
) -> u32 {
    if fresh != 0 || CTX.is_none() {
        CTX = Some(Box::new(pqzl::Ctx::new()));
    }
    let (st, pf) = (
        core::slice::from_raw_parts(st, sn as usize),
        core::slice::from_raw_parts(pf, pn as usize),
    );
    CTX.as_mut().unwrap().verify_fast(op as u8, st, pf) as u32
}

#[no_mangle]
pub extern "C" fn heap_peak() -> u32 {
    unsafe { PEAK as u32 }
}

#[no_mangle]
pub extern "C" fn heap_total() -> u32 {
    unsafe { TOTAL as u32 }
}

#[no_mangle]
pub extern "C" fn heap_live() -> u32 {
    unsafe { LIVE as u32 }
}

/// heap_peak from now on counts from the current live heap
#[no_mangle]
pub extern "C" fn heap_reset() {
    unsafe { PEAK = LIVE }
}
