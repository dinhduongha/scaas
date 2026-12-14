// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The entropy check of the Akita patch `0001-integer-min-entropy` (owner 2026-12-14) over one grid, natively and in
//! wasm32: `grid()` is the text of every row (`D pm1 pm2 bit_length ok@128`); `run.sh` compares the native text with
//! the wasm32 one under Node.
use akita_challenges::SparseChallengeConfig;

pub const DIMS: [usize; 6] = [64, 128, 256, 512, 1024, 2048];

fn ok128(d: usize, c: &SparseChallengeConfig) -> bool {
    match d {
        64 => c.validate_min_entropy::<64>(128).is_ok(),
        128 => c.validate_min_entropy::<128>(128).is_ok(),
        256 => c.validate_min_entropy::<256>(128).is_ok(),
        512 => c.validate_min_entropy::<512>(128).is_ok(),
        1024 => c.validate_min_entropy::<1024>(128).is_ok(),
        _ => c.validate_min_entropy::<2048>(128).is_ok(),
    }
}

/// One line per (D, pm1 in 0..64, pm2 in 0..24).
#[must_use]
pub fn grid() -> String {
    let mut s = String::new();
    for d in DIMS {
        for count_pm1 in 0..64 {
            for count_pm2 in 0..24 {
                let c = SparseChallengeConfig {
                    count_pm1,
                    count_pm2,
                };
                s += &format!(
                    "{d} {count_pm1} {count_pm2} {} {}\n",
                    c.support_bit_length(d),
                    u8::from(ok128(d, &c))
                );
            }
        }
    }
    s
}

static mut OUT: Vec<u8> = Vec::new();

/// wasm32 export: writes the grid, returns its length; `grid_ptr` gives its address.
#[no_mangle]
pub extern "C" fn grid_len() -> usize {
    // SAFETY: one thread (wasm32 under Node), called before grid_ptr
    unsafe {
        OUT = grid().into_bytes();
        (*core::ptr::addr_of!(OUT)).len()
    }
}

#[no_mangle]
pub extern "C" fn grid_ptr() -> *const u8 {
    // SAFETY: as grid_len
    unsafe { (*core::ptr::addr_of!(OUT)).as_ptr() }
}
