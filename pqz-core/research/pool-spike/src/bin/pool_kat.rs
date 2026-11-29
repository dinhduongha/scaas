// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `pool_kat write` writes the pool hash vectors; `pool_kat check` fails unless the file is what this build writes.
fn main() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(pool_spike::kat::path());
    let want = pool_spike::kat::json();
    match std::env::args().nth(1).as_deref() {
        Some("write") => std::fs::write(&path, want).expect("write"),
        Some("check") => {
            let have = std::fs::read_to_string(&path).expect("read");
            assert!(
                have == want,
                "{} differs from this build's vectors",
                path.display()
            );
            println!("check: vectors byte-identical");
        }
        _ => panic!("usage: pool_kat write|check"),
    }
}
