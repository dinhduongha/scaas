// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Zether pool L3 plan's size probe (Task 1, ZAP-0077's stated cost; runs/2026-12-09-zether-pool-l3-baseline.txt):
//! one binary under feature `zether` that reaches the Zether facade and, once linked, the pool facade's calls, so the
//! release binary's size counts their code (an unused rlib function is dropped at link time).
//! `zether_pool_size <mnemonic>`. Not a tool. UNAUDITED.
use scaas_ua::wallet::Wallet;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let Some(words) = a.get(1) else {
        eprintln!("usage: zether_pool_size <mnemonic>");
        std::process::exit(2);
    };
    let w = Wallet::from_mnemonic(words, "").unwrap();
    let k = w.zether_key(0, 0, 7).unwrap();
    println!("zether ua: {:02x?}", k.ua());
    println!(
        "pool crate: {}",
        scaas_ua::facade::zether_pool::pool_crate_version()
    );
    // Task 2: a tree call over a leaf the input picks, so its code stays linked
    use scaas_ua::facade::zether_pool::tree::{note_tree, TreeState};
    let mut leaf = [0u8; 32];
    leaf[31] = words.len() as u8;
    let run = note_tree(&TreeState::empty(), &[&leaf[..]], None).unwrap();
    println!("tree root: {:02x?}", run.root);
}
