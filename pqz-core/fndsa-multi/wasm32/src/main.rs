// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The native side of run.sh: prints the grid.
fn main() {
    print!("{}", fndsa_multi_wasm32::grid());
}
