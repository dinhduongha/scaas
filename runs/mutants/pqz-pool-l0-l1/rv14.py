# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task rv14 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

SRC = "pqz-core/ffi/pool_selftest_src.rs"
T = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/ffi/Cargo.toml"
    " --release --offline -j2 --no-default-features --features pqzl-rust,set-n2304-kmax4096,prove,test-hooks"
    " --test ffi pool_selftest_paths_and_hex_refused"
)

# L0 review group 14 and Fable V-6: op 15 (op 13 before 2026-12-08)'s loader reads only its matrix's regular proof file, strict hex (Codex E-9)
MUTANTS = [
    (
        "rv14-any-proof-name",
        [(SRC, 'if pf != format!("proofs/RAGEQUIT-PUB-A0C0L0U0-{m}.bin.json") {', "if pf.is_empty() {")],
        T,
        "a path out of proofs/",
    ),
    ("rv14-symlink-followed", [(SRC, "if !meta.file_type().is_file() {", "if meta.file_type().is_dir() {")], T, "a symlink"),
    ("rv14-odd-hex", [(SRC, "if h.len() % 2 != 0 || !h.bytes()", "if !h.bytes()")], T, "odd hex"),
    ("rv14-plus-hex", [(SRC, " || !h.bytes().all(|c| c.is_ascii_hexdigit())", "")], T, "+f"),
]
