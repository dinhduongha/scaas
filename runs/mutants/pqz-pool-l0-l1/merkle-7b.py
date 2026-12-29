# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 7b mutants (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-7b):
the Falcon export in pqz-ffi (src/fndsa.rs) against tests/fndsa.rs, and four checks of the vendored falcon-rs 0.3.1
against the wire rows of smartcontracts/vectors/fndsa/verify.json. The falcon-rs mutants (fndsa-precompile spec FP-17)
never touch vendor/: each edits the three MUT_ lines of fndsa_vendor_mutant.sh (tracked, so scripts/mutant_guard.py
restores it), which copies falcon-rs into a private temporary directory, checks the copy against scripts/vendor.sh's
pins, applies the change there, builds pqz-ffi against the copy and checks the canonical vendor/ tree afterwards.
runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory."""

FN = "pqz-core/ffi/src/fndsa.rs"
VM = "runs/mutants/pqz-pool-l0-l1/fndsa_vendor_mutant.sh"
FEAT = "--no-default-features --features pqzl-rust,set-n2304-kmax4096,prove,test-hooks"
# R-ffi --test fndsa, one test
TF = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/ffi/Cargo.toml"
    f" --release --offline -j2 {FEAT} --test fndsa"
)
# the same test on a private copy of falcon-rs (FP-17)
TV = f"CAPPED_MEM=3G ${{CAPPED:-scripts/capped}} sh {VM} {FEAT} --test fndsa wire_rows_through_export"


def vendored(name, file, old, new, row):
    """a falcon-rs 0.3.1 mutant, applied by fndsa_vendor_mutant.sh to its private copy"""
    return (
        name,
        [
            (VM, "MUT_FILE=''\n", f"MUT_FILE='{file}'\n"),
            (VM, "MUT_OLD=''\n", f"MUT_OLD='{old}'\n"),
            (VM, "MUT_NEW=''\n", f"MUT_NEW='{new}'\n"),
        ],
        TV,
        row,
    )


MUTANTS = [
    # falcon-rs: the norm bound strict (EIP-8052's text)
    vendored(
        "fn-norm-strict",
        "src/common.rs",
        "    s <= L2BOUND[logn as usize]",
        "    s < L2BOUND[logn as usize]",
        "fndsa512-norm-eq",
    ),
    # falcon-rs: the decoder's |v| <= 2047 check removed
    vendored("fn-dec-2047", "src/codec.rs", "if m > 2047 {", "if false && m > 2047 {", "fndsa512-dec-2048"),
    # falcon-rs: the decoder's "-0" check removed
    vendored(
        "fn-dec-minus-zero",
        "src/codec.rs",
        "if s != 0 && m == 0 {",
        "if false && s != 0 && m == 0 {",
        "fndsa512-dec-minus-zero",
    ),
    # falcon-rs: h's `< q` check removed
    vendored("fn-pk-coeff-q", "src/codec.rs", "if w >= 12289 {", "if false && w >= 12289 {", "fndsa512-pk-coeff-q"),
    # the export: the header checks dropped
    (
        "fn-skip-header",
        [
            (
                FN,
                "    if u32::from(pk[0]) != logn || u32::from(sig[0]) != 0x30 + logn {",
                "    if false && (u32::from(pk[0]) != logn || u32::from(sig[0]) != 0x30 + logn) {",
            )
        ],
        TF + " refusal_before_library_makes_no_call",
        "test refusal_before_library_makes_no_call ... FAILED",
    ),
    # the export: the length check dropped (a short frame reaches the split; the unwind is the fault status)
    (
        "fn-skip-length",
        [(FN, "    if input.len() < pkl + sigl {", "    if false && input.len() < pkl + sigl {")],
        TF + " refusal_before_library_makes_no_call",
        "test refusal_before_library_makes_no_call ... FAILED",
    ),
    # the export: FALCON_ERR_SIZE as the word 0
    (
        "fn-code-as-verdict",
        [
            (
                FN,
                "        r3::FALCON_ERR_FORMAT | r3::FALCON_ERR_BADSIG => PQZ_FNDSA_VERDICT_0,",
                "        r3::FALCON_ERR_FORMAT | r3::FALCON_ERR_BADSIG | r3::FALCON_ERR_SIZE => PQZ_FNDSA_VERDICT_0,",
            )
        ],
        TF + " return_class_mapping",
        "code -2",
    ),
    # the export: the two degrees' lengths exchanged
    (
        "fn-length-table-swapped",
        [
            (FN, "        9 => Some((897, 666)),", "        10 => Some((897, 666)),"),
            (FN, "        10 => Some((1793, 1280)),", "        9 => Some((1793, 1280)),"),
        ],
        TF + " wire_rows_through_export",
        "wire rows whose word differs",
    ),
]
