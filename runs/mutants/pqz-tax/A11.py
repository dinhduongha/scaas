# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A11: op 16 in pqz-ffi and pqz-offchain."""

FLIB = f"{PC}/ffi/src/lib.rs"
OFF = f"{PC}/ffi/offchain/src/lib.rs"


def offc(name):
    return (
        f"CARGO_INCREMENTAL=0 scripts/capped cargo test --manifest-path {PC}/ffi/offchain/Cargo.toml --release --offline"
        f" -j2 --no-default-features --features pqz-ffi/pqzl-rust,pqz-ffi/set-{SET} --test offchain {name}"
    )


_TAXED = "                pqz_stmt::tax::PQZL_TAX_ID,\n"
_SERVED = f"                PQZL_ID,\n{_TAXED}                pqz_stmt::aud2::PQZL_AUD2_ID,\n            ]"
TASKS["A11"] = [
    (
        "split-id-on-the-precompile-path",
        [(FLIB, _SERVED, _SERVED.replace(_TAXED, _TAXED + _TAXED.replace("TAX_ID", "TAX_SPLIT_ID")))],
        ffi("ffi", "tax_every_rejection"),
        "the honest input",
    ),
    (
        "tax-id-not-served",
        [(FLIB, _SERVED, _SERVED.replace(_TAXED, ""))],
        ffi("ffi", "tax_every_rejection"),
        "the honest input",
    ),
    (
        # the op byte opens the transcript, before the statement that names the id and the form
        "op-out-of-the-transcript",
        [
            (
                f"{PC}/pqzl/rust/src/rel.rs",
                '&[b"SCAAS-PQZ-TRANSCRIPT-V1", &[op],',
                '&[b"SCAAS-PQZ-TRANSCRIPT-V1", &[op.min(7)],',
            )
        ],
        "CARGO_INCREMENTAL=0 scripts/capped cargo test --manifest-path "
        f"{PC}/pqzl/rust/Cargo.toml -j2 --release --offline {FAST} --lib tax_transcript_digest_pinned",
        "tax_transcript_digest_pinned",
    ),
    (
        # the form's code seeds the commitment matrices: one form's setup is not another's (C, which keeps the code, differs)
        "form-code-out-of-the-setup",
        [
            (
                f"{PC}/pqzl/rust/src/rel.rs",
                '&[b"SCAAS-PQZ-ABDLOP-PP-V1", &[r.code]]',
                '&[b"SCAAS-PQZ-ABDLOP-PP-V1", &[r.code & 0xF0]]',
            )
        ],
        pl("tax_every_form_proves_and_verifies", feat=ORACLE),
        "C prove != Rust prove",
    ),
    (
        "max-proof-not-applied",
        [
            (
                f"{PC}/stmt/src/lib.rs",
                "            if proof.is_empty() || proof.len() > max {",
                "            if proof.is_empty() || (op != 16 && proof.len() > max) {",
            )
        ],
        ffi("ffi", "tax_every_rejection"),
        "MAX_PROOF + 1",
    ),
    (
        "split-id-not-served-offchain",
        [(OFF, "                    PQZL_TAX_SPLIT_ID,\n", "")],
        offc("taxed_payment_both_ids"),
        "honest",
    ),
]
