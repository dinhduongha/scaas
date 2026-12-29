# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The fault round beside the taxed payment (controller 2026-12-23): `enc_split`, `enc_multi` and `Sealer::seal_leg` keep a
local fault apart from a refusal, and ua-rs answers it `InternalFault`."""

OPENING = f"{PC}/ffi/src/opening.rs"
PQZL = f"{PC}/ffi/src/pqzl.rs"
RUST = f"{PC}/ffi/src/pqzl/rust.rs"
FACADE = "clients/ua-rs/src/facade/pqz.rs"
_FAULT = ffi("fault", "node_faults_are_status_4")


def uars(target, name):
    """One ua-rs test at the default set, with the raw commands."""
    return f"cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --offline -j2 --features vectors --test {target} {name}"


TASKS["F1"] = [
    (
        "split-own-fault-is-none",
        [(OPENING, "&[d_f], seed_enc)? else {", "&[d_f], seed_enc).ok().flatten() else {")],
        _FAULT,
        "enc_split: no worker",
    ),
    (
        "split-leg-fault-is-none",
        [(OPENING, "            return r.map(|_| None);\n", "            return Ok(None);\n")],
        _FAULT,
        "enc_split: block",
    ),
    (
        "multi-fault-is-none",
        [(PQZL, "        let Some(c) = c? else {", "        let Some(c) = c.ok().flatten() else {")],
        _FAULT,
        "enc_multi: no worker",
    ),
    (
        "seal-fault-is-refused",
        [(OPENING, "Err(NodeFault) => Err(SealError::NodeFault),", "Err(NodeFault) => Err(SealError::Refused),")],
        _FAULT,
        "seal_leg: no worker",
    ),
    (
        "seal-records-before-the-build",
        [
            (
                OPENING,
                "        let out = out?;\n        self.record(key, fp);\n",
                "        self.record(key, fp);\n        let out = out?;\n",
            ),
        ],
        _FAULT,
        "the seed stayed free",
    ),
    (
        "ua-rs-fault-is-argument",
        [
            (
                FACADE,
                "    r.map_err(|_| Error::InternalFault)?.ok_or(Error::Argument)\n",
                "    r.map_err(|_| Error::Argument)?.ok_or(Error::Argument)\n",
            )
        ],
        uars("pqz_fault", "a_fault_is_not_an_argument"),
        "block 0",
    ),
    (
        "keygen-fault-is-none",
        [
            (
                RUST,
                "Err(::pqzl::Error::Memory | ::pqzl::Error::Internal) => Err(NodeFault),\n        Err(_) => Ok(None),",
                "Err(_) => Ok(None),",
            )
        ],
        _FAULT,
        "try_keygen: Error::Memory",
    ),
    (
        "dec-fault-is-none",
        [
            (
                RUST,
                "    match with_ctx(|_| ::pqzl::dec_win(s, ct, win))? {",
                "    match with_ctx(|_| ::pqzl::dec_win(s, ct, win)).unwrap_or(Err(::pqzl::Error::Input)) {",
            )
        ],
        _FAULT,
        "one answer",
    ),
    (
        "ua-rs-keygen-fault-is-argument",
        [(FACADE, "Sk(answered(pqzl::try_keygen(seed))?)", "Sk(pqzl::keygen(seed).ok_or(Error::Argument)?)")],
        uars("pqz_fault", "a_fault_is_not_an_argument"),
        "one answer",
    ),
    *[
        (
            f"proven-{name}",
            [("clients/ua-rs/src/facade/pqz/proven.rs", old, new)],
            uars("facade_pqz_proof", "a_check_that_did_not_run_is_no_refusal"),
            text,
        )
        for name, old, new, text in [
            (
                "verify-fault-is-argument",
                "        Err(pqz_ffi::Error::NodeFault) => Err(Error::InternalFault),\n",
                "",
                "the credit by its P: call 0",
            ),
            (
                "proof-fault-is-refused",
                "    verdict(verified(\n        holder, o, rec, c, slot, window, keys, proof, blobs,\n    ))",
                "    Ok(verified(holder, o, rec, c, slot, window, keys, proof, blobs).ok())",
                "the credit by its P: call 0",
            ),
            (
                "reencryption-fault-is-refused",
                "return verdict(self.reencrypted(o, c, slot, &seed, blobs))\n",
                "return Ok(self.reencrypted(o, c, slot, &seed, blobs).ok())\n",
                "the migration: call 1",
            ),
            (
                "old-key-fault-is-no-key",
                "let Some(h) = verdict(h)? else {",
                "let Some(h) = h.ok() else {",
                "the migration: call 0",
            ),
        ]
    ],
]
