# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The fault round beside the taxed payment (controller 2026-12-23): `enc_split`, `enc_multi` and `Sealer::seal_leg` keep a
local fault apart from a refusal, and ua-rs answers it `InternalFault`."""

OPENING = f"{PC}/ffi/src/opening.rs"
PQZL = f"{PC}/ffi/src/pqzl.rs"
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
]
