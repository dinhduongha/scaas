# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 1: verdict_wire.json's generator, its closed case list and its reader (VWF-0003 to VWF-0005)."""

_W = f"{SVC}/src/wire.rs"
_L = f"{SVC}/src/lib.rs"
_EPOCH = "    pub proof: Bytes,\n    pub pqz_verifier_epoch: u32,\n}"
_ABORT = """        let m = meaning(route, body.to_string().as_bytes())
            .unwrap_or_else(|r| panic!("{name} does not decode: {r:?}"));
"""
_SKIP = """        let Ok(m) = meaning(route, body.to_string().as_bytes()) else {
            continue;
        };
"""


def _m(name, edits, test, expect=None):
    return (name, edits, svc("--lib", f"wire::{test}"), expect or test)


TASKS["1"] = [
    _m(
        "request-field-renamed-file-not-regenerated",
        [
            (_L, _EPOCH, _EPOCH.replace("    pub pqz", '    #[serde(rename = "epoch")]\n    pub pqz')),
            (_W, '        "pqzVerifierEpoch": 3})', '        "epoch": 3})'),
        ],
        "verdict_wire_file_is_the_generators",
        "regenerate it",
    ),
    _m(
        "op-drops-deny-unknown-fields",
        [(_L, "#[serde(deny_unknown_fields)]\npub struct Op {", "pub struct Op {")],
        "verdict_wire_file_is_the_generators",
        "unknown-field-in-op",
    ),
    _m(
        "row-removed-from-a-scratch-copy",
        [(_W, "    if v.len() != n || f", "    if f")],
        "section_counts_asserted",
        "a row removed",
    ),
    _m(
        "generator-skips-a-failed-case",
        [(_W, _ABORT, _SKIP), (_W, '"leg": "1", "amount": "250", "kind": 0', '"leg": "1", "kind": 0')],
        "cases_are_vwf_0003s",
    ),
]
