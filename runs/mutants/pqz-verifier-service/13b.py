# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 13b: the pool's sink key in a release build of pqz-ffi. A coefficient left uncentred is the same bytes (the export
reduces it), so its killer is the core's own unit test and the byte form has a mutant of its own."""

_SINK = f"{PC}/pqzh/ligero/src/pool/sink.rs"
_POOL = f"{PC}/ffi/src/pool.rs"
_KAT = "sink_key_equals_derive_json"


def _kat(name, file, old, new):
    return (name, [(file, old, new)], cargo(f"{PC}/ffi", f"--release --test pool_sink {_KAT}"), _KAT)


TASKS["13b"] = [
    _kat("sink-seed-without-the-set-name", _SINK, "[&head, chain_uid, &set, &len, &data]", "[&head, chain_uid, &len, &data]"),
    _kat("sink-seed-with-another-label", _SINK, 'b"SCAAS-PQZ-POOL-SINK-V1"', 'b"SCAAS-PQZ-POOL-SINK-V2"'),
    _kat("sink-key-coefficients-not-canonical", _POOL, "Fq::from_i64(*c).0.to_be_bytes()", "(*c as u64).to_be_bytes()"),
    (
        "sink-key-not-centred",
        [(_SINK, "centre(f.0)", "f.0 as i64")],
        cargo(f"{PC}/pqzh/ligero", "--release --lib sink_key_coefficients_are_centred"),
        "sink_key_coefficients_are_centred",
    ),
]
