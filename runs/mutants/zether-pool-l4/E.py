# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Fix group E of the Codex review of 2026-12-22 (ua-rs `poolRecover`): own is the note index 0, not payment KEM version 0
# (row 11); no Debug prints a live nullifier (row 8).
_R = "clients/ua-rs/src/wallet/pool/recover.rs"
_V0 = "recover_version_0_is_received"
_DBG = "debug_leaves_the_live_nullifier_out"
_KEPT = sdk_test("--lib confidential::pool_notes::tests::a_kept_line_prints_no_nullifier", POOL)


def _ua(test):
    f = "zether,vectors,signers,fam-evm --test zether_pool_recover"
    return f"cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features {f} -- {test}"


TASKS["E"] = [
    ("version-0-shown-as-own", [(_R, "Ok(_) if start.note.k == 0 => LineRoot::Own,", "Ok(0) => LineRoot::Own,")], _ua(_V0), "version 0 is not own"),
    ("own-shown-as-received", [(_R, "Ok(_) if start.note.k == 0 => LineRoot::Own,", "")], _ua(_V0), "recover_version_0_is_received"),
    ("recovered-line-prints-its-nullifier", [(_R, "name_alone!(\n    RecoveredSpend,\n    RecoveredLine,\n", "impl core::fmt::Debug for RecoveredLine {\n    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {\n        f.debug_struct(\"RecoveredLine\").field(\"nullifier\", &self.nullifier).finish()\n    }\n}\nname_alone!(\n    RecoveredSpend,\n")], _ua(_DBG), _DBG),
    ("scanned-note-prints-its-nullifier", [("clients/ua-rs/src/wallet/pool/scan.rs", 'f.debug_struct("ScanNote").finish_non_exhaustive()', 'f.debug_struct("ScanNote").field("nullifier", &self.nullifier).finish()')], _ua(_DBG), _DBG),
    ("kept-line-prints-its-nullifier", [("clients/scaas-sdk/src/confidential/pool_notes.rs", "crate::text::name_only!(Line);\n", ""), ("clients/scaas-sdk/src/confidential/pool_notes.rs", "\nstruct Line {", "\n#[derive(Debug)]\nstruct Line {")], _KEPT, "a_kept_line_prints_no_nullifier"),
]
