# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""core-l0 audit, fix batch 2: each mutant undoes one fix of a row in one place and must fail the row's red-first test
(runs/mutants_lib.py on scripts/mutant_guard.py: baseline first, every file restored byte for byte, a target differing from
HEAD refused). Groups run apart; each run's rows replace that group's rows in runs/2026-12-05-core-l0-afix2-mutants.txt:
python3 runs/2026-12-05-core-l0-afix2-mutants.py check | run <group> [name ...]"""

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib  # noqa: E402

NODE = "cd scaas-node && CARGO_INCREMENTAL=0 ../scripts/capped cargo test --lib -- "
VER = "cd scaas-pqz-verifier && CARGO_INCREMENTAL=0 ../scripts/capped cargo test --locked --test service -- "
VER_N2560 = (
    "cd scaas-pqz-verifier && CARGO_INCREMENTAL=0 ../scripts/capped cargo test --locked --no-default-features "
    "--features set-n2560-kmax16384 --test service -- "
)
SUB = "scaas-node/src/submit.rs"
VLIB = "scaas-pqz-verifier/src/lib.rs"

GROUPS = {
    "node": [
        (
            "cx B-1: the waiting orphan is not kept",
            [(SUB, "me.pqz_orphans.insert(j.job_id, why);", "let _ = why;")],
            NODE + "a_tracked_pqz_job_without_a_verdict_is_requeued_at_the_gap_fill",
        ),
        (
            "cx B-1: the gap-fill receipt ends a waiting orphan dead",
            [(SUB, "Some((id, false)) if wait.is_some() => {", "Some((id, false)) if false => {")],
            NODE + "a_tracked_pqz_job_without_a_verdict_is_requeued_at_the_gap_fill",
        ),
        (
            "cx B-2: intake ends the envelope at T",
            [(SUB, "if w.envelope_until < now() {", "if w.envelope_until <= now() {")],
            NODE + "the_envelope_deadline_is_inclusive",
        ),
        (
            "cx B-2: send ends the job at T",
            [(SUB, "if w.valid_until < now() {", "if w.valid_until <= now() {")],
            NODE + "the_envelope_deadline_is_inclusive",
        ),
        (
            "cx B-3: a verdict wait skips the nonce read",
            [
                (
                    "scaas-node/src/adapter.rs",
                    'if r.starts_with("PQZ_VERDICT_MISSING") || r.starts_with("PQZ_VERDICT_EXPIRED") =>',
                    "if false =>",
                )
            ],
            NODE + "hedera_checks_the_nonce_on_a_verdict_wait",
        ),
        (
            "Fable B-3: stores ignored",
            [("scaas-node/src/config.rs", "if v.stores.is_some() {", "if false {")],
            NODE + "pqz_verifier_section_reaches_every_chain",
        ),
        (
            "cx B-4: the probe signs any proofSystemId",
            [
                (
                    VLIB,
                    "let (psid, _) = self.proof_system(at, &t, &cfg).await?;",
                    "let psid = self.read(at, t.at, IPqzToken::proofSystemIdCall {}).await?;",
                )
            ],
            VER + "probe_checks_the_proof_system_id",
        ),
        (
            "Fable F-4: the self-test hash not compared",
            [(VLIB, "hex::encode(got) == selftest,", "true,")],
            VER + "start_runs_the_self_test",
        ),
        (
            "Fable F-4: the compiled-in expectation is another field",
            [(VLIB, '.and_then(|v| v["hash"].as_str().map(str::to_owned))', '.and_then(|v| v["kat_digest"].as_str().map(str::to_owned))')],
            VER + "start_runs_the_self_test",
        ),
        (
            "cx B-7: the test config keeps the default set's label",
            [
                (
                    "scaas-pqz-verifier/tests/common/world.rs",
                    'LazyLock::new(|| CONFIG_AT.replace("n2304-kmax4096", stmt::SET));',
                    "LazyLock::new(|| CONFIG_AT.to_string());",
                )
            ],
            VER_N2560 + "registry_generation_is_1_to_16",
        ),
    ],
}

ZP = "cd clients/zether-prover && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --features hazmat "
HEAP = ZP + "--test secret_heap"
CK = "cd clients/clientkeys && ../../scripts/capped node --test --test-reporter=tap "
ZJS = "clients/clientkeys/src/zether.js"
GWM = "clients/clientkeys/scripts/gen-wallets.mjs"
GWS = "clients/clientkeys/scripts/gen-wallets.sh"
HEAPHIT = "freed blocks holding the secret"

GROUPS["zether"] = [
    (
        "cx F-4: encrypt takes the identity key",
        [("clients/zether-prover/src/elgamal.rs", "    if y.is_zero() {\n        return Err(ZError::BadPoint(\"the identity key", "    if false {\n        return Err(ZError::BadPoint(\"the identity key")],
        ZP + "--test zether_proofs encrypt_refuses_the_identity_key",
        "encrypt_refuses_the_identity_key",
    ),
    (
        "F-3/D-12: secret_cat grows",
        [("clients/zether-prover/src/lib.rs", "Vec::with_capacity(parts.iter().map(|p| p.len()).sum())", "Vec::new()")],
        HEAP,
        HEAPHIT,
    ),
    (
        "F-3/D-12: schnorr::sign grows (the old code)",
        [("clients/zether-prover/src/schnorr.rs", "let secret = crate::secret_cat(&[&x[..], msg]);", "let mut secret = zeroize::Zeroizing::new(x.to_vec());\n    secret.extend_from_slice(msg);")],
        HEAP,
        "schnorr::sign\", 1",
    ),
    (
        "F-3/D-12: auditor_pop grows (the old code)",
        [("clients/zether-prover/src/schnorr.rs", "let secret = crate::secret_cat(&[&x[..], d]);", "let mut secret = zeroize::Zeroizing::new(x.to_vec());\n    secret.extend_from_slice(d);")],
        HEAP,
        "schnorr::auditor_pop\", 1",
    ),
    (
        "F-3/D-12: cp_open grows (the old code)",
        [("clients/zether-prover/src/schnorr.rs", "let secret = crate::secret_cat(&[&xs[..], &cp_prefix(e, amount, kind)]);", "let mut secret = zeroize::Zeroizing::new(xs.to_vec());\n    secret.extend_from_slice(&cp_prefix(e, amount, kind));")],
        HEAP,
        HEAPHIT,
    ),
    (
        "F-3/D-12: draw_salt grows (the old code)",
        [("clients/zether-prover/src/zether.rs", "let secret = crate::secret_cat(&[&xs[..], ctx]);", "let mut secret = Zeroizing::new(xs.to_vec());\n    secret.extend_from_slice(ctx);")],
        HEAP,
        "prove_transfer",
    ),
    (
        "F-3/D-12: witness_bytes grows",
        [("clients/zether-prover/src/zether.rs", "Vec::with_capacity(32 * ss.len() + statement.len())", "Vec::new()")],
        HEAP,
        HEAPHIT,
    ),
    (
        "F-3/D-12: the EIP-2333 seed copy grows (the old code)",
        [("clients/zether-prover/src/keys.rs", "let ikm0 = crate::secret_cat(&[ikm, &[0]]);", "let ikm0 = {\n        let mut v = zeroize::Zeroizing::new(ikm.to_vec());\n        v.push(0);\n        v\n    };")],
        HEAP,
        "keys::hkdf_mod_r\", 1",
    ),
    (
        "cx F-7: an unsafe Number is taken",
        [(ZJS, 'typeof v === "number" && Number.isSafeInteger(v)', 'typeof v === "number"')],
        CK + "test/zether.test.js",
        "accSeq a rounded Number is refused",
    ),
    (
        "cx F-7: an unreadable accSeq is not stale",
        [(ZJS, "return seq === null || (!!e && seq < BigInt(e.accSeq));", "return !!e && seq < BigInt(e.accSeq);")],
        CK + "test/zether.test.js",
        "accSeq a rounded Number is refused",
    ),
    (
        "cx F-7: above uint64 taken",
        [(ZJS, "return n >= 0n && n < 1n << 64n ? n : null;", "return n >= 0n ? n : null;")],
        CK + "test/zether.test.js",
        "accSeq a rounded Number is refused",
    ),
    (
        "cx D-11: the marker rewritten anywhere (the old code)",
        [
            (ZJS, 'const U64_QUOTED = /"accSeq":"\\\\u0000u64:(\\d+)"/g;', 'const U64_QUOTED = /"\\\\u0000u64:(\\d+)"/g;'),
            (ZJS, ".replace(U64_QUOTED, '\"accSeq\":$1');", '.replace(U64_QUOTED, "$1");'),
        ],
        CK + "test/zether.test.js",
        "marker touches accSeq only",
    ),
    (
        "Fable F-6: the fixed-nonce form exported again",
        [(ZJS, "export function schnorrVerify(", "export const schnorrSignVectorNonce = () => null;\nexport function schnorrVerify(")],
        CK + "test/zether.test.js",
        "schnorrSignVectorNonce",
    ),
]

GW = CK + "test/gen-wallets.test.js"
GROUPS["gen-wallets"] = [
    ("Fable D-6: node takes secrets from the environment", [(GWM, "if (env.SCAAS_PP !== undefined || env.SCAAS_ROOT !== undefined)", "if (false)")], GW, "never go through the environment"),
    ("Fable D-6: the shell hands the passphrase in the environment", [(GWS, 'SCAAS_OUT="$T/secondary" node "$D/gen-wallets.mjs" 3<', 'SCAAS_PP="$P1" SCAAS_OUT="$T/secondary" node "$D/gen-wallets.mjs" 3<')], GW, "never in its environment"),
    ("cx D-13: the passphrase trimmed (generate)", [(GWS, 'IFS= read -rs -p "Passphrase: " P1', 'read -rs -p "Passphrase: " P1'), (GWS, 'IFS= read -rs -p "Passphrase again: " P2', 'read -rs -p "Passphrase again: " P2')], GW, "fd 3 exactly"),
    ("cx D-13: the passphrase trimmed (recover)", [(GWS, 'IFS= read -rs -p "Passphrase (empty = quit): " P1', 'read -rs -p "Passphrase (empty = quit): " P1')], GW, "the mode in argv"),
    ("cx G-10: the shell passes an empty ROOT", [(GWS, '[ -n "$ROOT" ] || {', 'true || {')], GW, "an empty ROOT never reaches node"),
    ("cx G-10: node takes an empty ROOT", [(GWM, 'if (given.split(" ").length !== 24) {', 'if (given && given.split(" ").length !== 24) {')], GW, "an empty or bad ROOT"),
    ("cx G-9: words on stdout", [(GWM, 'const say = (s) => writeSync(tty, s + "\\n");', "const say = (s) => console.log(s);")], GW, "on stdout"),
    ("cx G-9: no terminal, still runs", [(GWM, 'tty = openSync("/dev/tty", "w");', "tty = 2;")], GW, "without a terminal"),
    ("cx D-15: the UA handles not wiped", [(GWM, "h.wipe(); // cx D-15", "// cx D-15")], GW, "every UA handle wiped"),
]

FORGE = "cd smartcontracts/evm && PATH=$HOME/.foundry/bin:$PATH ../../scripts/capped forge test "
GROUPS["contracts"] = [
    (
        "cx C-8: _getter copies the whole answer (the old code)",
        [
            (
                "smartcontracts/evm/src/ua/UARegistry.sol",
                """        assembly ("memory-safe") {
            mstore(0, sel)
            ok := staticcall(gas(), v, 0, 4, 0, 32)
            ok := and(ok, eq(returndatasize(), 32))
            w := mul(mload(0), ok)
        }""",
                """        bytes memory r;
        (ok, r) = v.staticcall(abi.encodeWithSelector(sel));
        ok = ok && r.length == 32;
        if (ok) w = uint256(bytes32(r));""",
            )
        ],
        FORGE + "--match-path test/ua/UARegistryPqzId.t.sol --match-test test_hugeReply_refusedByName",
        "test_hugeReply_refusedByName",
    ),
    (
        "cx C-8: _getter takes any reply length",
        [("smartcontracts/evm/src/ua/UARegistry.sol", "ok := and(ok, eq(returndatasize(), 32))", "ok := ok")],
        FORGE + "--match-path test/ua/UARegistryPqzId.t.sol",
        "FAIL",
    ),
    (
        "Fable C-4: the native leg checks value against amount",
        [("smartcontracts/evm/src/metatx/WrappedLib.sol", "received = _pull(L, _used(L, amount), from, value);", "received = _pull(L, L.token == address(0) ? amount : _used(L, amount), from, value);")],
        FORGE + "--match-path test/v2/NativeLeg.t.sol --match-test test_native_valueIsTheUsedMultiple",
        "test_native_valueIsTheUsedMultiple",
    ),
    (
        "cx C-9: the list forgets PqzSafety",
        [("smartcontracts/evm/script/pqz/lanes.sh", "pat='PqzSet\\.|PqzSafety\\.|kmax[0-9]|PQZ_SET'", "pat='PqzSet\\.|kmax[0-9]|PQZ_SET'")],
        "cd smartcontracts/evm && sh script/pqz/lanes.sh x list | grep -qx test/ua/UARegistryPq.t.sol",
    ),
]

MK = "pqz-core/params/sets/make.sh"
TGS = "python3 -I pqz-core/params/sets/test_gen_set.py "
GC = "sh pqz-core/gate-controls.sh"
PV = "pqz-core/ffi/src/bin/pqz-vectors.rs"
TL = "pqz-core/ffi/tests/common/toml_label.rs"
FFI = "cd pqz-core/ffi && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --release --features prove,hazmat "
GROUPS["tooling"] = [
    (
        "Fable A-4: the vendor/ tools unchecked (the old early return)",
        [(MK, "    src=${src:-vendor}\n", '    src=${src:-vendor}\n    [ -n "${PQZ_TOOLS:-}" ] || return 0\n')],
        TGS + "A-4",
        "BAD  A-4",
    ),
    (
        "cx A-5: a failing git status passes",
        [(MK, '! st=$(git -C "$(tool "$1")" status --porcelain 2>/dev/null); then', '! st=$(git -C "$(tool "$1")" status --porcelain 2>/dev/null || true); then')],
        TGS + "A-5",
        "BAD  A-5",
    ),
    (
        "cx A-6: no restore after a partial move",
        [(MK, 'if cp -p "$PREV"/* "$D/"; then', "if true; then")],
        TGS + "A-6",
        "BAD  A-6",
    ),
    (
        "cx A-7: an empty split_rows passes",
        [("pqz-core/ffi/vectors/replay_wasm.mjs", "if (!Array.isArray(NEG) || NEG.length === 0) {", "if (!Array.isArray(NEG)) {")],
        GC,
        "BAD  replay_wasm.mjs, split negatives: empty",
    ),
    (
        "cx A-7: no negative.json passes",
        [("pqz-core/ffi/vectors/replay_wasm.mjs", "if (!Array.isArray(NEG) || NEG.length === 0) {", "if (NEG && NEG.length === 0) {")],
        GC,
        "BAD  replay_wasm.mjs, split negatives: none",
    ),
    (
        "cx A-8: --check goes on without the directory",
        [(PV, "if check && !dir.is_dir() {", "if false {")],
        FFI + "--test vectors_cli",
        "check_never_creates_the_directory",
    ),
    (
        "cx A-9: `=` read by its spelling",
        [(TL, ".and_then(|r| r.strip_prefix('='))", '.and_then(|r| r.strip_prefix("= "))')],
        FFI + "--bin pqz-vectors toml_label",
        "toml_label_is_read_by_syntax",
    ),
    (
        "cx A-9: a table's key taken",
        [(TL, "if l.starts_with('[') {\n            break;", "if false {\n            break;")],
        FFI + "--bin pqz-vectors toml_label",
        "toml_label_is_read_by_syntax",
    ),
    (
        "cx A-10: the build line without the digest",
        [("pqz-core/ffi/wallet-wasm/strip-exports.mjs", '.update(w).digest("hex")', '.update("").digest("hex")')],
        GC,
        "BAD  strip-exports.mjs",
    ),
    (
        "cx B-5: the deploy margin uncapped (the old code)",
        [("pqz-core/nethermind/chain/e2e.py", "return None if est > limit else min(est + est // 10, limit)", "return est + est // 10")],
        "python3 -I pqz-core/nethermind/chain/e2e.py selftest",
        "FAIL  deploy_gas",
    ),
    (
        "cx F-9: root-level runs/ not exempt (the old list)",
        [("scripts/retired_ids_check.py", '    ("runs/*", "dated run records at the repository root', '    ("never/*", "dated run records at the repository root')],
        "python3 -I scripts/test_retired_ids_check.py",
        "runs/2026-01-01-gate-summary.txt",
    ),
]

WL = "clients/clientkeys/src/pqzopenWasm.js"
WT = (
    "cd clients/clientkeys && PQZ_WALLET_DIR=../../pqz-core/ffi/wallet-wasm/target/out PQZ_WALLET_SETS=n2304-kmax4096 "
    "node --test --test-name-pattern 'cx F-6' test/pqz-wallet-wasm.test.js"
)
GROUPS["remainder"] = [
    (
        "cx F-6: frameOf leaves the decoded fields (the openKemSeed)",
        [(WL, "    wipeDecoded(parts, raw); // cx F-6", "    // cx F-6")],
        WT,
        "decoded arrays left unwiped",
    ),
    (
        "cx F-6: publicKey leaves the decoded seed",
        [(WL, "      if (sd) wipeDecoded([sd], [seed32]); // cx F-6", "      // cx F-6")],
        WT,
        "decoded arrays left unwiped",
    ),
    (
        "cx F-6: the caller's own array wiped",
        [(WL, "parts.forEach((b, i) => b !== raw[i] && b.fill(0));", "parts.forEach((b) => b.fill(0));")],
        WT,
        "a caller's Uint8Array is not wiped",
    ),
    (
        "cx B-8: the service asks the token for a fixed kind (receiver)",
        [
            (
                VLIB,
                "kind: d.kind,\n                keyVersion: d.key_version,\n            }\n            .abi_encode(),\n            Plan::Tax",
                "kind: 1,\n                keyVersion: d.key_version,\n            }\n            .abi_encode(),\n            Plan::Tax",
            )
        ],
        VER + "disclosure",
        "left: 422",
    ),
]

PREFIX = "2026-12-05-core-l0"
OUT = Path(__file__).with_name(f"{PREFIX}-afix2-mutants.txt")


def merge(group):
    """The group's run file becomes its `## <group>` section of the one record (its header names the commit), any older
    section of that group replaced."""
    part = Path(__file__).with_name(f"{PREFIX}-afix2-{group}-mutants.txt")
    body = part.read_text()
    old = OUT.read_text() if OUT.exists() else "# core-l0 audit fix batch 2: mutants per group (name | outcome | test)\n"
    sections = re.split(r"(?m)^(?=## )", old)
    keep = [x for x in sections if not x.startswith(f"## {group}\n")]
    OUT.write_text("".join(keep).rstrip("\n") + f"\n\n## {group}\n{body}")
    part.unlink()


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "check"
    every = [m for g in GROUPS.values() for m in g]
    if mode == "check" and not sys.argv[2:]:
        bad = mutants_lib.check(every)
        print("\n".join(bad) or f"{len(every)} mutants load")
        sys.exit(1 if bad else 0)
    if mode == "run" and len(sys.argv) > 2 and sys.argv[2] in GROUPS:
        g = sys.argv[2]
        rc = mutants_lib.run(f"afix2-{g}", GROUPS[g], set(sys.argv[3:]) or None, PREFIX)
        merge(g)
        sys.exit(rc)
    print("modes: check | run <group> [name ...]; groups: " + ", ".join(GROUPS))
    sys.exit(2)
