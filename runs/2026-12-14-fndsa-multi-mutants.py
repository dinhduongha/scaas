# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""fndsa512-multi L0/L1 (plan 2026-12-13-fndsa-multi-l01): each task's mutants must fail their named test
(runs/mutants_lib.py on scripts/mutant_guard.py). A mutant of a vendored file edits the installed tree
(vendor/<name>/, as scripts/vendor.sh applied our patch files); the restore puts it back byte for byte.
  FNDSA_MULTI_TASK=<task> python3 runs/2026-12-14-fndsa-multi-mutants.py check | run"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

AKITA_CFG = "vendor/akita-e023b6a/crates/akita-challenges/src/config.rs"
ENTROPY = "scripts/capped bash -c 'cd pqz-core/fndsa-multi && cargo test --locked --release --test entropy_check'"

REGEN = "vendor/aerie-49b6c21/crates/aerie-pcs-config/tests/schedule_catalog_regen.rs"
AUDIT = (
    "scripts/capped bash -c 'cd vendor/aerie-49b6c21 && PYTHONDONTWRITEBYTECODE=1 "
    "CARGO_TARGET_DIR=$PWD/../../pqz-core/fndsa-multi/target/upstream-suite "
    "cargo test --locked --profile ci -p aerie-pcs-config --test schedule_catalog_regen'"
)

PRE = "vendor/aerie-49b6c21/crates/aerie-falcon-native/src/preprocess.rs"
BINDING = "vendor/aerie-49b6c21/crates/aerie-falcon/src/protocol/public_records_binding.rs"
WIRE = "vendor/aerie-49b6c21/crates/aerie-falcon/src/protocol/wire.rs"
ROUND3 = "scripts/capped bash -c 'cd pqz-core/fndsa-multi && cargo test --locked --release --test round3_framing'"

LIB = "vendor/aerie-49b6c21/crates/aerie-falcon/src/lib.rs"


def upstream(pkg, target, test):
    """one upstream test, exact name, in the upstream suite's profile and target dir"""
    return (
        "scripts/capped bash -c 'cd vendor/aerie-49b6c21 && PYTHONDONTWRITEBYTECODE=1 "
        "CARGO_TARGET_DIR=$PWD/../../pqz-core/fndsa-multi/target/upstream-suite "
        f"cargo test --locked --profile ci -p {pkg}{' --features internals' if pkg == 'aerie-prover' else ''} "
        f"{target} -- --exact {test}'"
    )


ROOT_V1 = [(LIB, 'pub const PROTOCOL_DOMAIN: &[u8] = b"aerie/falcon/r3";', 'pub const PROTOCOL_DOMAIN: &[u8] = b"aerie/falcon/v1";')]
MAGIC_V1P = [(WIRE, 'const MAGIC_PCS: &[u8; 16] = b"aerie/falcon/r3p";', 'const MAGIC_PCS: &[u8; 16] = b"aerie/falcon/v1p";')]

FLIB = "pqz-core/fndsa-multi/src/lib.rs"
FALCON3 = "vendor/falcon-rs-0.3.1/src/falcon.rs"
SOURCE = "vendor/aerie-49b6c21/crates/aerie-falcon-native/src/source.rs"
TRANSPORT = "vendor/aerie-49b6c21/crates/aerie-falcon/src/protocol/transport.rs"


def crate(target, test):
    """one test of pqz-core/fndsa-multi, exact name"""
    return (
        "scripts/capped bash -c 'cd pqz-core/fndsa-multi && CARGO_BUILD_JOBS=2 "
        f"cargo test --locked --release {target} -- --exact {test}'"
    )


VERIFY = "--test verify"
HEADER_DROPPED = [(SOURCE, "        if encoded.as_ref()[0] != P::PUBLIC_KEY_HEADER {", "        if false {")]

PROVE = "pqz-core/fndsa-multi/src/prove.rs"
PROVE_TEST = "--features test-hooks --test prove"
FN_DSA_FRAMING = (
    "{ let mut h = falcon::round3::shake::InnerShake256Context::new(); "
    "let mut k = falcon::round3::shake::InnerShake256Context::new(); let mut hpk = [0_u8; 64]; "
    "r3::shake256_init(&mut k); r3::shake256_inject(&mut k, key); r3::shake256_flip(&mut k); "
    "r3::shake256_extract(&mut k, &mut hpk); "
    "r3::falcon_verify_start(&mut h, signature) == 0 && { r3::shake256_inject(&mut h, &hpk); "
    "r3::shake256_inject(&mut h, &[0, 0]); r3::shake256_inject(&mut h, message); "
    "r3::falcon_verify_finish(signature, r3::FALCON_SIG_PADDED, key, &mut h, tmp) == 0 } }"
)

GEN = "pqz-core/fndsa-multi/src/bin/fndsa-multi-vectors.rs"


def regen(test):
    """the generator (mutated) writes into a temp dir beside unpatched.json; the crate's reader reads it there"""
    return (
        "scripts/capped bash -c 'cd pqz-core/fndsa-multi && T=$(mktemp -d) && trap \"rm -rf $T\" EXIT && "
        "mkdir -p $T/fndsa-multi && cp ../../smartcontracts/vectors/fndsa-multi/unpatched.json $T/fndsa-multi/ && "
        "CARGO_BUILD_JOBS=2 cargo run --locked --release -q --features prove --bin fndsa-multi-vectors -- --dir $T && "
        f"FNDSA_MULTI_VECTORS_DIR=$T CARGO_BUILD_JOBS=2 cargo test --locked --release --features prove --test vectors -- --exact {test}'"
    )


NEG_SELF_CHECK = (GEN, '        assert_eq!(verify(input), Err(*refusal), "{id}");\n', "")
PROVE_SELF_CHECK = (
    GEN,
    "            Some(index) => {\n"
    "                assert_eq!(\n"
    "                    got,\n"
    "                    Err(ProveRefusal::BadSignature { index: *index }),\n"
    "                    \"{id}\"\n"
    "                );\n"
    "                assert!(\n"
    "                    !round3_accepts(&keys[*index], message, &signatures[*index]),\n"
    "                    \"{id}: round-3 accepts\"\n"
    "                );\n"
    "            }\n",
    "            Some(_) => {\n                let _ = (round3_accepts, ProveRefusal::Fault);\n            }\n",
)


def neg_removed(id_, old, new="{}"):
    """negative `id_`'s change removed (its edit made a no-op), with the generator's own check of that refusal"""
    return (
        f"{id_}: the change removed (the row is its control)",
        [(GEN, old, new), NEG_SELF_CHECK],
        regen("negatives_give_their_named_refusal"),
        "negatives_give_their_named_refusal ... FAILED",
    )


# the cap's negative (Task 18 moved it from count 513 to 1,025 with the cap)
NEG_COUNT_1025 = neg_removed(
    "neg-count-1025", "        v[1..3].copy_from_slice(&1_025u16.to_be_bytes())\n", "        let _ = v;\n"
)

VECTORS = "smartcontracts/vectors/fndsa-multi/vectors.json"
# k = 10 of the corpus regenerated beside k3 .. k9 of FNDSA_MULTI_CORPUS_BASE, then the corpus test by name
CORPUS_K10 = (
    "scripts/capped bash -c 'cd pqz-core/fndsa-multi && : ${FNDSA_MULTI_CORPUS_BASE:?the corpus k3 .. k9} && "
    "T=$(mktemp -d) && trap \"rm -rf $T\" EXIT && for k in 3 4 5 6 7 8 9; do ln -s $FNDSA_MULTI_CORPUS_BASE/k$k $T/k$k; done && "
    "CARGO_BUILD_JOBS=2 cargo run --locked --release -q --features prove --bin fndsa-multi-vectors -- --corpus $T --k 10 && "
    "FNDSA_MULTI_CORPUS=$T CARGO_BUILD_JOBS=2 cargo test --locked --release --test corpus -- --ignored --exact "
    "the_corpus_holds_valid_independent_inputs_and_a_long_one'"
)
# a whole default corpus (k = 3 to 10) generated, then the corpus test by name (~40 min)
CORPUS_ALL = (
    "scripts/capped bash -c 'cd pqz-core/fndsa-multi && T=$(mktemp -d) && trap \"rm -rf $T\" EXIT && "
    "CARGO_BUILD_JOBS=2 cargo run --locked --release -q --features prove --bin fndsa-multi-vectors -- --corpus $T && "
    "FNDSA_MULTI_CORPUS=$T CARGO_BUILD_JOBS=2 cargo test --locked --release --test corpus -- --ignored --exact "
    "the_corpus_holds_valid_independent_inputs_and_a_long_one'"
)
MAX_BODY_TEST = "scripts/capped bash -c 'cd pqz-core/fndsa-multi && CARGO_BUILD_JOBS=2 cargo test --locked --release --test max_body'"
MAX_BODY_RS = "pqz-core/fndsa-multi/tests/max_body.rs"


def prove_removed(id_, old, new):
    return (
        f"{id_}: the change removed (the row is its control)",
        [(GEN, old, new), PROVE_SELF_CHECK],
        regen("prover_side_rows_give_proves_verdict"),
        "prover_side_rows_give_proves_verdict ... FAILED",
    )

FMANIFEST = "pqz-core/fndsa-multi/Cargo.toml"
WASM_LIB = "pqz-core/fndsa-multi/wasm32/src/lib.rs"
WASM_JS = "pqz-core/fndsa-multi/wasm32/vectors.mjs"
BACKENDS_WASM32 = "scripts/capped pqz-core/fndsa-multi/backends.sh wasm32"
FUZZ_LIB = "pqz-core/fuzz/src/lib.rs"
FUZZ_SEEDS = "pqz-core/fuzz/seeds.py"
FUZZ_RUN = "pqz-core/fuzz/run.sh"
CI_CHANGES = ".github/ci_changes.py"
FFI_LIB = "pqz-core/ffi/src/lib.rs"
FFI_TOML = "pqz-core/ffi/Cargo.toml"
FFI_MULTI = "pqz-core/ffi/src/multi.rs"
NETH = "pqz-core/nethermind/Nethermind.Pqz/"
MULTI_CS = NETH + "FnDsaMultiPrecompile.cs"
SCHED_CS = NETH + "PqzChainSpecEngineParameters.cs"
PLUGIN_CS = NETH + "PqzPlugin.cs"
CAL_MULTI = "pqz-core/nethermind/Calibrate/FnDsaMulti.cs"
ADD_SCHED = "pqz-core/nethermind/chain/add-schedule.py"
INSTALLED = "pqz-core/nethermind/chain/engine-pqz.json"
PATCH_CS = "pqz-core/nethermind/chain/patch-chainspec.py"
COPY_GENESIS = "pqz-core/nethermind/chain/copy-genesis.py"
COPYGEN = "smartcontracts/evm/script/onchain/copygen.py"


def plugin_test(name):
    """one test of the plugin's suite (run-tests.sh, the pinned SDK image; its filtered log under pqz-core/nethermind/runs/ is not committed);
    under a session (scripts/capped pqz-core/nethermind/test-session.sh run ...: one container, one slot) its `test`"""
    if os.environ.get("PQZ_TEST_SESSION"):
        return f"PQZ_TEST_FILTER=Name={name} pqz-core/nethermind/test-session.sh test"
    return f"PQZ_TEST_FILTER=Name={name} scripts/capped pqz-core/nethermind/run-tests.sh"
LOCK_CHECK = "scripts/aerie_lock_check.py"
# Task 23
SPEC_TESTS = "pqz-core/nethermind/Nethermind.Pqz.Test/SpecTests.cs"
EIGHT = "pqz-core/nethermind/runs/2026-12-16-calib-fndsa-multi-23b-max-of-passes-1-3-engine-pqz.json"
MAX_ROW = '            rows[r["k"]] = max(rows.get(r["k"], 0), r["gas"])\n'
SCHED_CHECK = "python3 -I pqz-core/nethermind/chain/add-schedule.py --check"
# the install path again (Task 17 Step 2), on a mktemp -d directory: the eight-row file appended as a later schedule (equal
# rows: no rise); a placeholder row is refused by the calibration file's read, before any rule
INSTALL_AGAIN = (
    "bash -c 'T=$(mktemp -d) && trap \"rm -rf $T\" EXIT && cd pqz-core/nethermind && python3 -I chain/patch-chainspec.py "
    "chain/scaas-testnet/genesis.json chain/engine-pqz.json 0 $T/p0.json --testnet-reset >/dev/null && "
    f"python3 -I chain/add-schedule.py $T/p0.json {EIGHT.removeprefix('pqz-core/nethermind/')} "
    "$(($(date +%s) + 86400)) $T/new.json --fndsa-multi'"
)


def ffi_test(name, test="fndsa_multi"):
    """one test of pqz-ffi's tests/<test>.rs"""
    return (
        "scripts/capped bash -c 'cd pqz-core/ffi && CARGO_BUILD_JOBS=2 cargo test --locked --release --offline "
        f"--features fndsa-multi,test-hooks --test {test} -- --exact {name}'"
    )
# the fuzz targets built apart (build/fuzz-mutant, git-ignored), then 10 s of fndsa_multi; its log there too
FUZZ_MUTANT = (
    "scripts/capped bash -c 'export PQZ_BUILD_TAG=mutant CARGO_BUILD_JOBS=2 && pqz-core/fuzz/build.sh >/dev/null && "
    "pqz-core/fuzz/run.sh fndsa_multi 10 ../../build/fuzz-mutant/log'"
)

def forge_test(test, path="test/ua/UAMemberKeys.t.sol"):
    """one forge test of smartcontracts/evm, exact name (forge on PATH)"""
    return f"cd smartcontracts/evm && ../../scripts/capped forge test --match-path {path} --match-test '^{test}\\b'"


def plugin_local(name):
    """one test of the plugin's suite with the host's dotnet (no image: a test that needs no ML-DSA, the host's OpenSSL
    lacking it), then the build server stopped (it keeps the capped slot's lock); on CI the image's (plugin_test)"""
    if os.environ.get("GITHUB_ACTIONS"):
        return plugin_test(name)
    return (
        "cd pqz-core/nethermind && ../../scripts/capped dotnet test Nethermind.Pqz.Test/Nethermind.Pqz.Test.csproj -c Release "
        f"-m:2 -p:UseSharedCompilation=false -p:PqzSet=n2304-kmax4096 --filter Name={name}; rc=$?; "
        "dotnet build-server shutdown >/dev/null 2>&1; exit $rc"
    )


MUT_LIB = "runs/mutants_lib.py"
MUT_GUARD = "scripts/mutant_guard.py"
MUT_WF = ".github/workflows/mutants.yml"
SESSION = "pqz-core/nethermind/test-session.sh"
MUT_TESTS = "python3 -I runs/test_mutants_lib.py"
MUT_TESTS_FILE = "runs/test_mutants_lib.py"
RUNNER_SELF = "runs/2026-12-14-fndsa-multi-mutants.py"
# review A-1: the ignored test of a valid proof at count 1,024 through the export, over the k10 inputs of a corpus
# (FNDSA_MULTI_CORPUS at run time, e.g. the calibration corpus fndsa-multi-vectors --corpus wrote)
A1_TEST = (
    "scripts/capped bash -c 'cd pqz-core/ffi && : ${FNDSA_MULTI_CORPUS:?a corpus holding k10} && CARGO_BUILD_JOBS=2 "
    "cargo test --locked --release --offline --features fndsa-multi,test-hooks --test fndsa_multi -- --ignored --exact "
    "a_valid_proof_at_1024_through_the_export_is_01'"
)
PASS1 = "pqz-core/nethermind/runs/2026-12-16-calib-fndsa-multi-23b-pass1-fndsa-multi-engine-pqz.json"
MK_LIB = "smartcontracts/evm/src/ua/UAMemberKeysLib.sol"
MK_TEST = "smartcontracts/evm/test/ua/UAMemberKeys.t.sol"
MK_GAS = "smartcontracts/evm/test/ua/UAMemberKeysGas.t.sol"
ABSENT = "test_absentPage_codeAtAddressZero_holdsNoEntry"
BATCH = "test_batch_marksOfAnEarlierCallOfTheTransaction"

TASKS = {
    # Task 2 / owner ruling 2026-12-14: the integer min-entropy check (Akita patch 0001)
    "t2": [
        (
            "comparison flipped: refuse when the bit length exceeds the floor",
            [(AKITA_CFG, "if self.support_bit_length(D) <= u64::from(required_bits) {",
              "if self.support_bit_length(D) > u64::from(required_bits) {")],
            ENTROPY,
            "test result: FAILED",
        ),
        (
            "comparison off by one: `<` for `<=`",
            [(AKITA_CFG, "if self.support_bit_length(D) <= u64::from(required_bits) {",
              "if self.support_bit_length(D) < u64::from(required_bits) {")],
            ENTROPY,
            "test result: FAILED",
        ),
        (
            "term C(w, count_pm1) dropped",
            [(AKITA_CFG, "        mul_binom(&mut n, w, self.count_pm1);\n", "")],
            ENTROPY,
            "test result: FAILED",
        ),
        (
            "term C(D, w) dropped",
            [(AKITA_CFG, "        mul_binom(&mut n, d, w);\n", "")],
            ENTROPY,
            "test result: FAILED",
        ),
        (
            "term 2^w dropped",
            [(AKITA_CFG, "u64::from(64 - top.leading_zeros()) + w as u64", "u64::from(64 - top.leading_zeros())")],
            ENTROPY,
            "test result: FAILED",
        ),
        (
            "w > D no longer refused",
            [(AKITA_CFG, "        if w > d || self.count_pm1 > w {\n            return 0;",
              "        if self.count_pm1 > w {\n            return 0;")],
            ENTROPY,
            "test result: FAILED",
        ),
    ],
    # Task 3 / owner ruling 2026-12-14: the catalog audit's pin check of the vendored Akita (Aerie patch 0003)
    "t3": [
        (
            "pin check dropped: the vendored path accepted without scripts/vendor.sh pin",
            [(REGEN, '    let out = std::process::Command::new("sh")',
              '    return Ok(VENDORED_AKITA_COMMIT.to_owned());\n    #[allow(unreachable_code)]\n'
              '    let out = std::process::Command::new("sh")')],
            AUDIT,
            "vendored_akita_is_accepted_only_at_its_pin ... FAILED",
        ),
        (
            "commit comparison dropped: any commit in the pin row accepted",
            [(REGEN, "    if !stdout.lines().any(|line| line.starts_with(&ok)) {", "    if false {")],
            AUDIT,
            "vendored_akita_is_accepted_only_at_its_pin ... FAILED",
        ),
        (
            "a git source taken as the vendored path",
            [(REGEN, "        if matches.next().is_some() || package.source.is_some() {",
              "        if matches.next().is_some() {")],
            AUDIT,
            "vendored_akita_is_accepted_only_at_its_pin ... FAILED",
        ),
        (
            "workspace path not checked",
            [(REGEN, "        if !manifest.lines().any(|line| line.starts_with(&entry)) {", "        if false {")],
            AUDIT,
            "vendored_akita_is_accepted_only_at_its_pin ... FAILED",
        ),
        (
            "vendor.sh pin ignores the vendor dir (checks vendor/ instead)",
            [("scripts/vendor.sh", '    if [ $# = 2 ]; then V=$(cd "$2" && pwd) || die "NO_VENDOR_DIR: $2"; fi\n', "")],
            AUDIT,
            "vendored_akita_is_accepted_only_at_its_pin ... FAILED",
        ),
        (
            "vendor.sh pin exits 0 on a mismatch",
            [("scripts/vendor.sh", '    check_one "$dir" "$tree" "$kind" "$ver" "$sha"\n    exit 0',
              '    check_one "$dir" "$tree" "$kind" "$ver" "$sha" || true\n    exit 0')],
            AUDIT,
            "vendored_akita_is_accepted_only_at_its_pin ... FAILED",
        ),
    ],
    # Task 4 (CTR-PQZ-0046): the round-3 framing at the three sites, the record digest, the identifiers (Aerie 0004)
    "t4": [
        (
            "hpk restored at the streamed site",
            [(PRE, "                inputs.salts.get(record).as_slice(),\n                inputs.messages[record].as_ref(),",
              "                inputs.salts.get(record).as_slice(),\n                inputs.hpks[record].as_bytes().as_slice(),\n"
              "                &[0, 0],\n                inputs.messages[record].as_ref(),")],
            ROUND3,
            "streamed site, record 0: not the round-3 target",
        ),
        (
            "hpk restored at the batched site",
            [(PRE, "        [salts[lane], messages[lane]]", "        [salts[lane], hpks[lane], &[0_u8, 0_u8], messages[lane]]")],
            ROUND3,
            "batched site, record 0: not the round-3 target",
        ),
        (
            "hpk restored at the scalar site",
            [(PRE, "    hasher.update(salt);\n    hasher.update(message);",
              "    hasher.update(salt);\n    hasher.update(hpk.as_bytes());\n    hasher.update(&[0]);\n    hasher.update(&[0]);\n"
              "    hasher.update(message);")],
            ROUND3,
            "scalar site, record 0: not the round-3 target",
        ),
        (
            "the salt dropped (scalar site)",
            [(PRE, "    hasher.update(salt);\n    hasher.update(message);", "    let _ = salt;\n    hasher.update(message);")],
            ROUND3,
            "scalar site, record 0: not the round-3 target",
        ),
        (
            "the message dropped (streamed site)",
            [(PRE, "                inputs.salts.get(record).as_slice(),\n                inputs.messages[record].as_ref(),",
              "                inputs.salts.get(record).as_slice(),")],
            ROUND3,
            "streamed site, record 0: not the round-3 target",
        ),
        (
            "hpk removed from the record digest",
            [(BINDING, "            let hpk = self.hashed_keys[record].as_bytes();", "            let hpk = &[0_u8; 64];")],
            ROUND3,
            "record_digest_is_upstreams ... FAILED",
        ),
        (
            "the per-record magic left as upstream's",
            [(WIRE, 'const MAGIC_PCS: &[u8; 16] = b"aerie/falcon/r3p";', 'const MAGIC_PCS: &[u8; 16] = b"aerie/falcon/v1p";')],
            ROUND3,
            "transcript_root_and_frame_magic_are_round3 ... FAILED",
        ),
    ],
    # Task 5 / owner ruling 2026-12-14 (a): each upstream test whose identifier the fixture patch (Aerie 0005) moved to
    # round-3 still fails on a wrong identifier: the transcript root or the per-record magic put back to upstream's
    "t5": [
        (
            "transcript root back to v1: the stability test",
            ROOT_V1,
            upstream("aerie-falcon", "--lib", "tests::wire_version_1_is_stable"),
            "tests::wire_version_1_is_stable ... FAILED",
        ),
        (
            "transcript root back to v1: the golden PCS sessions",
            ROOT_V1,
            upstream("aerie-prover", "--lib",
                     "protocol::transcript::tests::complete_registry_prover_and_verifier_match_golden_pcs_sessions"),
            "complete_registry_prover_and_verifier_match_golden_pcs_sessions ... FAILED",
        ),
        (
            "transcript root back to v1: the pinned proof bytes",
            ROOT_V1,
            upstream("aerie-prover", "--lib", "protocol::transport::tests::proof_bytes_are_pinned"),
            "protocol::transport::tests::proof_bytes_are_pinned ... FAILED",
        ),
        (
            "transcript root back to v1: the wire golden vectors",
            ROOT_V1,
            upstream("aerie-prover", "--test protocol_roundtrips", "wire::native_v1_wire_golden_vectors"),
            "wire::native_v1_wire_golden_vectors ... FAILED",
        ),
        (
            "per-record magic back to v1p: the committed seeds round-trip",
            MAGIC_V1P,
            upstream("aerie-falcon", "--lib", "protocol::wire::tests::committed_fuzz_seeds_roundtrip_in_their_salt_mode"),
            "committed_fuzz_seeds_roundtrip_in_their_salt_mode ... FAILED",
        ),
        (
            "per-record magic back to v1p: the seeds' commitments",
            MAGIC_V1P,
            upstream("aerie-falcon", "--lib", "protocol::wire::tests::commitment_wire_bytes_are_canonical"),
            "commitment_wire_bytes_are_canonical ... FAILED",
        ),
        (
            "per-record magic back to v1p: the header kinds",
            MAGIC_V1P,
            upstream("aerie-falcon", "--lib", "protocol::wire::tests::malformed_and_mismatched_headers_have_precise_kinds"),
            "malformed_and_mismatched_headers_have_precise_kinds ... FAILED",
        ),
        (
            "per-record magic back to v1p: the setup check before the body",
            MAGIC_V1P,
            upstream("aerie-falcon", "--lib",
                     "protocol::transport::tests::verifier_rejects_setup_record_mismatch_before_body_decode"),
            "verifier_rejects_setup_record_mismatch_before_body_decode ... FAILED",
        ),
        (
            "FN-DSA framing back at the scalar site: the framing test",
            [(PRE, "    hasher.update(salt);\n    hasher.update(message);",
              "    hasher.update(salt);\n    hasher.update(hpk.as_bytes());\n    hasher.update(&[0]);\n    hasher.update(&[0]);\n"
              "    hasher.update(message);")],
            upstream("aerie-falcon-native", "--lib", "preprocess::tests::fixed_mode_framing_absorbs_salt_and_message_only"),
            "fixed_mode_framing_absorbs_salt_and_message_only ... FAILED",
        ),
    ],
    # Task 6 (CTR-PQZ-0047, 0051, 0052): verify, the length bounds, the named refusals; the controller call 2026-12-14:
    # the key header's degree byte against the expected parameter set
    "t6": [
        (
            "the count comparison skipped (Aerie RecordCount)",
            [(TRANSPORT, "    if public_keys.len() != records {", "    if false {")],
            # CI run 49784225822: since Task 15 A-1 (0cb294556) check_frame refuses records != count before Aerie's
            # verify runs, so no fndsa-multi test reaches this check; Aerie's own test of it does
            upstream("aerie-falcon", "--lib",
                     "protocol::transport::tests::verifier_rejects_setup_record_mismatch_before_body_decode"),
            "verifier_rejects_setup_record_mismatch_before_body_decode ... FAILED",
        ),
        (
            "the common-salt frame accepted",
            # review RR1-2: check_frame (Task 13) replaced the magic test; the salt mode's match is the refusal now
            [(FLIB, "        Ok((SaltMode::PerRecord, records)) if records == count => Ok(()),", "        Ok((_, records)) if records == count => Ok(()),")],
            crate(VERIFY, "the_common_salt_frame_is_bad_frame"),
            "the_common_salt_frame_is_bad_frame ... FAILED",
        ),
        (
            "a key coefficient bound <= q",
            [(SOURCE, "        if residue >= FALCON_Q as u16 {", "        if residue > FALCON_Q as u16 {")],
            crate(VERIFY, "bad_keys_name_their_record"),
            "bad_keys_name_their_record ... FAILED",
        ),
        (
            "the message applied to all records but the last",
            [(FLIB, "        .map(|key| AggregationRecord::new(key, message.to_vec()))",
              "        .enumerate()\n        .map(|(i, key)| AggregationRecord::new(key, if i + 1 == count { vec![0; 32] } "
              "else { message.to_vec() }))")],
            crate(VERIFY, "control_verifies"),
            "control_verifies ... FAILED",
        ),
        (
            "the keys sliced one byte off",
            [(FLIB, "split_at(KEY_BYTES * count);", "split_at(KEY_BYTES * count - 1);")],
            crate(VERIFY, "control_verifies"),
            "control_verifies ... FAILED",
        ),
        (
            "a refusal turned into valid",
            [(FLIB, "    verify_aggregate(&setup, &statement, proof).map_err(|e| match e {",
              "    verify_aggregate(&setup, &statement, proof).or(Ok::<(), AggregationError>(())).map_err(|e| match e {")],
            crate(VERIFY, "a_changed_statement_or_salt_is_rejected"),
            "a_changed_statement_or_salt_is_rejected ... FAILED",
        ),
        (
            "the trailing-byte check skipped (Aerie read_pcs_section)",
            [(WIRE, "        core::cmp::Ordering::Greater => {\n            return Err(AggregationError::MalformedProof(\n"
                    "                MalformedProof::TrailingBytes,\n            ))\n        }",
              "        core::cmp::Ordering::Greater => {}")],
            crate(VERIFY, "frames_other_than_the_round3_per_record_frame_are_bad_frame"),
            "frames_other_than_the_round3_per_record_frame_are_bad_frame ... FAILED",
        ),
        (
            "the wrapper kept per k",
            [(FLIB, "FalconVerifierSetup::from_derived_setup(count, base.akita().setup().clone())",
              "FalconVerifierSetup::from_derived_setup(base.records(), base.akita().setup().clone())")],
            crate("--test sequence_1_8_1", "verdicts_do_not_depend_on_earlier_calls"),
            "verdicts_do_not_depend_on_earlier_calls ... FAILED",
        ),
        (
            "the upper length bound taken as the proof's bound without the keys",
            [(FLIB, "    if !(lo(count)..=hi(count)).contains(&input.len()) {",
              "    if !(lo(count)..=hi(count) + KEY_BYTES * count).contains(&input.len()) {")],
            crate(VERIFY, "length_bounds_are_the_specs"),
            "length_bounds_are_the_specs ... FAILED",
        ),
        (
            "the key header's degree check dropped: the other parameter set's key",
            HEADER_DROPPED,
            crate("--lib", "tests::a_key_of_the_other_parameter_set_is_refused"),
            "tests::a_key_of_the_other_parameter_set_is_refused ... FAILED",
        ),
        (
            "the key header's degree check dropped: a 0x0a header in the input",
            HEADER_DROPPED,
            crate(VERIFY, "bad_keys_name_their_record"),
            "bad_keys_name_their_record ... FAILED",
        ),
    ],
    # Task 7 (CTR-PQZ-0050): prove's pre-check as FnDsa.sol, its message length, its self-verify through verify
    "t7": [
        (
            "the pre-check skipped",
            [(PROVE, "        if !falcon_verify(key, message, signature, &mut tmp) {", "        if false {")],
            crate(PROVE_TEST, "a_signature_valid_only_under_fn_dsa_framing_is_refused_by_index"),
            "a_signature_valid_only_under_fn_dsa_framing_is_refused_by_index ... FAILED",
        ),
        (
            "the pre-check on FN-DSA framing",
            [(PROVE, "r3::falcon_verify(signature, r3::FALCON_SIG_PADDED, key, message, tmp) == 0", FN_DSA_FRAMING)],
            crate(PROVE_TEST, "valid_signatures_are_proved_and_the_proof_verifies"),
            "valid_signatures_are_proved_and_the_proof_verifies ... FAILED",
        ),
        (
            "the self-verify skipped (a fault injected into the proof bytes by the test hook)",
            [(PROVE, "    verify(&input).map_err(|_| ProveRefusal::Fault)?;", "    let _ = verify(&input);")],
            crate(PROVE_TEST, "a_proof_that_does_not_verify_is_never_returned"),
            "a_proof_that_does_not_verify_is_never_returned ... FAILED",
        ),
        (
            "the message length check skipped",
            [(PROVE, "    if message.len() != MESSAGE_BYTES {\n        return Err(ProveRefusal::MessageLength);\n    }\n", "")],
            crate(PROVE_TEST, "the_message_is_32_bytes"),
            "the_message_is_32_bytes ... FAILED",
        ),
    ],
    # Task 8 (CTR-PQZ-0054): each negative's change removed from the generator (the reader must fail), one expected
    # word flipped, one corpus input's proof changed by a bit
    "t8": [
        neg_removed("neg-message-bit", "        &|v| v[3] ^= 1,\n", "        &|_| {},\n"),
        neg_removed("neg-salt-bit", "        &|v| v[salt(0)] ^= 1,\n", "        &|_| {},\n"),
        neg_removed("neg-key-replaced", "        &|v| v[at(3)..at(4)].copy_from_slice(&pool[SPARE].pk),\n", "        &|_| {},\n"),
        neg_removed("neg-records-swapped",
                    "            v[at(1)..at(2)].copy_from_slice(&k6);\n            v[at(6)..at(7)].copy_from_slice(&k1);\n"
                    "            let (s1, s6) = (v[salt(1)..salt(2)].to_vec(), v[salt(6)..salt(7)].to_vec());\n"
                    "            v[salt(1)..salt(2)].copy_from_slice(&s6);\n            v[salt(6)..salt(7)].copy_from_slice(&s1);\n",
                    "            let _ = (k1, k6);\n"),
        neg_removed("neg-count-less",
                    "            v[1..3].copy_from_slice(&7u16.to_be_bytes());\n            v.drain(at(7)..at(8));\n",
                    "            let _ = v;\n"),
        neg_removed("neg-key-coefficient-q",
                    "            v[at(5) + 1] = 0xc0;\n            v[at(5) + 2] = (v[at(5) + 2] & 0x03) | (1 << 2);\n",
                    "            let _ = v;\n"),
        neg_removed("neg-key-header-0a", "        &|v| v[at(3)] = 0x0a,\n", "        &|_| {},\n"),
        neg_removed("neg-magic-v1p", '        &|v| v[proof_at..proof_at + 16].copy_from_slice(b"aerie/falcon/v1p"),\n',
                    "        &|_| {},\n"),
        neg_removed("neg-common-salt", "        v.extend_from_slice(&common);\n", "        v.extend_from_slice(&k.proof);\n"),
        neg_removed("neg-degree-10", "        &|v| v[proof_at + 18] = 10,\n", "        &|_| {},\n"),
        neg_removed("neg-trailing-byte", "        &|v| v.push(0),\n", "        &|_| {},\n"),
        neg_removed("neg-body-cut", "        v.pop();\n", ""),
        neg_removed("neg-count-0", "        v[1..3].copy_from_slice(&0u16.to_be_bytes())\n", "        let _ = v;\n"),
        NEG_COUNT_1025,
        neg_removed("neg-unpatched-pin", "            v.extend_from_slice(unpatched);\n        },\n    );\n    edit(\n",
                    "            v.extend_from_slice(&k.proof);\n        },\n    );\n    edit(\n"),
        neg_removed("neg-unpatched-pin-our-magic",
                    "            v.truncate(proof_at);\n            v.extend_from_slice(unpatched);\n"
                    '            v[proof_at..proof_at + 16].copy_from_slice(b"aerie/falcon/r3p");\n',
                    "            let _ = v;\n"),
        prove_removed("prove-fn-dsa-framing", '("prove-fn-dsa-framing", fn_dsa),', '("prove-fn-dsa-framing", signatures[BAD].clone()),'),
        prove_removed("prove-minus-zero", "    minus_zero[zero].0 = true;\n", "    let _ = zero;\n"),
        prove_removed("prove-coefficient-2048", "    large[0] = (false, 2048);\n", ""),
        prove_removed("prove-nonzero-tail", "    *tail.last_mut().unwrap() |= 1;\n", ""),
        (
            "one expected word flipped (the known answers' 1 written as 0)",
            [(GEN, '\\"input\\":\\"{}\\",\\"expect\\":1}}{sep}"', '\\"input\\":\\"{}\\",\\"expect\\":0}}{sep}"')],
            regen("known_answers_are_their_fields_and_verify"),
            "known_answers_are_their_fields_and_verify ... FAILED",
        ),
        (
            "one corpus input's proof changed by a bit",
            [(GEN, '            fs::write(dir.join(format!("{i:02}.bin")), v).unwrap();',
              '            let mut v = v.clone();\n            if i == 0 { let last = v.len() - 1; v[last] ^= 1; }\n'
              '            fs::write(dir.join(format!("{i:02}.bin")), v).unwrap();')],
            "scripts/capped bash -c 'cd pqz-core/fndsa-multi && T=$(mktemp -d) && trap \"rm -rf $T\" EXIT && "
            "CARGO_BUILD_JOBS=2 cargo run --locked --release -q --features prove --bin fndsa-multi-vectors -- --corpus $T && "
            "FNDSA_MULTI_CORPUS=$T CARGO_BUILD_JOBS=2 cargo test --locked --release --test corpus -- --ignored --exact "
            "the_corpus_holds_valid_independent_inputs_and_a_long_one'",
            "the_corpus_holds_valid_independent_inputs_and_a_long_one ... FAILED",
        ),
    ],
    # Task 9 (CTR-PQZ-0050, 0051): the back-end override reaches Aerie; the wasm32 report compares with the row; the
    # kat-8 input the wasm32 prover made is what the native side verifies
    "t9": [
        (
            "backend-override not forwarded to aerie-simd (the request ignored)",
            [(FMANIFEST, '  "aerie-simd/backend-override",\n', "")],
            "scripts/capped bash -c 'cd pqz-core/fndsa-multi && CARGO_BUILD_JOBS=2 AERIE_SIMD_BACKEND=scalar "
            "cargo test --locked --release --features test-hooks,backend-override --test vectors -- --exact "
            "the_requested_back_end_runs'",
            "the_requested_back_end_runs ... FAILED",
        ),
        (
            "the wasm32 report's comparison with the row inverted",
            [(WASM_LIB, "        s += &format!(\"{} {have:?} {}\\n\", id(row), verdict(have == want));\n",
              "        s += &format!(\"{} {have:?} {}\\n\", id(row), verdict(have != want));\n")],
            BACKENDS_WASM32,
            "native report: ",
        ),
        (
            "the kat-8 input written with its proof's last byte flipped",
            [(WASM_JS, "Buffer.concat([prefix, Buffer.from(m.kat8_proof())])",
              "Buffer.concat([prefix, Buffer.from(m.kat8_proof()).map((b, i, a) => (i === a.length - 1 ? b ^ 1 : b))])")],
            BACKENDS_WASM32,
            "does not verify natively",
        ),
    ],
    # Task 10 (CTR-PQZ-0055): the fuzz target's oracle, its seeds and length bound; the pqz job's change detection
    "t10": [
        (
            "the fuzz oracle's honest-input match inverted (a kat input counted as edited)",
            [(FUZZ_LIB, "        .any(|h| h == inp);\n", "        .any(|h| h != inp);\n")],
            FUZZ_MUTANT,
            "pqz-fuzz FINDING (fndsa_multi)",
        ),
        (
            "the fuzz seeds' honest file written without its first kat input",
            [(FUZZ_SEEDS, "        for b in kat:\n", "        for b in kat[1:]:\n")],
            "bash -c 'T=$(mktemp -d) && trap \"rm -rf $T\" EXIT && python3 -I pqz-core/fuzz/seeds.py $T'",
            "seeds.py check: seeds/fndsa_multi/",
        ),
        (
            "the fuzz target's -max_len below the longest kat input",
            [(FUZZ_RUN, "fndsa_multi) ML=1032250 ;;", "fndsa_multi) ML=65536 ;;")],  # review RR1-2: Task 19's limit
            FUZZ_MUTANT,
            "longer than -max_len=65536",
        ),
        (
            "the pqz job not started by a change to the crate, its vectors or the lock check",
            [(CI_CHANGES, '        "pqz-core/fndsa-multi/",\n        "smartcontracts/vectors/fndsa-multi/",\n'
              '        "scripts/aerie_lock_check.py",\n', "")],
            "python3 -I .github/ci_changes.py",
            "AssertionError",
        ),
    ],
    # Task 11 (CTR-PQZ-0051): the pqz-ffi export's statuses, its limit and the feature off by default; the lock and
    # source check of a workspace whose Aerie is behind a feature
    "t11": [
        (
            "a caught panic mapped to status 0 with …01",
            [(FFI_LIB, "        Err(_) => (INVALID, PQZ_FFI_INTERNAL),\n", "        Err(_) => (VALID, PQZ_FFI_OK),\n")],
            ffi_test("a_caught_panic_is_status_3_and_a_fault_status_4"),
            "a_caught_panic_is_status_3_and_a_fault_status_4 ... FAILED",
        ),
        (
            "the limit check `>` made `>=`",
            [(FFI_LIB, "    if len > multi::MAX_INPUT {\n", "    if len >= multi::MAX_INPUT {\n")],
            ffi_test("over_the_limit_is_status_1_with_the_word_zeroed"),
            "over_the_limit_is_status_1_with_the_word_zeroed ... FAILED",
        ),
        (
            "the feature fndsa-multi made default",
            [(FFI_TOML, 'default = ["pqzl-rust", "set-n2304-kmax4096"]\n',
              'default = ["pqzl-rust", "set-n2304-kmax4096", "fndsa-multi"]\n')],
            ffi_test("default_and_wallet_builds_carry_no_verifier"),
            "default_and_wallet_builds_carry_no_verifier ... FAILED",
        ),
        (
            "the source check without --all-features (pqz-ffi's Aerie unseen)",
            [(LOCK_CHECK, ', "--all-features"],\n', "],\n")],
            "pqz-core/fndsa-multi/backends.sh locks",
            "FAIL: python3 -I ../../scripts/aerie_lock_check.py sources ../ffi",
        ),
    ],
    # Task 12 (CTR-PQZ-0052): OP_SELFTEST runs both vectors; a forced failure is not kept
    "t12": [
        (
            "the self-test's invalid vector not run (its verdict taken as false)",
            [(FFI_MULTI, "        let invalid = verdict(&flipped)?;\n", "        let invalid = false;\n")],
            ffi_test("selftest_digest_once_per_process_and_the_n8_answer_after_it", "fndsa_multi_selftest"),
            "selftest_digest_once_per_process_and_the_n8_answer_after_it ... FAILED",
        ),
        (
            "the self-test cache keeping a value after a forced failure",
            [(FFI_MULTI, "    let w = std::panic::catch_unwind(run).unwrap_or(Err(Refusal::Fault))?;\n"
              "    Ok(*CACHE.get_or_init(|| w))\n",
              "    let w = std::panic::catch_unwind(run).unwrap_or(Err(Refusal::Fault));\n"
              "    Ok(*CACHE.get_or_init(|| w.unwrap_or(INVALID)))\n")],
            ffi_test("selftest_digest_once_per_process_and_the_n8_answer_after_it", "fndsa_multi_selftest"),
            "selftest_digest_once_per_process_and_the_n8_answer_after_it ... FAILED",
        ),
    ],
    # Task 13 (CTR-PQZ-0052, 0053): the plugin precompile's price, misses, limit, strict keys and start-up compare
    "t13": [
        (
            "the miss reaching the library",
            [(MULTI_CS, "        if (!IsSelftest(input) && Row(input, s) is null) return new byte[32];\n", "")],
            plugin_test("FnDsaMulti_length_bounds_and_the_limit"),
            "  Failed FnDsaMulti_length_bounds_and_the_limit",
        ),
        (
            "k computed from the proof instead of count",
            [(MULTI_CS, "        return s.FnDsaMultiGas(K(count));\n",
              "        return s.FnDsaMultiGas(K((int)Math.Clamp((input.Length - Prefix - 897L * count - FrameMin) / 40, 1, MaxCount)));\n")],
            plugin_test("FnDsaMulti_gas_reads_op_count_and_length_only"),
            "  Failed FnDsaMulti_gas_reads_op_count_and_length_only",
        ),
        (
            "a missing row accepted",
            [(SCHED_CS, '            if (FnDsaMulti.Count != n) throw new ArgumentException($"engine.Pqz schedule {Timestamp}: '
              'fndsaMulti holds {FnDsaMulti.Count} rows, not the {n} of k 3 .. 10");\n', "")],  # review RR1-2: k 3 .. 10
            plugin_test("FnDsaMulti_schedule_parsed_strictly"),
            "  Failed FnDsaMulti_schedule_parsed_strictly",
        ),
        (
            "the start-up compare skipped",
            [(PLUGIN_CS, "        string multiSt = FnDsaMultiPrecompile.CheckSelftest(multi ?? PqzNative.FnDsaMultiCall);\n",
              "        string multiSt = FnDsaMultiPrecompile.SelftestDigest;\n")],
            plugin_test("FnDsaMulti_startup_refuses_a_wrong_selftest_word"),
            "  Failed FnDsaMulti_startup_refuses_a_wrong_selftest_word",
        ),
        (
            "a bad key priced as a miss (the plugin reads each key's header)",
            [(MULTI_CS, "        return s.FnDsaMultiGas(K(count));\n",
              "        for (int i = 0; i < count; i++) if (input[Prefix + 897 * i] != 0x09) return null;\n"
              "        return s.FnDsaMultiGas(K(count));\n")],
            plugin_test("FnDsaMulti_vectors_and_negatives_through_plugin"),
            "  Failed FnDsaMulti_vectors_and_negatives_through_plugin",
        ),
        (
            "the upper length bound without the keys",
            [(MULTI_CS, "    public static long Hi(int count) => PqzNative.FnDsaMultiMaxInput - (long)PerRecord * (MaxCount - count);\n",
              "    public static long Hi(int count) => PqzNative.FnDsaMultiMaxInput - 40L * (MaxCount - count);\n")],
            plugin_test("FnDsaMulti_length_bounds_and_the_limit"),
            "  Failed FnDsaMulti_length_bounds_and_the_limit",
        ),
        (
            "the miss rule applied before the limit",
            [(MULTI_CS, '        if (input.Length > PqzNative.FnDsaMultiMaxInput) return Result<byte[]>.Fail("FNDSA_MULTI: input over FNDSA_MULTI_MAX_INPUT");\n'
              "        if (!IsSelftest(input) && Row(input, s) is null) return new byte[32];\n",
              "        if (!IsSelftest(input) && Row(input, s) is null) return new byte[32];\n"
              '        if (input.Length > PqzNative.FnDsaMultiMaxInput) return Result<byte[]>.Fail("FNDSA_MULTI: input over FNDSA_MULTI_MAX_INPUT");\n')],
            plugin_test("FnDsaMulti_length_bounds_and_the_limit"),
            "  Failed FnDsaMulti_length_bounds_and_the_limit",
        ),
    ],
    # Task 14: Calibrate's FNDSA_MULTI corpus check and output, add-schedule.py --fndsa-multi
    "t14": [
        (
            "a corpus with 32 inputs at a k accepted",
            [(CAL_MULTI, "            if (x.Count < PerK) throw", "            if (x.Count < PerK - 1) throw")],
            plugin_test("FnDsaMulti_corpus_refused_unless_33_inputs_at_each_k"),
            "  Failed FnDsaMulti_corpus_refused_unless_33_inputs_at_each_k",
        ),
        (
            "an input of another count accepted at a k",
            [(CAL_MULTI, " || (i[1] << 8 | i[2]) != 1 << k) is { } bad)", ") is { } bad)")],
            plugin_test("FnDsaMulti_corpus_refused_unless_33_inputs_at_each_k"),
            "  Failed FnDsaMulti_corpus_refused_unless_33_inputs_at_each_k",
        ),
        (
            "the self-test price the largest row",
            [(CAL_MULTI, '        ["fndsaMultiSelftestGas"] = gas.Values.Min(),', '        ["fndsaMultiSelftestGas"] = gas.Values.Max(),')],
            plugin_test("FnDsaMulti_output_is_the_schedule_form"),
            "  Failed FnDsaMulti_output_is_the_schedule_form",
        ),
        (
            "add-schedule.py accepting a calibration output without a row",
            [(ADD_SCHED, "        or len(m) != len(MULTI_K)\n", ""),  # Task 15 item 8's length check, too (R1-1: in multi_refusal)
             (ADD_SCHED, "!= list(MULTI_K)", "!= list(MULTI_K)[: len(m)]")],
            "python3 -I pqz-core/nethermind/chain/add-schedule.py --check",
            "AssertionError: --fndsa-multi a missing row",
        ),
        (
            "add-schedule.py --fndsa-multi alone importing PQZ rows",
            [(ADD_SCHED, 'if "--ops" in flags or not multi else []', "if True else []")],
            "python3 -I pqz-core/nethermind/chain/add-schedule.py --check",
            "KeyError: 'pqz'",
        ),
    ],
    # Task 15, the review's code fixes (scratchpad CODE-FIXES items 1 to 9; one commit per item)
    "t15-fixes": [
        # item 1 (B-1, CTR-PQZ-0052, 0053): keep and no rise for fndsaMulti, in the plugin and in the tool
        (
            "CheckKeys: the keep check skipped for fndsaMulti",
            [(SCHED_CS, "                if (now[k].Price is not { } price)\n",
              "                if (now[k].Price is null && was[k].Key == \"fndsaMulti\") continue;\n"
              "                if (now[k].Price is not { } price)\n")],
            plugin_test("FnDsaMulti_dropped_refused"),
            "  Failed FnDsaMulti_dropped_refused",
        ),
        (
            "CheckKeys: the no-rise check skipped for fndsaMulti",
            [(SCHED_CS, "                if (price > old)\n", "                if (price > old && was[k].Key != \"fndsaMulti\")\n")],
            plugin_test("FnDsaMulti_raised_refused"),
            "  Failed FnDsaMulti_raised_refused",
        ),
        (
            "CheckKeys: the no-rise check compares the self-test price only (the rows dropped)",
            [(SCHED_CS, "FnDsaMulti is null ? null : (long?)FnDsaMultiGas(k))", "(long?)null)")],
            plugin_test("FnDsaMulti_raised_refused"),
            "  Failed FnDsaMulti_raised_refused",
        ),
        (
            "schedule_rules: the keep check skipped for fndsaMulti",
            [(ADD_SCHED, "            if new is None:\n", "            if new is None and key == \"fndsaMulti\":\n"
              "                continue\n            if new is None:\n")],
            "python3 -I pqz-core/nethermind/chain/add-schedule.py --check",
            "AssertionError: ('fndsaMulti dropped', None)",
        ),
        (
            "schedule_rules: the no-rise check skipped for fndsaMulti",
            [(ADD_SCHED, "            if new > old:\n", "            if new > old and key != \"fndsaMulti\":\n")],
            "python3 -I pqz-core/nethermind/chain/add-schedule.py --check",
            "AssertionError: ('row 3 raised', None)",
        ),
        (
            "schedule_rules: the no-rise check compares the self-test price only (the rows dropped)",
            [(ADD_SCHED, ', f"fndsaMulti[k={k}]", rows.get(k))', ', f"fndsaMulti[k={k}]", None)')],
            "python3 -I pqz-core/nethermind/chain/add-schedule.py --check",
            "AssertionError: ('row 3 raised', None)",
        ),
        # item 7 (B-2, CTR-PQZ-0053): a t_k over the row limit stops Calibrate --fndsa-multi
        (
            "the row limit comparison made unreachable (the stop skipped)",
            [(CAL_MULTI, "kv.Value > RowLimitMs", "kv.Value > double.MaxValue")],
            plugin_test("FnDsaMulti_t_k_over_the_row_limit_stops_the_run"),
            "  Failed FnDsaMulti_t_k_over_the_row_limit_stops_the_run",
        ),
        # item 8 (B-3, CTR-PQZ-0053): add-schedule.py checks the rows' shape before it reads them
        (
            "add-schedule.py: the type check on k dropped",
            [(ADD_SCHED, ' or type(r["k"]) is not int', "")],
            "python3 -I pqz-core/nethermind/chain/add-schedule.py --check",
            "AssertionError: --fndsa-multi k 3.0",
        ),
        # item 2 (E-1 / D-C4, CTR-PQZ-0051): every count builds its shapes; a zero body is never Fault
        (
            "setup_for: the wrapper built for count + 1 at count 300",
            [(FLIB, "FalconVerifierSetup::from_derived_setup(count, base.akita().setup().clone())",
              "FalconVerifierSetup::from_derived_setup(if count == 300 { 301 } else { count }, base.akita().setup().clone())")],
            crate("--test shapes", "every_count_builds_its_shapes_and_a_zero_body_is_a_named_refusal"),
            "count 300, a zero body of 1 B: Err(Fault)",
        ),
        # item 3 (A-1, CTR-PQZ-0052): the frame header checked before the verifier setup
        (
            "the header check moved back after setup_for",
            [(FLIB, "    check_frame(proof, count)?;\n", ""),
             (FLIB, "    let setup = setup_for(count)?;\n", "    let setup = setup_for(count)?;\n    check_frame(proof, count)?;\n")],
            crate("--features test-hooks --test frame_first", "a_bad_frame_header_is_refused_before_the_setup_is_built"),
            "the setup of 2^3 built",
        ),
        # item 5 (D-C1, CTR-PQZ-0045, 0050): prove's two signature decoders compared directly (Aerie mutated in the
        # installed tree)
        (
            "Aerie's canonical signature parse accepting a non-zero tail",
            [(SOURCE, "    if accumulator & ((1 << pending) - 1) != 0 || payload[next..].iter().any(|&byte| byte != 0) {",
              "    if accumulator & ((1 << pending) - 1) != 0 {")],
            crate(PROVE_TEST, "the_two_signature_decoders_agree"),
            "a non-zero tail",
        ),
        (
            "Aerie's canonical signature parse accepting -0",
            [(SOURCE, "        if sign & (magnitude.wrapping_sub(1) >> 31) != 0 {", "        if false {")],
            crate(PROVE_TEST, "the_two_signature_decoders_agree"),
            "minus zero at coefficient",
        ),
    ],
    # Task 15 re-review (R1-1, R1-6 / D-R1): one commit per row
    "t15-rereview": [
        # R1-1 (CTR-PQZ-0053, B-3 on the source list): each schedule's own fndsaMulti rows checked as the plugin's Validate
        (
            "schedule_rules: the source list's fndsaMulti rows read unchecked",
            [(ADD_SCHED, "        why = (m, mst) != (None, None) and multi_refusal(m, mst)\n", "        why = None\n")],
            "python3 -I pqz-core/nethermind/chain/add-schedule.py --check",
            "TypeError: string indices must be integers",
        ),
        # R1-6 (round-3's side is falcon_verify itself) and D-R1 (the length and the header): falcon-rs 0.3.1 and Aerie
        # mutated in the installed tree
        (
            "falcon_verify accepting a non-zero byte after the body",
            [(FALCON3, "                if sig[pos] != 0 {\n                    return FALCON_ERR_FORMAT;",
              "                if false {\n                    return FALCON_ERR_FORMAT;")],
            crate(PROVE_TEST, "the_two_signature_decoders_agree"),
            "a non-zero tail at bit",
        ),
        (
            "falcon_verify's padded length check dropped",
            [(FALCON3, "            if sig.len() != falcon_sig_padded_size(logn) {", "            if false {")],
            crate(PROVE_TEST, "the_two_signature_decoders_agree"),
            "665 bytes: round-3 accepts / Aerie refuses",
        ),
        (
            "Aerie's padded-signature header check dropped",
            [(SOURCE, "        if encoded.as_ref()[0] != P::PADDED_SIGNATURE_HEADER {", "        if false {")],
            crate(PROVE_TEST, "the_two_signature_decoders_agree"),
            "header 0x29: round-3 refuses / Aerie accepts",
        ),
    ],
    # Task 17 Steps 2 and 3: add-schedule.py --fndsa-multi alone keeps the op 7 rows; the installed schedule 2
    "t17": [
        (
            "add-schedule.py --fndsa-multi alone replacing the default op 7 rows",
            [(ADD_SCHED, "        else set()\n", "        else {7}\n")],
            "python3 -I pqz-core/nethermind/chain/add-schedule.py --check",
            "lacks 1 row(s) the last schedule has",
        ),
        (
            "a row not the run's (k 6 one step lower)",
            # review RR1-2: the three rows retargeted to Task 23's schedule 2 (Task 17's left the file)
            [(INSTALLED, '"k": 6,\n          "gas": 3499000', '"k": 6,\n          "gas": 3498000')],
            plugin_test("Installed_schedule_activates_fndsa_multi"),
            "  Failed Installed_schedule_activates_fndsa_multi",
        ),
        (
            "a self-test price not the run's",
            [(INSTALLED, '"fndsaMultiSelftestGas": 3060000', '"fndsaMultiSelftestGas": 3059000')],
            plugin_test("Installed_schedule_activates_fndsa_multi"),
            "  Failed Installed_schedule_activates_fndsa_multi",
        ),
        (
            "another key moved with the rows (fndsa1024Gas lowered)",
            [(INSTALLED, '"fndsa1024Gas": 21904,\n      "fndsaMulti"', '"fndsa1024Gas": 21903,\n      "fndsaMulti"')],
            plugin_test("Installed_schedule_activates_fndsa_multi"),
            "  Failed Installed_schedule_activates_fndsa_multi",
        ),
        (
            "the schedule at the pool schedule's timestamp",
            [(INSTALLED, '"timestamp": "0x6b2221d8"', '"timestamp": "0x6b1e8d70"')],
            plugin_test("Installed_schedule_activates_fndsa_multi"),
            "  Failed Installed_schedule_activates_fndsa_multi",
        ),
    ],
    # Part C, Task 18 (revision 2026-12-15): the cap of 1,024 in the core
    "t18": [
        (
            "the cap left at 512",
            [(FLIB, "pub const MAX_COUNT: usize = 1_024;", "pub const MAX_COUNT: usize = 512;")],
            crate(VERIFY, "count_out_of_range_is_bad_count"),
            "count_out_of_range_is_bad_count ... FAILED",
        ),
        (
            "the cap at 1,023",
            [(FLIB, "pub const MAX_COUNT: usize = 1_024;", "pub const MAX_COUNT: usize = 1_023;")],
            crate(VERIFY, "count_out_of_range_is_bad_count"),
            "count_out_of_range_is_bad_count ... FAILED",
        ),
        (
            "the cap at 1,025",
            [(FLIB, "pub const MAX_COUNT: usize = 1_024;", "pub const MAX_COUNT: usize = 1_025;")],
            crate(VERIFY, "count_out_of_range_is_bad_count"),
            "count_out_of_range_is_bad_count ... FAILED",
        ),
        (
            "MAX_BODY left at 68,438",
            [(FLIB, "pub const MAX_BODY: usize = 68_604;", "pub const MAX_BODY: usize = 68_438;")],
            MAX_BODY_TEST,
            "max_body_is_the_largest_decodable_body ... FAILED",
        ),
        (
            "the derivation's range left at k <= 9",
            [(MAX_BODY_RS, "    for k in 3..=10 {", "    for k in 3..=9 {")],
            MAX_BODY_TEST,
            "max_body_is_the_largest_decodable_body ... FAILED",
        ),
        (
            "the limit computed from 512",
            [(FLIB, "pub const MAX_INPUT: usize = hi(MAX_COUNT);", "pub const MAX_INPUT: usize = hi(512);")],
            crate(VERIFY, "length_bounds_at_1024_and_the_166_byte_band_at_512"),
            "length_bounds_at_1024_and_the_166_byte_band_at_512 ... FAILED",
        ),
        NEG_COUNT_1025,
    ],
    # Part C, Task 19: the N = 513 known answer and the corpus at k = 10. The corpus mutants regenerate k = 10 only, beside
    # the directories k3 .. k9 of a corpus generated before (FNDSA_MULTI_CORPUS_BASE, at run time). The mutant "the
    # corpus generator stopping at k = 9" is Task 20's (Calibrate's refusal of a corpus without k = 10 kills it).
    "t19": [
        (
            "kat-513's proof changed by a bit (its last byte, in the proof and the input alike)",
            [
                (VECTORS, '244f4cd3419307ff0cdc48b36653dbc6d3009823","input":"', '244f4cd3419307ff0cdc48b36653dbc6d3009822","input":"'),
                (VECTORS, '244f4cd3419307ff0cdc48b36653dbc6d3009823","expect":1}', '244f4cd3419307ff0cdc48b36653dbc6d3009822","expect":1}'),
            ],
            crate("--test vectors", "known_answers_are_their_fields_and_verify"),
            "known_answers_are_their_fields_and_verify ... FAILED",
        ),
        (
            "kat-513's expected word flipped",
            [(VECTORS, '244f4cd3419307ff0cdc48b36653dbc6d3009823","expect":1}', '244f4cd3419307ff0cdc48b36653dbc6d3009823","expect":0}')],
            crate("--test vectors", "known_answers_are_their_fields_and_verify"),
            "known_answers_are_their_fields_and_verify ... FAILED",
        ),
        (
            "a k = 10 corpus input written again as another of the 32",
            [(GEN, "        let long = inputs.remove(at);\n        for (i, v)",
              "        let long = inputs.remove(at);\n        if k == 10 {\n            inputs[1] = inputs[0].clone();\n        }\n        for (i, v)")],
            CORPUS_K10,
            "the_corpus_holds_valid_independent_inputs_and_a_long_one ... FAILED",
        ),
        (
            "the longest of the 32 written again as long.bin",
            [(GEN, '        fs::write(dir.join("long.bin"), long).unwrap();',
              '        let _ = long;\n        fs::write(dir.join("long.bin"), inputs.iter().max_by_key(|v| body(v)).unwrap()).unwrap();')],
            CORPUS_K10,
            "the_corpus_holds_valid_independent_inputs_and_a_long_one ... FAILED",
        ),
    ],
    # Part C, Task 20 (spec §9 items 16, 20, 21): the export, the plugin, the schedule and the tools at k = 10; the
    # placeholder refusal in each tool and at start-up. A mutant in the plugin and, where the tool holds the same rule, in
    # the tool. The cap's plugin mutants of Tasks 11 and 13 that sat on the old boundary are rerun at the new one.
    "t20": [
        (
            "the plugin's cap left at 512",
            [(MULTI_CS, "    public const int MaxCount = 1_024, MinK = 3, MaxK = 10;", "    public const int MaxCount = 512, MinK = 3, MaxK = 10;")],
            plugin_test("FnDsaMulti_vectors_and_negatives_through_plugin"),
            "  Failed FnDsaMulti_vectors_and_negatives_through_plugin",
        ),
        (
            "the plugin's largest k left at 9",
            [(MULTI_CS, "    public const int MaxCount = 1_024, MinK = 3, MaxK = 10;", "    public const int MaxCount = 1_024, MinK = 3, MaxK = 9;")],
            plugin_test("FnDsaMulti_schedule_parsed_strictly"),
            "  Failed FnDsaMulti_schedule_parsed_strictly",
        ),
        (
            "add-schedule.py's largest k left at 9",
            [(ADD_SCHED, "MULTI_K = range(3, 11)", "MULTI_K = range(3, 10)")],
            "python3 -I pqz-core/nethermind/chain/add-schedule.py --check",
            "not eight rows k 3 .. 10 each once",
        ),
        (
            "the plugin accepting a seven-row schedule (k 3 .. 9, no k = 10)",
            [(SCHED_CS, "            if (FnDsaMulti.Count != n) throw", "            if (FnDsaMulti.Count < n - 1) throw")],
            plugin_test("FnDsaMulti_schedule_parsed_strictly"),
            "  Failed FnDsaMulti_schedule_parsed_strictly",
        ),
        (
            "add-schedule.py accepting a seven-row schedule",
            [(ADD_SCHED, "        or len(m) != len(MULTI_K)\n", "        or len(m) < len(MULTI_K) - 1\n"),
             (ADD_SCHED, "!= list(MULTI_K)", "not in (list(MULTI_K), list(MULTI_K)[:-1])")],
            "python3 -I pqz-core/nethermind/chain/add-schedule.py --check",
            "AssertionError: --fndsa-multi a missing row",
        ),
        (
            "add-schedule.py accepting eight rows without k = 10 (k 11 beside k 9)",
            [(ADD_SCHED, 'sorted(r["k"] for r in m) != list(MULTI_K)', 'sorted(r["k"] for r in m)[:7] != list(MULTI_K)[:7]')],
            "python3 -I pqz-core/nethermind/chain/add-schedule.py --check",
            "AssertionError: --fndsa-multi k 10 absent, k 11 beside k 9",  # CI run 49784225822: the case that kills it
        ),
        (
            "k computed so that 513 to 1,024 fall on row[9]",
            [(MULTI_CS, "    public static int K(int count) => Math.Max(MinK,", "    public static int K(int count) => count > 512 ? 9 : Math.Max(MinK,")],
            plugin_test("FnDsaMulti_gas_formula_at_each_k"),
            "  Failed FnDsaMulti_gas_formula_at_each_k",
        ),
        (
            "the miss rule applied before the limit (at hi(1,024) + 1)",
            [(MULTI_CS, '        if (input.Length > PqzNative.FnDsaMultiMaxInput) return Result<byte[]>.Fail("FNDSA_MULTI: input over FNDSA_MULTI_MAX_INPUT");\n'
              "        if (!IsSelftest(input) && Row(input, s) is null) return new byte[32];\n",
              "        if (!IsSelftest(input) && Row(input, s) is null) return new byte[32];\n"
              '        if (input.Length > PqzNative.FnDsaMultiMaxInput) return Result<byte[]>.Fail("FNDSA_MULTI: input over FNDSA_MULTI_MAX_INPUT");\n')],
            plugin_test("FnDsaMulti_length_bounds_and_the_limit"),
            "  Failed FnDsaMulti_length_bounds_and_the_limit",
        ),
        (
            "hi computed from 512",
            [(MULTI_CS, "(long)PerRecord * (MaxCount - count);", "(long)PerRecord * (512 - count);")],
            plugin_test("FnDsaMulti_lengths_that_were_the_failed_call"),
            "  Failed FnDsaMulti_lengths_that_were_the_failed_call",
        ),
        (
            "Calibrate accepting a corpus without k = 10",
            [(CAL_MULTI, "        for (int k = FnDsaMultiPrecompile.MinK; k <= FnDsaMultiPrecompile.MaxK; k++)",
              "        for (int k = FnDsaMultiPrecompile.MinK; k < FnDsaMultiPrecompile.MaxK; k++)")],
            plugin_test("FnDsaMulti_corpus_refused_unless_33_inputs_at_each_k"),
            "  Failed FnDsaMulti_corpus_refused_unless_33_inputs_at_each_k",
        ),
        (
            "CheckKeys: no rise skipped for k = 10",
            [(SCHED_CS, "                if (price > old)\n", '                if (price > old && was[k].Name != "fndsaMulti[k=10]")\n')],
            plugin_test("FnDsaMulti_raised_refused"),
            "  Failed FnDsaMulti_raised_refused",
        ),
        (
            "schedule_rules: no rise skipped for k = 10",
            [(ADD_SCHED, "            if new > old:\n", '            if new > old and name != "fndsaMulti[k=10]":\n')],
            "python3 -I pqz-core/nethermind/chain/add-schedule.py --check",
            "AssertionError: ('row 10 raised', None)",
        ),
        (
            "the count check dropped and nothing else (the 1,028,154 B input with count 1,025)",
            [(MULTI_CS, "        if (count is < 1 or > MaxCount || input.Length", "        if (count is < 1 || input.Length")],
            plugin_test("FnDsaMulti_count_1025_within_the_limit_is_a_miss"),
            "  Failed FnDsaMulti_count_1025_within_the_limit_is_a_miss",
        ),
        (
            "the count check dropped, against the vector rows only: SURVIVES by design (neg-count-1025 is 67,734 B, below "
            "lo(1,025), a miss on its length; plan Task 20)",
            [(MULTI_CS, "        if (count is < 1 or > MaxCount || input.Length", "        if (count is < 1 || input.Length")],
            plugin_test("FnDsaMulti_vectors_and_negatives_through_plugin"),
            "  Failed FnDsaMulti_vectors_and_negatives_through_plugin",
            "survives",  # a control, scored apart (review CX-4): the row above kills the same mutation
        ),
        (
            "the limit left at 548,244 for the miss rule",
            [(MULTI_CS, "    public static long Hi(int count) => PqzNative.FnDsaMultiMaxInput - ", "    public static long Hi(int count) => 548_244L - ")],
            plugin_test("FnDsaMulti_lengths_that_were_the_failed_call"),
            "  Failed FnDsaMulti_lengths_that_were_the_failed_call",
        ),
        (
            "the op read dropped from the row",
            [(MULTI_CS, "        if (input.Length < 3 || input[0] != OpVerify512) return null;", "        if (input.Length < 3) return null;")],
            plugin_test("FnDsaMulti_lengths_that_were_the_failed_call"),
            "  Failed FnDsaMulti_lengths_that_were_the_failed_call",
        ),
        (
            "the placeholder refusal dropped at start-up (CheckKeys)",
            [(SCHED_CS, "            if (s.FnDsaMulti is not null && s.FnDsaMultiGas(FnDsaMultiPrecompile.MaxK) == PlaceholderRow)\n",
              "            if (false)\n")],
            plugin_test("FnDsaMulti_placeholder_row_refused_at_start"),
            "  Failed FnDsaMulti_placeholder_row_refused_at_start",
        ),
        (
            "the start-up refusal reading the last schedule only",
            [(SCHED_CS, "        foreach (PqzSchedule s in Schedules)\n            if (s.FnDsaMulti is not null",
              "        foreach (PqzSchedule s in Schedules.TakeLast(1))\n            if (s.FnDsaMulti is not null")],
            plugin_test("FnDsaMulti_placeholder_row_refused_at_start"),
            "  Failed FnDsaMulti_placeholder_row_refused_at_start",
        ),
        (
            "the placeholder refusal dropped in add-schedule.py",
            [(ADD_SCHED, '    if why := _pcm.placeholder("chainspec", sch):\n        sys.exit(why)\n', ""),
             (ADD_SCHED, "    if why := _pcm.placeholder(cal, css):\n        sys.exit(why)\n", ""),
             (ADD_SCHED, ' or _pcm.placeholder(\n        "result", g2["engine"]["Pqz"]["schedules"]\n    )', "")],
            "python3 -I pqz-core/nethermind/chain/add-schedule.py --check",
            "AssertionError: placeholder written: an append to a 22779 chainspec holding the mark",
        ),
        (
            "the placeholder refusal dropped in patch-chainspec.py",
            [(PATCH_CS, "        if why := placeholder(where, sch):\n            sys.exit(why)\n", "        pass\n")],
            "python3 -I pqz-core/nethermind/chain/patch-chainspec.py --check",
            "AssertionError: placeholder accepted: a first activation on chain id 1337",
        ),
        (
            "the placeholder refusal dropped in copygen.py",
            [(COPYGEN, "    if why := pc.placeholder(p, sch(g)):\n        sys.exit(why)\n", ""),
             (COPYGEN, '    if why := pc.placeholder("result", sch(g)):\n        sys.exit(why)\n', "")],
            "python3 -I smartcontracts/evm/script/onchain/copygen.py --check",
            "AssertionError: ('placeholder written', ())",
        ),
        (
            "the placeholder refusal dropped in copy.sh init's genesis step (copy-genesis.py)",
            [(COPY_GENESIS, '    if why := pc.placeholder(src, g.get("engine", {}).get("Pqz", {}).get("schedules")):\n        sys.exit(why)\n', "")],
            "python3 -I pqz-core/nethermind/chain/copy-genesis.py --check",
            "AssertionError: placeholder written",
        ),
        (
            "the tools' refusal reading the last schedule only (patch-chainspec.py's rule)",
            [(PATCH_CS, "    for s in schedules or []:\n", "    for s in (schedules or [])[-1:]:\n")],
            "python3 -I pqz-core/nethermind/chain/patch-chainspec.py --check",
            "AssertionError: placeholder accepted: the mark in a schedule that is not the last",
        ),
        (
            "the tools' refusal reading the last schedule only, seen by add-schedule.py",
            [(PATCH_CS, "    for s in schedules or []:\n", "    for s in (schedules or [])[-1:]:\n")],
            "python3 -I pqz-core/nethermind/chain/add-schedule.py --check",
            "AssertionError: placeholder written: the mark in a schedule that is not the last",
        ),
        (
            "patch-chainspec.py's refusal reading the result but not the chainspec given",
            [(PATCH_CS, '    for where, sch in (("chainspec", g.get("engine", {}).get("Pqz", {}).get("schedules")), (eng, e.get("schedules"))):\n',
              '    for where, sch in ((eng, e.get("schedules")),):\n')],
            "python3 -I pqz-core/nethermind/chain/patch-chainspec.py --check",
            "AssertionError: a marked chainspec given to --testnet-reset accepted",
        ),
        (
            "patch-chainspec.py's refusal skipped under --testnet-reset",
            [(PATCH_CS, '    for where, sch in (("chainspec"', '    for where, sch in () if reset else (("chainspec"')],
            "python3 -I pqz-core/nethermind/chain/patch-chainspec.py --check",
            "AssertionError: placeholder accepted: --testnet-reset on 22779",
        ),
        (
            "patch-chainspec.py's refusal kept for chain id 22779 only",
            [(PATCH_CS, "        if why := placeholder(where, sch):\n",
              '        if (why := placeholder(where, sch)) and int(g["params"]["chainId"], 16) == TESTNET:\n')],
            "python3 -I pqz-core/nethermind/chain/patch-chainspec.py --check",
            "AssertionError: placeholder accepted: a first activation on chain id 1337",
        ),
        (
            "the installed file holding a fndsaMulti key (the self-test price in schedule 1)",
            # review B-4: anchored on schedule 1's last key (its poolSelftestGas line is schedule 2's too since Task 23)
            [(INSTALLED, '      "fndsa1024Gas": 21904\n    },', '      "fndsa1024Gas": 21904,\n      "fndsaMultiSelftestGas": 2347000\n    },')],
            plugin_test("Installed_schedule_activates_fndsa_multi"),
            "  Failed Installed_schedule_activates_fndsa_multi",
        ),
        (
            "Calibrate's stop at 'above' where the rule says 'at or above'",
            [(CAL_MULTI, "        if (row10 >= PqzChainSpecEngineParameters.PlaceholderRow)\n", "        if (row10 > PqzChainSpecEngineParameters.PlaceholderRow)\n"),
             (CAL_MULTI, "|| row10 >= PqzChainSpecEngineParameters.PlaceholderRow)", "|| row10 > PqzChainSpecEngineParameters.PlaceholderRow)")],
            plugin_test("FnDsaMulti_row_10_at_the_placeholder_writes_no_schedule"),
            "  Failed FnDsaMulti_row_10_at_the_placeholder_writes_no_schedule",
        ),
        (
            "copygen taken out of the change selector",
            [(CI_CHANGES, '        "smartcontracts/evm/script/onchain/copygen.py",\n', "")],
            "python3 -I .github/ci_changes.py",
            "AssertionError",
        ),
        (
            # review B-4: Task 17's combined file left RUNS_READ with its test at Task 23; the eight-row file of Task 23 now
            "Task 23's eight-row file taken out of the change selector",
            [(CI_CHANGES, '    "pqz-core/nethermind/runs/2026-12-16-calib-fndsa-multi-23b-max-of-passes-1-3-engine-pqz.json": [\n'
              '        "nethermind-plugin"\n    ],\n', "")],
            "python3 -I .github/ci_changes.py",
            "AssertionError",
        ),
        # the corpus generator stopping at k = 9 (Task 19's mark, closed here): a whole default corpus generated, then the
        # corpus test by name, which reads k = 10 (Calibrate's own refusal of such a corpus is the mutant above)
        (
            "the corpus generator stopping at k = 9",
            [(GEN, "            None => 3..=10,", "            None => 3..=9,")],
            CORPUS_ALL,
            "the_corpus_holds_valid_independent_inputs_and_a_long_one ... FAILED",
        ),
        # Tasks 11 and 13 at the new boundary
        (
            "t11 at hi(1,024): the limit check `>` made `>=`",
            [(FFI_LIB, "    if len > multi::MAX_INPUT {\n", "    if len >= multi::MAX_INPUT {\n")],
            ffi_test("over_the_limit_is_status_1_with_the_word_zeroed"),
            "over_the_limit_is_status_1_with_the_word_zeroed ... FAILED",
        ),
        (
            "t13 at hi(1,024): the upper length bound without the keys",
            [(MULTI_CS, "    public static long Hi(int count) => PqzNative.FnDsaMultiMaxInput - (long)PerRecord * (MaxCount - count);\n",
              "    public static long Hi(int count) => PqzNative.FnDsaMultiMaxInput - 40L * (MaxCount - count);\n")],
            plugin_test("FnDsaMulti_length_bounds_and_the_limit"),
            "  Failed FnDsaMulti_length_bounds_and_the_limit",
        ),
        (
            "t13 at hi(1,024): the miss reaching the library",
            [(MULTI_CS, "        if (!IsSelftest(input) && Row(input, s) is null) return new byte[32];\n", "")],
            plugin_test("FnDsaMulti_length_bounds_and_the_limit"),
            "  Failed FnDsaMulti_length_bounds_and_the_limit",
        ),
    ],
    # Task 23 Step 3 (owner ruling 2026-12-16: all eight rows from Task 23's three passes): schedule 2 installed from the
    # eight-row file; the selection of the highest pass (the plugin test's, on made-up passes and on the real ones; the
    # tool's, on its --check's made-up passes); the tool's stops
    "t23": [
        (
            "row[10] one step off the highest, on the installed file",
            [(INSTALLED, '"k": 10,\n          "gas": 6344000', '"k": 10,\n          "gas": 6343000')],
            plugin_test("Installed_schedule_activates_fndsa_multi"),
            "  Failed Installed_schedule_activates_fndsa_multi",
        ),
        *(
            (
                f"the test's selection taking {what} ({test.split('_')[0]})",
                [(SPEC_TESTS, "g => g.Max(r => (long)r![\"gas\"]!)", new)],
                plugin_test(test),
                f"  Failed {test}",
            )
            for what, new in (
                ("the lowest pass", "g => g.Min(r => (long)r![\"gas\"]!)"),
                ("the first pass", "g => (long)g.First()![\"gas\"]!"),
                ("the last pass", "g => (long)g.Last()![\"gas\"]!"),
            )
            for test in ("Highest_of_passes_takes_each_rows_highest", "Installed_schedule_activates_fndsa_multi")
        ),
        *(
            (f"add-schedule.py --max-of-passes taking {what}", [(ADD_SCHED, MAX_ROW, new)], SCHED_CHECK, "AssertionError")
            for what, new in (
                ("the lowest pass", '            rows[r["k"]] = min(rows.get(r["k"], r["gas"]), r["gas"])\n'),
                ("the first pass", '            rows.setdefault(r["k"], r["gas"])\n'),
                ("the last pass", '            rows[r["k"]] = r["gas"]\n'),
            )
        ),
        (
            "8,000,000 given as row[10] in the eight-row file (control 7,999,999: by hand, the commit)",
            [(EIGHT, '"k": 10,\n          "gas": 6344000', '"k": 10,\n          "gas": 8000000')],
            INSTALL_AGAIN,
            "PQ_PLACEHOLDER_ROW fndsaMulti[k=10] ",
        ),
        ("the upper stop at 8,000,001", [(ADD_SCHED, "    if r10 >= _pcm.PLACEHOLDER:", "    if r10 > _pcm.PLACEHOLDER:")], SCHED_CHECK, "AssertionError"),
        ("the lower stop dropped", [(ADD_SCHED, "    if r10 < low:", "    if False:")], SCHED_CHECK, "AssertionError"),
        ("the lower stop refusing equality", [(ADD_SCHED, "    if r10 < low:", "    if r10 <= low:")], SCHED_CHECK, "AssertionError"),
        (
            "a missing pass file skipped",
            [(ADD_SCHED, "        if not os.path.isfile(p):\n", "        if not os.path.isfile(p):\n            continue\n")],
            SCHED_CHECK,
            "AssertionError",
        ),
    ],
    # Task 25 (the Part C review, 2026-12-16): each fix's new check and its mutant, one row per review id
    "t25": [
        (
            "CX-1: _once reading address 0's code for an absent page",
            [(MK_LIB, "case 0 { calldatacopy(add(stored, 32), calldatasize(), _PAGE_BYTES) }",
              "case 0 { extcodecopy(ptr, add(stored, 32), 1, _PAGE_BYTES) }")],
            forge_test(ABSENT),
            f"] {ABSENT}()",
        ),
        (
            "CX-1: copyKeys reading address 0's code for an absent page",
            [(MK_LIB, "                        if iszero(ptr) {\n", "                        if 0 {\n")],
            forge_test(ABSENT),
            f"] {ABSENT}()",
        ),
        (
            "C-1: the tag of _once the same in every call",
            [(MK_LIB, "tag := add(tload(_SEEN), 1)", "tag := 1")],
            forge_test(BATCH),
            f"] {BATCH}()",
        ),
        (
            "C-1: the call counter of _once never stored",
            [(MK_LIB, "            tstore(_SEEN, tag)\n", "")],
            forge_test(BATCH),
            f"] {BATCH}()",
        ),
        (
            "C-2: a key of 898 bytes' stride (one byte past the region)",
            [(MK_LIB, "dst := add(dst, KEY_BYTES)", "dst := add(dst, add(KEY_BYTES, 1))")],
            forge_test("test_use_regionOfExactlyTheKeys"),
            "] test_use_regionOfExactlyTheKeys()",
        ),
        (
            "C-3: the N = 513 vector row not read",
            [(MK_TEST, "if (keys.length < 64) continue;", "if (keys.length < 64 || keys.length > 512) continue;")],
            forge_test("test_use_vectorRows"),
            "] test_use_vectorRows()",
        ),
        (
            "CX-6: a call fitting the block by its accounting sum alone",
            [(MK_GAS, "        if (reg + st > BLOCK) return (false, reg, st);\n        (ok,,) = _run(_cdFor(kind, k), BLOCK);\n"
              "        vm.revertToState(snap);\n", "        ok = reg + st <= BLOCK;\n")],
            forge_test("test_fit_deepestJoins_atTheBlock", "test/ua/UAMemberKeysGas.t.sol"),
            "] test_fit_deepestJoins_atTheBlock()",
        ),
        (
            "CX-3: the nested-capped refusal applied to CI's pass-through",
            [(MUT_LIB, '    if os.environ.get("CAPPED_SCOPE") and os.environ.get("CAPPED_PASSTHROUGH") != "1":\n',
              '    if os.environ.get("CAPPED_SCOPE"):\n')],
            MUT_TESTS,
            "FAIL: test_ci_pass_through_scope_not_refused",
        ),
        (
            "CX-3: the workflow's run step without CAPPED_PASSTHROUGH",
            [(MUT_WF, "          CAPPED_PASSTHROUGH: 1\n", "")],
            MUT_TESTS,
            "FAIL: test_ci_pass_through_scope_not_refused",
        ),
        (
            "CX-4: a control row scored as a mutant",
            [(MUT_LIB, '            if ex[1:2] == ["survives"]:  # a control, not scored\n', "            if False:\n")],
            MUT_TESTS,
            "FAIL: test_expected_survivor_scored_apart",
        ),
        (
            "CX-4: --prepare running nothing",
            [(MUT_LIB, '    cmd = (getattr(_load(runner), "PREPARE", None) or {}).get(task)\n', "    cmd = None\n")],
            MUT_TESTS,
            "FAIL: test_prepare_runs_the_tasks_own_preparation",
        ),
        (
            "CX-4: the workflow's prepare step dropped",
            [(MUT_WF, '          python3 -I runs/mutants_lib.py --prepare "$RUNNER" "$TASK"\n', "          true\n")],
            MUT_TESTS,
            "FAIL: test_the_workflow_prepares_before_the_run",
        ),
        (
            "CX-5: the guard's KILL after the shell alone, not the group",
            [(MUT_GUARD, "            if _group_gone(p.pid):\n", "            if p.poll() is not None:\n")],
            MUT_TESTS,
            "FAIL: test_a_hung_test_reaped_at_the_deadline",
        ),
        (
            "CX-5: the session's TERM trap without stopping the test",
            [(SESSION, "        trap 'stop_test; exit 143' TERM\n", "        trap 'exit 143' TERM\n")],
            MUT_TESTS,
            "FAIL: test_a_hung_test_reaped_at_the_deadline",
        ),
        (
            "A-1: a valid proof above the vectors' inputs (600,000 B) given the word 00",
            [(FFI_MULTI, "        Ok(()) => Ok(VALID),\n", "        Ok(()) => Ok(if input.len() > 600_000 { INVALID } else { VALID }),\n")],
            A1_TEST,
            "panicked",
        ),
        (
            "A-1: the export's limit 10,000 B below hi(1,024)",
            [(FFI_LIB, "    if len > multi::MAX_INPUT {\n", "    if len > multi::MAX_INPUT - 10_000 {\n")],
            A1_TEST,
            "panicked",
        ),
        (
            "CX-2: a row above 2^63 - 1 accepted",
            [(ADD_SCHED, '        or any(not 0 < r["gas"] <= GAS_MAX for r in m)\n', '        or any(r["gas"] <= 0 for r in m)\n')],
            SCHED_CHECK,
            "AssertionError: --fndsa-multi gas 2^63",
        ),
        (
            # CI round-end (P3): the refusal matched by its whole text; the prefix `fndsaMulti` also took B-2's refusal
            # of the same input, so this mutant survived add-schedule --check
            "a gas-0 row accepted by the shape rule (B-2's smallest-row refusal standing in)",
            [(ADD_SCHED, '        or any(not 0 < r["gas"] <= GAS_MAX for r in m)\n', '        or any(not r["gas"] <= GAS_MAX for r in m)\n')],
            SCHED_CHECK,
            "AssertionError: ('gas 0', ",
        ),
        (
            "CX-2: a self-test price above 2^63 - 1 accepted",
            [(ADD_SCHED, "        or not 0 < mst <= GAS_MAX\n", "        or mst <= 0\n")],
            SCHED_CHECK,
            "AssertionError: ('self-test price 2^63'",
        ),
        (
            "CX-2: the bound one below the plugin's long",
            [(ADD_SCHED, "GAS_MAX = 2**63 - 1\n", "GAS_MAX = 2**63 - 2\n")],
            SCHED_CHECK,
            "1 .. 2^63 - 1",
        ),
        *(
            (
                f"B-1: a string row not refused, seen by {tool}",
                [(PATCH_CS, '            if isinstance(r, dict) and (isinstance(r.get("k"), str) or isinstance(r.get("gas"), str)):\n',
                  "            if False:\n")],
                f"python3 -I {path} --check",
                "AssertionError",
            )
            for tool, path in (("patch-chainspec.py", PATCH_CS), ("copy-genesis.py", COPY_GENESIS), ("copygen.py", COPYGEN))
        ),
        (
            "B-1: the plugin's start-up check reading row[10] only as a JSON number",
            [(SCHED_CS, "            if (s.FnDsaMulti is not null && s.FnDsaMultiGas(FnDsaMultiPrecompile.MaxK) == PlaceholderRow)\n",
              "            if (s.FnDsaMulti is not null && s.FnDsaMultiGas(FnDsaMultiPrecompile.MaxK) == PlaceholderRow && false)\n")],
            plugin_local("FnDsaMulti_placeholder_written_as_a_string_refused"),
            "Failed FnDsaMulti_placeholder_written_as_a_string_refused",
        ),
        (
            "B-2: a self-test price other than the smallest row installed",
            [(ADD_SCHED, "    if multi and mst != min(r[\"gas\"] for r in m):\n", "    if False:\n")],
            SCHED_CHECK,
            "AssertionError: --fndsa-multi self-test price 1002",
        ),
        (
            "B-3: one pass file given twice",
            # review RR1-4: retargeted to the pairs compared by device and inode
            [(ADD_SCHED, "    pairs = [(passes[i], passes[j]) for i in range(3) for j in range(i + 1, 3)] + [(out, p) for p in passes]\n", "    pairs = [(out, p) for p in passes]\n")],
            SCHED_CHECK,
            "AssertionError: --max-of-passes one pass file twice",
        ),
        (
            "B-3: the output one of the pass files",
            [(ADD_SCHED, "    pairs = [(passes[i], passes[j]) for i in range(3) for j in range(i + 1, 3)] + [(out, p) for p in passes]\n",
              "    pairs = [(passes[i], passes[j]) for i in range(3) for j in range(i + 1, 3)]\n")],
            SCHED_CHECK,
            "AssertionError: --max-of-passes the output a pass file",
        ),
        # re-review 1 (codex-rr1.md, fable-rr1.md): the checks the P3 fixes added
        (
            "RR1-4: pass files compared by path, not by device and inode",
            [(ADD_SCHED, "            return os.path.samefile(a, b)\n", "            return os.path.realpath(a) == os.path.realpath(b)\n")],
            SCHED_CHECK,
            "AssertionError: --max-of-passes one pass file twice, by a hard link",
        ),
        (
            "RR1-2: the shard's check step dropped",
            [(MUT_WF, '          python3 "$RUNNER" check\n', "          true\n")],
            MUT_TESTS,
            "FAIL: test_the_workflow_prepares_before_the_run",
        ),
        (
            "RR1-2: Task 9 without its wasm32 preparation",
            [(RUNNER_SELF, '        PREP_WASM32 if "backends.sh wasm32" in cmds else None,\n', "")],
            MUT_TESTS,
            "FAIL: test_wasm32_tasks_prepare_cis_bindgen",
        ),
        (
            "RR1-2: wasm-bindgen unpinned",
            [(RUNNER_SELF, "cargo install wasm-bindgen-cli --version =0.2.130 --locked\"\n", "cargo install wasm-bindgen-cli --locked\"\n")],
            MUT_TESTS,
            "FAIL: test_wasm32_tasks_prepare_cis_bindgen",
        ),
        (
            "RR1-3: a process left after the wait read as stopped",
            [(SESSION, '        alive "$p" && exit 1\n', "")],
            MUT_TESTS,
            "FAIL: test_a_test_not_confirmed_stopped_aborts",
        ),
        (
            "RR1-3: no pid file read as stopped",
            [(SESSION, '    [ -s "$f" ] || exit 1\n', '    [ -s "$f" ] || exit 0\n')],
            MUT_TESTS,
            "FAIL: test_a_stop_without_a_pid_file_aborts",
        ),
        (
            "RR1-3: a failed stop leaves the session",
            [(SESSION, '    docker rm -f "$PQZ_TEST_SESSION" >/dev/null 2>&1 || :\n', "")],
            MUT_TESTS,
            "FAIL: test_a_failed_stop_aborts_and_removes_the_session",
        ),
        (
            "RR1-3: a test in a gone session run",
            [(SESSION, '        docker exec "$PQZ_TEST_SESSION" true >/dev/null 2>&1 || {\n', "        true || {\n")],
            MUT_TESTS,
            "FAIL: test_a_gone_session_aborts",
        ),
        (
            "RR1-3: an ABORT line read as a killed mutant",
            [(MUT_LIB, '                    if ab := re.search(r"^\\[mutants\\] ABORT.*$", text, re.M):\n', "                    if False:\n")],
            MUT_TESTS,
            "FAIL: test_an_abort_line_stops_the_run",
        ),
        (
            "RR1-3: an ABORT quoted inside a line read as an abort",
            [(MUT_LIB, '    if ab := re.search(r"^\\[mutants\\] ABORT.*$", text, re.M):\n',
              '    if ab := re.search(r"\\[mutants\\] ABORT.*$", text, re.M):\n')],
            MUT_TESTS,
            "FAIL: test_an_abort_line_stops_the_run",
        ),
        (
            "RR1-1: the step's env applied over an inherited CAPPED_PASSTHROUGH",
            [(MUT_TESTS_FILE, '        with mock.patch.dict(os.environ, {"CAPPED_SCOPE": "1", "CAPPED_PASSTHROUGH": ""}):\n',
              '        with mock.patch.dict(os.environ, {"CAPPED_SCOPE": "1"}):\n')],
            MUT_TESTS,
            "FAIL: test_the_suite_under_the_ci_step_env",
        ),
        (
            "FR1-4: a control not loaded recorded as killed",
            [(MUT_LIB, '                    controls["broken"] += 1\n', '                    outcome = "killed (expected to survive)"\n')],
            MUT_TESTS,
            "FAIL: test_expected_survivor_scored_apart",
        ),
        (
            "FR1-4: the pid file left after a normal end",
            [(SESSION, '        rm -f "$HOME/pqz-session-test.pid"\n', "")],
            MUT_TESTS,
            "FAIL: test_a_passing_test_runs_to_its_end",
        ),
        (
            "B-4: Task 23's third pass file taken out of the change selector",
            [(CI_CHANGES, "        for i in (1, 2, 3)\n    },", "        for i in (1, 2)\n    },")],
            "python3 -I .github/ci_changes.py",
            "AssertionError",
        ),
        (
            "CX-7: the first pass's k = 10 row deleted (not its highest)",
            [(PASS1, '        },\n        {\n          "k": 10,\n          "gas": 6178000\n        }\n', "        }\n")],
            plugin_local("Installed_schedule_activates_fndsa_multi"),
            "Failed Installed_schedule_activates_fndsa_multi",
        ),
        (
            "CX-7: schedule 2 activated a second later",
            [(INSTALLED, '"timestamp": "0x6b2221d8"', '"timestamp": "0x6b2221d9"')],
            plugin_local("Installed_schedule_activates_fndsa_multi"),
            "Failed Installed_schedule_activates_fndsa_multi",
        ),
    ],
}


# review CX-4: what a fresh CI runner lacks for a task's commands, prepared per shard by .github/workflows/mutants.yml
# (python3 -I runs/mutants_lib.py --prepare <runner> <task>), each part exporting its variables through $GITHUB_ENV: the
# plugin's inputs as ci.yml's nethermind-plugin job makes them at the default set (run-tests.sh); the corpus k3 .. k9
# (FNDSA_MULTI_CORPUS_BASE); a corpus holding k10 (FNDSA_MULTI_CORPUS)
PREP_PLUGIN = (
    "cd pqz-core && (cd ffi && cargo build --release --locked --no-default-features "
    "--features pqzl-rust,set-n2304-kmax4096,fndsa-multi) && (cd nethermind/fault-hooks && cargo build --release --locked "
    "--no-default-features --features pqz-ffi/set-n2304-kmax4096) && mkdir -p nethermind/bin/test-hooks ~/.nuget/packages && "
    "cp nethermind/fault-hooks/target/release/libpqz_ffi_fault_hooks.so nethermind/bin/test-hooks/libpqz_ffi.so && "
    "nethermind/ref.sh && python3 -I nethermind/corpus.py $PWD/nethermind/bin/corpus.jsonl && "
    "printf 'PQZ_SET=n2304-kmax4096\\nPQZ_FFI_DIR=%s\\nPQZ_HOOKS_DIR=%s\\nPQZ_CORPUS=%s\\n' $PWD/ffi/target/release "
    "$PWD/nethermind/bin/test-hooks $PWD/nethermind/bin/corpus.jsonl >> $GITHUB_ENV"
)


# Task 9's wasm32 run (backends.sh wasm32): the target and the pinned wasm-bindgen CLI, as ci.yml installs them (review RR1-2)
PREP_WASM32 = "rustup target add wasm32-unknown-unknown && cargo install wasm-bindgen-cli --version =0.2.130 --locked"
# Task 10's fuzz rows (fuzz/build.sh): clang-18 and libFuzzer, as ci.yml's pqz job installs them (CI run 49784225822:
# t10's baseline rc 127 without them)
PREP_FUZZ = (
    "sudo apt-get update && sudo apt-get install -y --no-install-recommends clang-18 lld-18 libclang-rt-18-dev"
)


def prep_corpus(var, ks):
    return (
        f"C=$RUNNER_TEMP/corpus-{var} && cd pqz-core/fndsa-multi && for k in {ks}; do CARGO_BUILD_JOBS=2 cargo run --locked "
        f"--release -q --features prove --bin fndsa-multi-vectors -- --corpus $C --k $k || exit 1; done && "
        f"echo {var}=$C >> $GITHUB_ENV"
    )


def prepare(mutants):
    """the preparation a task's commands need, one shell command, or None"""
    cmds = " ".join(m[2] for m in mutants)
    parts = [
        PREP_PLUGIN if "run-tests.sh" in cmds or "test-session.sh test" in cmds else None,
        PREP_WASM32 if "backends.sh wasm32" in cmds else None,
        PREP_FUZZ if "fuzz/build.sh" in cmds else None,
        prep_corpus("FNDSA_MULTI_CORPUS_BASE", "3 4 5 6 7 8 9") if "FNDSA_MULTI_CORPUS_BASE" in cmds else None,
        prep_corpus("FNDSA_MULTI_CORPUS", "10") if "${FNDSA_MULTI_CORPUS:?" in cmds else None,
    ]
    return " && ".join(f"({p})" for p in parts if p) or None


PREPARE = {t: prepare(m) for t, m in TASKS.items()}

if __name__ == "__main__":
    task = os.environ.get("FNDSA_MULTI_TASK", "t2")
    main(task, TASKS[task], prefix="2026-12-14-fndsa-multi")
