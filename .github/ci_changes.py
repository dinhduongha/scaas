# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Which CI jobs a run needs: one output per job, "true" when a changed path starts with one of its prefixes.

A push (to main), a change to .github/ (this script alone excepted: no job reads it, and its self-check below runs before
every selection), or a failed diff runs every job. Prefixes are the job's own directory plus every
directory its tests read (vectors, contracts, ua-rs for the wrappers); when in doubt a prefix is wider, never narrower.
`docs` runs on every pull request: it reads ids in code comments too.
A path no component test reads starts no component job, only `docs`: Markdown anywhere, and everything under a `runs/`
directory (evidence logs, one-off scripts, probe data: the owner's machine runs them, CI does not). A `runs/` file a test
does read is named in RUNS_READ with the jobs that read it.

A crate's integration test file (CRATE_TESTS) and a vector subdirectory whose readers are known (VECTORS_READ) start
exactly those jobs; every other one keeps the wide rule (every family, and every job that reads `smartcontracts/vectors/`
or `smartcontracts/`).

The jobs over `smartcontracts/evm/` that are not forge's (EVM_CLIENTS) leave out the EVM test files that none of their code
reads: EVM_UNREAD lists them, and the self-check computes from the code itself that none is read. A path not listed there
starts every one of these jobs.

A group is forced on, whatever the paths, by a pull-request label `ci-full-<group>` / `ci-full` (env LABELS, a JSON list)
or by a manual run (workflow_dispatch, env FULL = the chosen `ci-full-<group>` / `ci-full`); such a manual run has no
diff, so it runs only that group plus `docs`. A manual run with FULL = `auto` diffs the branch from the merge base of
env DISPATCH_BASE (default `origin/dev`, fetched from origin if absent) and HEAD and selects as a pull request would; a
base that does not resolve runs every job.
"""

import collections
import fnmatch
import functools
import json
import os
import re
import subprocess

# Each on-chain family: its own directory, the shared build/test scripts and the cross-language vectors.
SC = ["smartcontracts/scripts/", "smartcontracts/vectors/"]
# the root rust-toolchain.toml: the one Rust toolchain of every crate (ARCH-POS-0012)
RT = ["rust-toolchain.toml"]
# ua-rs and every crate it builds (ua-rs-sign T18): scaas-ct, zether-prover (the Zether facade), pqz-ffi, pqzl, pqz-stmt, Ligero
# and the parameter sets (the PQZ facade, MD-5); a job over ua-rs reads them all; vendor/ (the third-party sources it builds:
# falcon-rs 0.4.0 `round3` and the 0.3.1 it re-exports, every target, CLI-UAL-0066) and scripts/vendor.sh, which installs and checks it (ARCH-POS-0024)
VENDOR = ["vendor/", "scripts/vendor.sh"]
UARS = (
    [
        "clients/ua-rs/",
        "clients/scaas-ct/",
        "clients/zether-prover/",
        "pqz-core/ffi/",
        "pqz-core/pqzl/",
        "pqz-core/stmt/",
        "pqz-core/pqzh/",
        "pqz-core/params/",
    ]
    + VENDOR
    + RT
)
# the profile store (owner 2026-11-27): its own crate, a dependency of the SDK (feature `user-profile`); every job over the SDK
# reads it
PROFILE = ["clients/scaas-profile/"]
# the QR payloads' format core (CLI-QR-0001): its own crate, a dependency of the SDK; every job over the SDK reads it
QR = ["clients/scaas-qr/"]
# the pool's storage-word layout a wrapper's state reader reads (zether-pool L3 Task 25)
NAMESPACES = "smartcontracts/evm/test/v2/layout/namespaces.json"
# the jobs whose tests read smartcontracts/vectors/zether-pool/ through a signer wrapper (zether-pool L3 Task 25)
ZPOOL_WRAPPERS = ["ua-c", "ua-py", "ua-go", "ua-cs", "ua-cxx", "ua-qt", "ua-dart-frb"]

JOBS = {
    # contract-evm's output also starts contract-evm-build and contract-evm-release; contract-evm-pins has its own (below)
    "contract-evm": ["smartcontracts/evm/"]
    + SC
    + ["pqz-core/params/", "pqz-core/nethermind/chain/", "scripts/size_gate.py", "scripts/evm_libs.sh"]
    # the router's SDK gas row, which PqzPoolGas's exclusion row reads (Fable G-3)
    + ["clients/scaas-sdk/gas/reference/GovernanceRouter.json"]
    # test_pool_ceilings.py and ragequitfit.py self-test (contract-evm-build) and what they read outside the paths above
    + [
        f"pqz-core/nethermind/{f}"
        for f in (
            "pool_ceilings.py",
            "test_pool_ceilings.py",
            "pool-ceilings.json",
            "pool-prices.json",
            "pool-evm-bounds/bounds.json",
            "corpus.py",
            "calibrate.sh",
        )
    ]
    + VENDOR,
    "contract-soroban": ["smartcontracts/soroban/"] + SC + RT,
    "contract-solana": ["smartcontracts/solana/"] + SC + RT,
    "contract-near": ["smartcontracts/near/"] + SC + RT,
    "contract-algorand": ["smartcontracts/algorand/"] + SC,
    # smartcontracts/move/ holds only aptos/ and sui/, nothing shared; a shared file there gets its prefix in both
    "contract-aptos": ["smartcontracts/move/aptos/"] + SC,
    "contract-sui": ["smartcontracts/move/sui/"] + SC,
    "contract-cosmos": ["smartcontracts/cosmos/"] + SC + RT,
    "contract-ton": ["smartcontracts/ton/"] + SC,
    # its e2e builds the reference verifier and pqz-ffi's prover, and starts them; what those two build has its own jobs
    # its test reads the jobs the SDK posts
    "node": ["scaas-node/", "clients/ua-rs/", "clients/scaas-rpc/", "smartcontracts/"]
    + ["clients/scaas-sdk/tests/data/gateway_ops/"]
    + ["scaas-pqz-verifier/", "pqz-core/ffi/"]
    + VENDOR
    + RT,
    # the network crate and the depth scan it takes from ua-rs (json); its tests read the verdict exchange's fixture through the
    # SDK's verifier double (VWF-0011)
    "scaas-rpc": [
        "clients/scaas-rpc/",
        "clients/ua-rs/",
        "clients/scaas-sdk/tests/common/fake_verifier.rs",
        "smartcontracts/vectors/pqz/verdict_wire.json",
    ]
    + VENDOR
    + RT,
    # the reference PQZ verifier (off-chain, its own binary): its crate, scaas-rpc, pqz-ffi / pqz-offchain and what they build
    # (owner 2026-11-28: its dependency policy runs in CI)
    # its tests hold its errors and its typed structs to the contracts' sources, and a slot to the pinned layout, and read the
    # requests the SDK makes
    "scaas-pqz-verifier": [
        "scaas-pqz-verifier/",
        "clients/scaas-rpc/",
        "clients/scaas-sdk/tests/data/verdict_requests/",
        "smartcontracts/vectors/pqz/",
        "smartcontracts/evm/src/confidential/IConfidentialToken.sol",
        "smartcontracts/evm/src/pqz/IPqzSecondAuditor.sol",
        "smartcontracts/evm/src/pqz/IPqzTaxedPayment.sol",
        "smartcontracts/evm/src/pqz/IPqzToken.sol",
        "smartcontracts/evm/src/pqz/pool/",
        "smartcontracts/evm/src/ua/IUARegistry.sol",
        "smartcontracts/evm/src/ua/UAKinds.sol",
        "smartcontracts/evm/test/v2/layout/",
    ]
    + UARS,
    "docs": [""],
    "clientkeys": ["clients/clientkeys/", "smartcontracts/", "scaas-node/src/"] + VENDOR,
    # the directories the pqz job builds and tests (pqzl, ffi, stmt, pqzh/ligero, params, fuzz); pqz-core/nethermind/ (chain
    # scripts, the C# plugin), artifact/, glic/, research/, runs/ and the top-level gate scripts are run on the owner's machine,
    # except the price checker's and the ML-DSA rows' files listed below
    "pqz": [
        "pqz-core/pqzl/",
        "pqz-core/ffi/",
        "pqz-core/stmt/",
        "pqz-core/pqzh/",
        "pqz-core/params/",
        "pqz-core/fuzz/",
        "pqz-core/gate-controls.sh",
        "smartcontracts/vectors/pqz/",
        # the Falcon vector file (fndsa-precompile FP-7): fndsa-vectors --check, check.py and pqz-ffi's tests read it
        "smartcontracts/vectors/fndsa/",
        # the price checker and what its test runs (FP-10), the ML-DSA calibration rows and their generator (FP-7)
        "pqz-core/nethermind/pq_price.py",
        "pqz-core/nethermind/test_pq_price.py",
        "pqz-core/nethermind/calibrate.sh",
        "pqz-core/nethermind/chain/add-schedule.py",
        # the chain scripts' self-checks and the provisional schedules against the sets' ids (FP-4; final L0 + L1 review D-3)
        "pqz-core/nethermind/chain/patch-chainspec.py",
        "pqz-core/nethermind/chain/provisional-rows.py",
        "pqz-core/nethermind/chain/check-provisional-ids.py",
        # plan 2026-12-13-fndsa-multi-l01 Task 20 (spec §9 item 21): copy.sh init's genesis step and the on-chain copy's
        # genesis writer, whose --check (the placeholder refusal) runs in the same step
        "pqz-core/nethermind/chain/copy-genesis.py",
        # that --check runs test_local_chain.py too, which runs the three others
        "pqz-core/nethermind/chain/test_local_chain.py",
        "smartcontracts/evm/script/onchain/matrix.sh",
        "pqz-core/nethermind/chain/local-chain.sh",
        "pqz-core/nethermind/chain/copy.sh",
        # the rows it compares with the local chains' genesis, and the reset genesis both come from
        "pqz-core/nethermind/chain/scaas-testnet/genesis.json",
        "smartcontracts/evm/chain-uids.json",
        "smartcontracts/evm/script/onchain/copygen.py",
        "pqz-core/nethermind/chain/engine-pqz",
        "pqz-core/nethermind/Nethermind.Pqz/PqzSetIds.cs",
        # what fndsa-vectors --check regenerates verify.json from (FP-7)
        "smartcontracts/vectors/ua/pq_external.json",
        "smartcontracts/vectors/ua/rs_signatures.json",
        "pqz-core/nethermind/mldsa_rows.mjs",
        "pqz-core/nethermind/mldsa-rows.json",
        # the @noble/post-quantum version mldsa_rows.mjs --check regenerates with
        "clients/clientkeys/package-lock.json",
        # fndsa512-multi (spec CTR-PQZ-0055, plan 2026-12-13-fndsa-multi-l01 Task 10): gate.sh's step fndsa-multi
        # (backends.sh gate: the lock and source checks, the crate's tests, every back-end, wasm32) and its fuzz target
        "pqz-core/fndsa-multi/",
        "smartcontracts/vectors/fndsa-multi/",
        "scripts/aerie_lock_check.py",
    ]
    + VENDOR
    + RT,
    # fndsa512-multi on AArch64 (plan 2026-12-13-fndsa-multi-l01 Task 9; owner 2026-12-14): the crate, the patch files of
    # the Aerie and Akita it builds, the vendor script, the vectors it reads
    "fndsa-multi-arm64": [
        "pqz-core/fndsa-multi/",
        "vendor/aerie-49b6c21",
        "vendor/akita-e023b6a",
        "scripts/vendor.sh",
        "smartcontracts/vectors/fndsa-multi/",
    ]
    + RT,
    # the Nethermind plugin's suite (run-tests.sh) at the four sets: the plugin, the library it loads and what that builds,
    # the set parameters, the vectors its corpus reads
    "nethermind-plugin": [
        "pqz-core/nethermind/",
        "pqz-core/pqzl/",
        "pqz-core/pqzh/",
        "pqz-core/stmt/",
        "pqz-core/ffi/",
        "pqz-core/params/sets/",
        "smartcontracts/vectors/pqz/",
        # FNDSA_MULTI (plan 2026-12-13-fndsa-multi-l01 Task 13): the library builds the crate; the tests read its vectors
        "pqz-core/fndsa-multi/",
        "smartcontracts/vectors/fndsa-multi/",
    ]
    + RT,
    "zether-prover": ["clients/zether-prover/", "clients/scaas-ct/", "smartcontracts/evm/", "smartcontracts/vectors/"]
    + VENDOR
    + RT,
    # secret_mul's own tests (ua-rs-sign T3c; T15o closes the gap T20 found: ua-rs and zether-prover only build the crate)
    "scaas-ct": ["clients/scaas-ct/"] + RT,
    # the user-profile cell's no-signing gate (CLI-UPR-0032) reads scaas-profile's graph too
    "ua-rs": UARS + ["smartcontracts/"] + PROFILE,
    # the Falcon gate in wasm32 (CLI-UAL-0066, Fable audit FR-4): tests/fndsa/wasm over ua-rs and the vectors it compiles in
    "ua-rs-fndsa-wasm": UARS + ["smartcontracts/vectors/"],
    "ua-cxx": ["clients/ua-cxx/", "clients/ua-c/", "smartcontracts/vectors/", NAMESPACES] + UARS,
    # the pool's state reader (zether-pool L3 Task 25) reads the pinned layout of the pool's storage words
    "ua-c": ["clients/ua-c/", "smartcontracts/vectors/", NAMESPACES] + UARS,
    "ua-qt": [
        "clients/ua-qt/",
        "clients/ua-cxx/",
        "clients/ua-c/",
        "smartcontracts/vectors/",
        "smartcontracts/near/",
        "smartcontracts/algorand/",
        NAMESPACES,
    ]
    + UARS,
    # ua-py, ua-go, ua-cs load libscaas_ua_c (the wallet surface, MD-3): the job builds clients/ua-c first
    "ua-py": ["clients/ua-py/", "clients/ua-c/", "smartcontracts/vectors/", NAMESPACES] + UARS,
    "ua-go": ["clients/ua-go/", "clients/ua-c/", "smartcontracts/vectors/", "smartcontracts/evm/"] + UARS,
    "ua-cs": ["clients/ua-cs/", "clients/ua-c/", "smartcontracts/vectors/", NAMESPACES] + UARS,
    # clients/ua-dart: test/pool_test.dart's signing path reads its digests (zether-pool L3 Task 25b)
    "ua-dart-frb": ["clients/ua-dart-frb/", "clients/ua-c/", "clients/ua-dart/", "smartcontracts/vectors/", NAMESPACES]
    + UARS,
    # every lockfile over ua-rs (cargo tree --locked); cargo deny and cargo audit of ua-rs, ua-c, zether-prover (clients/ua-rs/deny.toml);
    # cargo check of the crates no other job compiles, two of them outside the paths below
    "ua-deps": [
        "clients/",
        "smartcontracts/evm/script/pqz/wallet/",
        "pqz-core/nethermind/fresh-proofs/",
        "pqz-core/params/",
        "pqz-core/ffi/",
        "pqz-core/pqzl/",
        "pqz-core/stmt/",
        "pqz-core/pqzh/",
        "scaas-node/Cargo.toml",
        "scaas-node/Cargo.lock",
    ]
    + VENDOR
    + RT,
    "ua-dart": ["clients/ua-dart/", "smartcontracts/vectors/", "smartcontracts/evm/"],
    # the profile store over ua-rs (owner 2026-11-27): its own crate and the vectors it reads (profile/items.json)
    "scaas-profile": PROFILE + ["smartcontracts/vectors/"] + UARS,
    # the SDK (plan T20) and what it builds: ua-rs, scaas-rpc, zether-prover, pqz-core's crates, the vectors and gas tables it reads
    "scaas-sdk": [
        "clients/scaas-sdk/",
        "clients/scaas-rpc/",
        "clients/zether-prover/",
        "clients/scaas-ct/",
        "smartcontracts/vectors/",
        # the storage layout its slot tests are pinned to
        "smartcontracts/evm/test/v2/layout/namespaces.json",
        # the forge measurement its gas tests read (sampled_end_to_end_check, the BLS-multi rows) and the rule table the
        # reference generator splits by (gas/generate.py --check, ARCH-POS-0041)
        "smartcontracts/evm/test/vectors/sdk_gas/",
        "smartcontracts/evm/test/vectors/sdk_gas_map.json",
        # the forge files whose `_row(...)` pins generate.py --check reads (inputs.json `forge`; follow-up FC-2)
        "smartcontracts/evm/test/pqchat/PqChatGas.t.sol",
        "smartcontracts/evm/test/ua/UAVerifyOnlyGas.t.sol",
    ]
    + PROFILE
    + QR
    + UARS,
    "scaas-sdk-wasm": ["clients/scaas-sdk/", "clients/scaas-rpc/"] + PROFILE + QR + UARS,
    # the CLI `scaas` (plan T22) over the SDK: what the SDK builds, and its own crate
    "scaas-cli": [
        "clients/scaas-cli/",
        "clients/scaas-sdk/",
        "clients/scaas-rpc/",
        "clients/zether-prover/",
        "clients/scaas-ct/",
        "smartcontracts/vectors/",
        "smartcontracts/evm/test/v2/layout/namespaces.json",
    ]
    + PROFILE
    + QR
    + UARS,
    # the terminal front-end (scaas-tui plan T1) over the SDK: what the SDK builds, pqvault-core (feature `pqvault`),
    # pqchat-core (feature `pqchat`, plan T14 part C; its tests/common is the session tests' world, part B2), the Matrix
    # client and its transport trait (feature `pqchat`, part B1), its own crate
    "scaas-tui": [
        "clients/scaas-tui/",
        "clients/pqvault-core/",
        "clients/pqchat-core/",
        "clients/scaas-matrix/",
        "clients/pqchat-transport/",
        "clients/scaas-sdk/",
        "clients/scaas-rpc/",
        "clients/zether-prover/",
        "clients/scaas-ct/",
        "smartcontracts/vectors/",
    ]
    + PROFILE
    + QR
    + UARS,
    # PqVault's app core (plan V10) over the SDK: what the SDK builds, and its own crate
    "pqvault-core": [
        "clients/pqvault-core/",
        "clients/scaas-sdk/",
        "clients/scaas-rpc/",
        "clients/zether-prover/",
        "clients/scaas-ct/",
        "smartcontracts/vectors/",
    ]
    + PROFILE
    + QR
    + UARS,
    # PqChat's app core (pqchat-core plan T2, CLI-PQC-0001) over the SDK: the same inputs as pqvault-core's, and its own crate
    "pqchat-core": [
        "clients/pqchat-core/",
        "clients/pqchat-transport/",
        "clients/scaas-sdk/",
        "clients/scaas-rpc/",
        "clients/zether-prover/",
        "clients/scaas-ct/",
        "smartcontracts/vectors/",
    ]
    + PROFILE
    + QR
    + UARS,
    # the QR format core alone: its crate and the rows it reads
    "scaas-qr": QR + ["smartcontracts/vectors/qr/"] + RT,
    "keystore-vectors": ["clients/scaas-sdk/", "clients/clientkeys/", "smartcontracts/vectors/keystore/"]
    + PROFILE
    + QR
    + UARS,
    # the Matrix client crate (CLI-MTX-0001): its own crate, the trait crate it implements and pqchat-core (whose e2e helper its
    # e2e includes); no SDK input, it has none
    "scaas-matrix": ["clients/scaas-matrix/", "clients/pqchat-transport/", "clients/pqchat-core/"] + RT,
    # ARCH-POS-0013 (ua-rs-sign T15c2): no test feature in a production artifact; every manifest that can reach scaas-ua,
    # zether-prover or pqz-ffi
    "test-features": ["clients/", "pqz-core/ffi/", "scaas-node/Cargo.toml", "scripts/check_test_features.py"]
    + VENDOR
    + RT,
}
# contract-evm-pins reads what contract-evm reads, and three client directories that no other forge job reads (owner
# 2026-12-27): clients/clientkeys, through which its e2e.py --self-test builds its messages (follow-up FF-2), and
# clients/ua-rs with clients/zether-prover, of which its last step builds zether_pool_history, the prover of state.json;
# gen_poseidon_sol.py --check reads the latter's gen_poseidon.py
PINS_ONLY = ["clients/clientkeys/", "clients/ua-rs/", "clients/zether-prover/"]
JOBS["contract-evm-pins"] = JOBS["contract-evm"] + PINS_ONLY
# ci-full-<group>: the jobs a label or a manual run forces on; ci-full: every job.
GROUPS = {
    "ci-full-contracts": [j for j in JOBS if j.startswith("contract-")],
    "ci-full-node": ["node", "scaas-rpc", "scaas-pqz-verifier"],
    "ci-full-clients": [
        "clientkeys",
        "zether-prover",
        "scaas-ct",
        "test-features",
        "keystore-vectors",
        "scaas-cli",
        "scaas-tui",
        "pqvault-core",
        "pqchat-core",
        "scaas-profile",
        "scaas-qr",
        "scaas-matrix",
    ]
    + [j for j in JOBS if j.startswith("scaas-sdk")]
    + [j for j in JOBS if j.startswith("ua-")],
    "ci-full-pqz": ["pqz", "fndsa-multi-arm64"],
    "ci-full": list(JOBS),
}


SELF = ".github/ci_changes.py"


def diff_paths(base, cwd=None):
    """The paths changed from `base` to HEAD, or None (run everything): a failed diff or a change under .github/ but
    SELF. A moved file counts at both paths (--no-renames: with rename detection `--name-only` names only the new one)."""
    cmd = ["git", "diff", "--no-renames", "--name-only", "-z", base, "HEAD"]  # -z: a non-ASCII name comes unquoted
    r = subprocess.run(cmd, check=False, capture_output=True, text=True, cwd=cwd)
    if r.returncode != 0:
        return None
    paths = [p for p in r.stdout.split("\0") if p]
    return None if any(p.startswith(".github/") and p != SELF for p in paths) else paths


def changed():
    """The pull request's paths, or None: run everything."""
    if os.environ.get("EVENT") != "pull_request" or not os.environ.get("BASE"):
        return None
    return diff_paths(os.environ["BASE"])


def merge_base(ref, cwd=None):
    """`git merge-base ref HEAD`; an `origin/<branch>` not here is fetched once; None if it does not resolve."""
    if not ref or ref.startswith("-"):
        return None
    for fetch in (False, True):
        if fetch:
            if not ref.startswith("origin/"):
                return None
            b = ref[len("origin/") :]
            spec = f"+refs/heads/{b}:refs/remotes/origin/{b}"
            subprocess.run(
                ["git", "fetch", "--quiet", "--no-tags", "origin", spec], check=False, capture_output=True, cwd=cwd
            )
        r = subprocess.run(["git", "merge-base", ref, "HEAD"], check=False, capture_output=True, text=True, cwd=cwd)
        if r.returncode == 0:
            return r.stdout.strip()
    return None


def auto_paths(ref, cwd=None):
    """A manual run with FULL = auto: the paths from merge-base(ref, HEAD) to HEAD (as a pull request on ref would
    see them), or None: run everything."""
    mb = merge_base(ref, cwd)
    return None if mb is None else diff_paths(mb, cwd)


# the runs/ files a CI test reads (found by grep of the tests for reads of runs/ paths, 2026-11-04), with the jobs reading them
RUNS_READ = {
    "smartcontracts/evm/runs/2026-10-27-metatx-split-node-floor.txt": [
        "node"
    ],  # guard.rs erc1271_floor_covers_forge_minimum
    # CLI-UPR-0032: the ua-rs job's user-profile cell runs it (no signing symbol in the user-profile rlib)
    "clients/ua-rs/runs/2026-11-27-key-handles-nm.py": ["ua-rs"],
    # plan 2026-12-13-fndsa-multi-l01 Task 23 (owner ruling 2026-12-16): the three calibration passes and the eight-row file
    # built from them, which the plugin's test of the installed schedule reads (Installed_schedule_activates_fndsa_multi)
    **{
        f"pqz-core/nethermind/runs/2026-12-16-calib-fndsa-multi-23b-pass{i}-fndsa-multi-engine-pqz.json": [
            "nethermind-plugin"
        ]
        for i in (1, 2, 3)
    },
    "pqz-core/nethermind/runs/2026-12-16-calib-fndsa-multi-23b-max-of-passes-1-3-engine-pqz.json": [
        "nethermind-plugin"
    ],
    # the taxed payments' calibration (ops 16 and 17): Installed_schedule_starts_with_pool reads its prices
    "pqz-core/nethermind/runs/2026-12-26-tax-n2304-kmax4096-prices.json": ["nethermind-plugin"],
    # and the second auditor's (ops 18 to 22 and its op 5)
    "pqz-core/nethermind/runs/2026-12-31-aud2-n2304-kmax4096-prices-held.json": ["nethermind-plugin"],
    # contract-evm-pins runs it (the step "gas tests behind a flag")
    "runs/2026-12-22-zether-tax-local-chain.py": ["contract-evm-pins"],
    # the calibrated pool schedule per set: the pool tests' op 12 / 13 stand-in prices it (PqzPoolPrecompile, PqzPoolGas),
    # so every pool gas pin, the REST checks and the exclusion row read it (Fable G-3); contract-evm-release follows
    # contract-evm's output
    **{
        f"pqz-core/nethermind/runs/2026-12-13-t13-pool-{s}-engine-pqz.json": ["contract-evm"]
        for s in ("n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384")
    },
}


# vector subdirectories whose readers are known, with the jobs reading them (found by grep of every job's sources and of
# the branches adding them, 2026-12-06); a path under one starts exactly these jobs (and docs), not every family nor
# every job over `smartcontracts/`. Every other vector subdirectory keeps the wide rule (when in doubt wider).
# pqz-pool: forge's pool tests and gen_set.py --check (contract-evm), the pqz job (generator --check, pqz_kat --pool,
# pqzh tests), clientkeys (its pool rows), and every job that compiles pqz-ffi: its build.rs embeds the pool self-test
# rows (selftest.json and its proofs). zether-pool: forge's pool tests (contract-evm), the zether-prover job
# (tests/vectors.rs, the pool crate's generator --check and its wasm KAT smoke), clientkeys (its derivation, delivery and
# typed rows, plan 2026-12-09-zether-anonymity-l3 Tasks 4-7), ua-rs (the pool facade's row readers, Tasks 2, 4, 8) and
# the signer wrappers' pool readers (Task 25: ua-c and each wrapper over it or over ua-rs, ZPOOL_WRAPPERS), ua-dart
# (typed.json), ua-rs-fndsa-wasm (derivations.json and delivery.json compiled into its wasm32 readers) and scaas-sdk (its
# readers of the pool's rows, plan 2026-12-09-zether-anonymity-l4 Task 3; so the binding cells too).
# tax (rule.json, envelope.json; plans 2026-12-22-pqz-taxed-payment and 2026-12-22-zether-taxed-payment): the jobs of every
# reader the two plans give the files, those not written yet too: the pqz job (pqzl, pqz-ffi), clientkeys (the generator's
# --check), zether-prover, forge's taxed tests, ua-rs and the signer wrappers over it, the SDK and the node.
# The node's e2e starts pqz-ffi's binaries and reads no pool row: a change of the rows alone stays with the other builders.
FFI_BUILDERS = [j for j, prefixes in JOBS.items() if "pqz-core/ffi/" in prefixes and j != "node"]
# the jobs whose own tests read smartcontracts/vectors/pqz-pool/, named apart from pqz-ffi's builders (P-27): ua-rs since
# pqz-pool L3 Task 1 (tests/pqz_pool_seeds.rs reads every pool set's seeds.json and hash rows); the signer wrappers' pool
# readers (Tasks 22, 23), ua-dart (Task 23b) and the wasm32 readers, which compile the rows in (Task 24)
PQZ_POOL_READERS = ["contract-evm", "pqz", "clientkeys", "ua-rs", "ua-rs-fndsa-wasm", "ua-dart"] + ZPOOL_WRAPPERS
VECTORS_READ = {
    "smartcontracts/vectors/pqz-pool/": PQZ_POOL_READERS + [j for j in FFI_BUILDERS if j not in PQZ_POOL_READERS],
    "smartcontracts/vectors/zether-pool/": [
        "contract-evm",
        "zether-prover",
        "clientkeys",
        "ua-rs",
        "ua-rs-fndsa-wasm",
        "ua-dart",
        # zether-pool L4 Task 3: the SDK's readers of the pool's rows (src/confidential/pool_rows_tests.rs)
        "scaas-sdk",
    ]
    + ZPOOL_WRAPPERS,
    "smartcontracts/vectors/tax/": [
        "contract-evm",
        "pqz",
        "clientkeys",
        "zether-prover",
        "ua-rs",
        "ua-dart",
        "scaas-sdk",
        "node",
    ]
    + ZPOOL_WRAPPERS,
    # chain_uid.json and its generator (NET-ALL-0022): forge's ChainUidKat and the deploy scripts' tests (contract-evm), the two
    # Rust readers (tests/chain_uid.rs) and the SDK's (tests/family_words.rs); no family's own test and no wrapper reads it
    "smartcontracts/vectors/chainuid/": ["contract-evm", "ua-rs", "zether-prover", "scaas-sdk"],
}
# a crate's own integration tests: `clients/<crate>/tests/<name>.rs` is compiled by that crate's job alone (test-features reads the
# feature graph of its tests). The directories beside them (`support/` is included by the SDK, pqchat-core and the node, `fndsa/` by ua-rs-fndsa-wasm) keep the wide rule.
CRATE_TESTS = {
    "clients/ua-rs/tests/": ["ua-rs", "test-features"],
    "clients/zether-prover/tests/": ["zether-prover", "test-features"],
}


# EVM test files a client's or the node's job does not read (owner 2026-12-29: a change of the gas pins started ua-rs's cells
# and the node): (directory, the jobs it no longer starts, the files under it that one of them does read). `evm_reads` below
# holds the list to the code at every run; what is not listed keeps the prefix rule of JOBS.
EVM_CLIENTS = ("ua-rs", "ua-go", "ua-dart", "zether-prover", "node", "clientkeys")
# script/DeployBase.sol, which the node's e2e runs, reads these two pin files before it sends a creation
_DEPLOYS = ("node",)
_NO_DEPLOY = tuple(j for j in EVM_CLIENTS if j not in _DEPLOYS)
EVM_UNREAD = [
    *(
        (f"smartcontracts/evm/test/{d}/", EVM_CLIENTS, ())
        for d in (
            "as/invariant",
            "common",
            "confidential",
            "factory",
            "fork",
            "gas",
            "gas8037",
            "metatx/helpers",
            "modules",
            "pqchat",
            "pqvault",
            "pqz/invariant",
            "pqz/pool",
            "pqzh",
            "research/pool",
            "vectors/pqz-pool-bounds",
            "wrap",
            "zether/pool/harness",
        )
    ),
    ("smartcontracts/evm/test/as/confidential/", EVM_CLIENTS, ("ZetherRegFixture.sol",)),
    ("smartcontracts/evm/test/governance/", EVM_CLIENTS, ("GovRouterTypehash.t.sol",)),
    ("smartcontracts/evm/test/zether/pool/", EVM_CLIENTS, ("PoolSecondAuditorGas.t.sol", "PoolWithdrawTaxGas.t.sol")),
    ("smartcontracts/evm/test/vectors/pqz-pool-gas/", _NO_DEPLOY, ()),
    ("smartcontracts/evm/test/vectors/sdk_gas/", _NO_DEPLOY, ()),
    ("smartcontracts/evm/test/vectors/sdk_gas/", _DEPLOYS, ("ZetherToken.json",)),
]


# The jobs that name the EVM files they read one by one in JOBS, and the crate whose tests read them (the crates under it have
# jobs of their own). The self-check computes the reads of the tests CI runs; an #[ignore]d test is a local gate.
EVM_NAMED = {
    "scaas-pqz-verifier": "scaas-pqz-verifier/",
    "scaas-cli": "clients/scaas-cli/",
    "pqchat-core": "clients/pqchat-core/",
    "pqvault-core": "clients/pqvault-core/",
}


def evm_unread(p):
    """The jobs that EVM_UNREAD says do not read `p`."""
    return {j for d, js, but in EVM_UNREAD if p.startswith(d) and p[len(d) :] not in but for j in js}


# Markdown a job reads (fndsa-precompile FP-15): the vendoring records of falcon-rs, pqz-ffi's path dependency, whose
# core group the pqz job installs and checks; Aerie's, whose tables of allowed lock differences aerie_lock_check.py reads
# (CTR-PQZ-0049, in the pqz job's fndsa512-multi step); the specs whose tables a component's test compares with its code (pull
# request 233 changed one, ran the docs job alone and left the SDK's suite red in dev); matched before the Markdown rule
_SPECS = "docs/superpowers/specs/"
MD_READ = {
    "vendor/falcon-rs-*.VENDORED.md": ["pqz"],
    "vendor/aerie-49b6c21.VENDORED.md": ["pqz"],
    f"{_SPECS}2026-11-30-pqz-anonymity-sdk.md": ["scaas-sdk"],
    f"{_SPECS}2026-11-30-pqz-anonymity-contract.md": ["clientkeys"],
    f"{_SPECS}2026-12-22-pqz-pool-taxed-payment.md": ["clientkeys"],
    f"{_SPECS}2026-11-17-pqchat-core.md": ["pqchat-core"],
}


def docs_named():
    """The files of docs/ a component's code names in a string, outside its comments."""
    dirs = [
        ":(glob)clients/**",
        ":(glob)scaas-*/**",
        "pqz-core",
        "smartcontracts",
        ":!*legacy/*",
        ":!*.md",
        ":!*.txt",
        ":!*.json",
    ]
    cmd = ["git", "grep", "-hIE", r"docs/[A-Za-z0-9_./-]+\.md[\"'`]", "--", *dirs]
    out = subprocess.run(
        cmd, cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))), capture_output=True, text=True
    )
    lines = [ln for ln in out.stdout.splitlines() if not _COMMENT.match(ln)]
    return {m for ln in lines for m in re.findall(r"""["'`/}](docs/[\w./-]+\.md)["'`]""", ln)}


def readers(p):
    """The jobs a path names exactly (RUNS_READ, MD_READ, CRATE_TESTS, VECTORS_READ; () for a path no test reads), or None: the prefix
    rule. A path that starts contract-evm starts contract-evm-pins too."""
    js = named_readers(p)
    return [*js, "contract-evm-pins"] if js and "contract-evm" in js else js


def named_readers(p):
    """`readers` as the tables give it."""
    if p in RUNS_READ:
        return RUNS_READ[p]
    md = next((js for pat, js in MD_READ.items() if fnmatch.fnmatchcase(p, pat)), None)
    if md is not None:
        return md
    if not read_by_tests(p):
        return ()
    d, _, name = p.rpartition("/")
    if name.endswith(".rs") and f"{d}/" in CRATE_TESTS:
        return CRATE_TESTS[f"{d}/"]
    return next((js for d, js in VECTORS_READ.items() if p.startswith(d)), None)


def read_by_tests(p):
    """False for a path no component test reads: Markdown, or anything under a `runs/` directory not in RUNS_READ."""
    if p.endswith(".md"):
        return False
    return not ("/runs/" in f"/{p}")


def needed(paths, forced=()):
    """paths None: every job. forced: group names (labels or the manual choice) ORed in. `docs` (prefix '') sees every
    path; the other jobs only the paths a test reads."""
    on = {j for g in forced for j in GROUPS.get(g, ())}
    code = None if paths is None else [p for p in paths if readers(p) is None]
    read = set() if paths is None else {j for p in paths for j in readers(p) or ()}
    return {
        job: paths is None
        or job in on
        or job in read
        or any(
            p.startswith(x) and job not in evm_unread(p) for p in (paths if job == "docs" else code) for x in prefixes
        )
        for job, prefixes in JOBS.items()
    }


# the bindings (plan T20, T20b-T20h): one matrix cell per language enabled in clients/scaas-sdk/bindings/langs (owner
# 2026-11-22, decisions CLI-SDK-0033 (102)). A change under bindings/<lang>/ needs that language's cell only; a change to what
# every cell builds or reads (the SDK, ffi, lib.sh, the shared rows, the list itself, scaas-rpc, the vectors, ua-rs and its
# crates) and the generator under runs/ need every enabled cell; a language left out has no cell.
BINDINGS = "clients/scaas-sdk/bindings/"
BIND_SHARED = ["clients/scaas-sdk/", "clients/scaas-rpc/", "smartcontracts/vectors/"] + PROFILE + QR + UARS
BIND_RUNS = ["clients/scaas-sdk/runs/2026-11-17-scaas-sdk-gen.sh"]


def _langs_module():
    import importlib.util

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    spec = importlib.util.spec_from_file_location("langs", os.path.join(root, BINDINGS, "langs.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


LANGS = _langs_module()


def bind_cells(paths, forced=(), langs=None):
    """The enabled languages (the list's order) whose cell the paths need; paths None or a ci-full / ci-full-clients group:
    every enabled one."""
    langs = LANGS.enabled(LANGS.FILE.read_text()) if langs is None else langs
    if paths is None or any(g in ("ci-full", "ci-full-clients") for g in forced):
        return list(langs)
    on = set()
    for p in paths:
        own = p[len(BINDINGS) :].split("/", 1) if p.startswith(BINDINGS) else []
        if p in BIND_RUNS:
            on |= set(langs)
        elif readers(p) is not None:  # a runs/ file, Markdown, or a vector subdirectory with known readers
            on |= set(langs) if "scaas-sdk" in readers(p) else set()
        elif len(own) == 2 and own[0] in LANGS.KNOWN:  # a language's own directory
            on |= {own[0]} & set(langs)
        elif any(p.startswith(x) for x in BIND_SHARED):
            on |= set(langs)
    return [lang for lang in langs if lang in on]


# --- what a job of EVM_CLIENTS reads of smartcontracts/evm, computed from its code (the self-check of EVM_UNREAD) ---
EVM = "smartcontracts/evm/"
# the code a job builds or runs; a Python or shell script counts where a step, a script or a program that starts one names it
EVM_ROOTS = (".rs", ".go", ".dart", ".js", ".mjs", ".ts", ".c", ".h")
EVM_SCRIPTS = (".py", ".sh", ".mjs")
_COMMENT = re.compile(r"\s*(//|#(?!!?\[)|\*|/\*)")
_IN_EVM = re.compile(r"(?<![\w-])((?:test|script|src)/[\w./-]*|(?<=evm/)(?:test|script|src)(?![\w-]))")
_IMPORT = re.compile(r"""(?:from|import)\s+["'](\.[^"']+)["']""")
_SCRIPT = re.compile(r"[\w./-]*[\w-]\.(?:sh|py|mjs)(?![\w.])")
_STARTS = re.compile(r"Command::new|exec\.Command|execFile|spawn|Process\.run|subprocess")
_FORGE = re.compile(r"""["'`]forge["'`]|\bforge (?:build|test|script|create)\b""")
_WALKS = re.compile(r"rglob|os\.walk|\bwalk_?dir|filepath\.Walk|WalkDir|recursive: ?true|ls-files")
_TEST = re.compile(r"#\[(?:tokio::)?test\b")
_RS_FILE = re.compile(r"""(?:#\[path = |\binclude!\(\s*)"([^"]+\.rs)\"""")
_JOB_DIR = re.compile(r"(?:clients|pqz-core|scaas-[\w-]+)(?:/[\w-]+)*")


class EvmReads:
    """The files of smartcontracts/evm/ that a job's code names, wider rather than narrower: a path with test/, script/ or
    src/ in it (a directory: its files, and everything under it in code that walks directories), what a named Solidity file
    imports and names in turn, a test's .sol by its file name alone, a directory of test/vectors/ by its name as a part of a
    path, another file by its name and its directory's. Lines that are comments are left out."""

    def __init__(self, root="."):
        out = subprocess.run(["git", "ls-files", "-z"], cwd=root, check=True, capture_output=True, text=True).stdout
        self.root, self.files = root, set(filter(None, out.split("\0")))
        self.evm = {f[len(EVM) :] for f in self.files if f.startswith(EVM)}
        self.dirs, self.under, self.scripts = (collections.defaultdict(set) for _ in range(3))
        for f in self.files:
            for d in self._parents(f):
                self.dirs[d].add(f)
            if f.endswith(EVM_SCRIPTS) and "mutant" not in f:  # a mutant runner names every test; no such job runs one
                self.scripts[os.path.basename(f)].add(f)
        for f in self.evm:
            for d in self._parents(f):
                self.under[d].add(f)
        with open(os.path.join(root, ".github/workflows/ci.yml")) as f:
            jobs = f.read().split("\njobs:\n")[1]
        self.steps = dict(re.findall(r"^  ([\w-]+):\n((?:(?:    .*)?\n)+)", jobs, re.MULTILINE))
        self.look = functools.lru_cache(None)(self._look)

    @staticmethod
    def _parents(f):
        while f := os.path.dirname(f):
            yield f

    def _look(self, p):
        with open(os.path.join(self.root, p), errors="replace") as f:
            text = f.read()
        if p.endswith(".sol"):
            up = os.path.dirname(p[len(EVM) :])
            text += "\n" + "\n".join(os.path.normpath(os.path.join(up, i)) for i in _IMPORT.findall(text))
        return self.scan(text, script=p.endswith(EVM_SCRIPTS))

    def scan(self, text, script=False, step=False):
        """(the text without its comments, the scripts it runs, the paths in evm/ it names, it runs forge, it walks)"""
        s = "\n".join(line for line in text.split("\n") if not _COMMENT.match(line))
        runs, ran = script or step or bool(_STARTS.search(s)), set()
        for t in set(_SCRIPT.findall(s)) if runs else ():
            t = re.sub(r"^(\.{0,2}/)+", "", t)
            same = self.scripts.get(os.path.basename(t), set())
            # a step runs in some directory; code names a script from the root
            ran |= {f for f in same if f"/{f}".endswith(f"/{t}")} if step else {t} & same
        return (
            s,
            ran,
            {x.rstrip("./") for x in _IN_EVM.findall(s)},
            runs and bool(_FORGE.search(s)),
            bool(_WALKS.search(s)),
        )

    def of(self, job, more=""):
        """The files job's code names; `more`: a text taken as one more of its sources (the self-check's)."""
        steps = self.scan(self.steps[job], step=True)
        for line in steps[0].split("\n"):
            assert not re.search(r"\bforge (build|test)\b", line) or ".sol" in line, f"{job} builds all of evm: {line}"
        own = [p for p in JOBS[job] if not p.startswith("smartcontracts/")]
        own += [f"{d}/" for d in set(_JOB_DIR.findall(steps[0])) if d in self.dirs and d not in ("clients", "pqz-core")]
        skip = ("/legacy/", "/runs/", "/research/")
        src = [f for f in self.files if f.startswith(tuple(own)) and f.endswith(EVM_ROOTS)]
        queue = [steps, self.scan(more)] + [self.look(f) for f in src if not any(x in f"/{f}" for x in skip)]
        got, ran, texts = set(), set(), []
        while queue:
            s, scripts, paths, builds, walks = queue.pop()
            texts.append(s)
            queue += [self.look(f) for f in scripts - ran]
            ran |= scripts
            for x in paths:
                if x in self.evm:
                    if x not in got and x.endswith((".sol", *EVM_SCRIPTS)):
                        queue.append(self.look(EVM + x))
                    got.add(x)
                elif x in self.under and ("/" in x or walks):
                    hit = {f for f in self.under[x] if walks or os.path.dirname(f) == x}
                    queue += [self.look(EVM + f) for f in hit - got if builds and f.endswith(".sol")]
                    got |= hit
        s = "\n".join(texts)
        words, vectors = set(re.findall(r"[\w.-]+", s)), "test/vectors/"
        # a directory of vectors as a part of a path; followed by one file's name it is that file, taken above
        named = {
            d
            for d in {f.split("/")[2] for f in self.under[vectors[:-1]] if f.count("/") > 2}
            if re.search(rf"""["'`/]{re.escape(d)}(?:["'`]|/(?![\w-]+\.\w+["'`]))""", s)
        }
        for f in self.under["test"] - got:
            d, name = os.path.split(f)
            if name.endswith(".sol"):
                hit = name in words
            elif f.startswith(vectors) and f.count("/") > 2:
                hit = f.split("/")[2] in named
            else:
                hit = name in words and os.path.basename(d) in words
            if hit:
                got.add(f)
        return {EVM + f for f in got}

    def live(self, job, more=""):
        """The files of smartcontracts/evm/ that the tests CI runs in the crate of EVM_NAMED[job] name; `more` as in `of`. A
        file whose tests are all ignored is out, and one without a test that starts forge: the job has no forge."""
        assert "foundry" not in self.steps[job], f"{job} has forge: its #[ignore]d tests may run"
        queue = [
            f
            for f in self.files
            if f.startswith(EVM_NAMED.get(job, f"clients/{job}/")) and f.endswith(".rs") and "/runs/" not in f
        ]
        seen, helpers, texts = set(queue), set(), [(True, more)]
        while queue:
            f = queue.pop()
            s, _, _, builds, _ = self.look(f)
            tests, ignored = len(_TEST.findall(s)), s.count("#[ignore")
            if not tests and builds:
                helpers.add(os.path.basename(f)[: -len(".rs")])
                continue
            if tests and tests == ignored:
                continue
            texts.append((tests > 0, s))
            for x in _RS_FILE.findall(s):  # a module or a text of another crate
                x = os.path.normpath(os.path.join(os.path.dirname(f), x))
                if x in self.files and x not in seen:
                    seen.add(x)
                    queue.append(x)
        got = set()
        for has_test, s in texts:
            for h in helpers:  # else what the helper reads would be read by a test that runs
                assert not (has_test and re.search(rf"\b(?:common|super)::{h}\b", s)), f"{job}: a live test uses {h}"
            for x in {x.rstrip("./") for x in _IN_EVM.findall(s)} | set(re.findall(r"(?<=evm/)release-data", s)):
                if x in self.evm:
                    got.add(x)
                elif "/" in x:
                    got |= {f for f in self.under.get(x, ()) if os.path.dirname(f) == x}
                else:  # src alone: with a file's path below it, or a directory's, as a string of its own
                    for f in self.under.get(x, ()):
                        below = os.path.splitext(f[len(x) + 1 :])[0]
                        d = os.path.dirname(below)
                        if re.search(rf"""["/]{re.escape(below)}(?:\.\w+)?"|/{re.escape(d or chr(0))}/?\"""", s):
                            got.add(f)
        return {EVM + f for f in got}


def evm_unread_wrong(job, reads, files):
    """The files EVM_UNREAD says `job` does not read and `reads` holds."""
    return sorted(f for f in files if job in evm_unread(f) and f in reads)


def main():
    if os.environ.get("EVENT") == "workflow_dispatch" and os.environ.get("FULL") == "auto":
        paths, forced = auto_paths(os.environ.get("DISPATCH_BASE") or "origin/dev"), []
    elif os.environ.get("EVENT") == "workflow_dispatch":
        paths, forced = [""], [os.environ.get("FULL", "")]  # no diff: only `docs` (prefix '') and the chosen group
    else:
        paths, forced = changed(), json.loads(os.environ.get("LABELS") or "null") or []
    out = needed(paths, forced)
    cells = bind_cells(paths, forced)
    with open(os.environ.get("GITHUB_OUTPUT", "/dev/stdout"), "a") as f:
        for job, run in out.items():
            f.write(f"{job.replace('-', '_')}={'true' if run else 'false'}\n")
        f.write(f"scaas_sdk_bind_langs={json.dumps(cells, separators=(',', ':'))}\n")
    print(" ".join(j for j, r in out.items() if r) or "no job", "| bindings:", " ".join(cells) or "none")


if __name__ == "__main__":
    assert all(needed(None).values())
    # spec 2026-12-21-pq-kind-path KP-23: the docs job (which runs test_send_sites.py) sees every path, a send site added
    # under scaas-node/tests/ or clients/ alone included
    for p in ("scaas-node/tests/e2e_new.rs", "clients/pqchat-core/tests/x.rs", "smartcontracts/evm/runs/x.sh"):
        assert needed([p])["docs"], p
    assert needed(["pqz-core/fuzz/run.sh"]) == {j: j in ("pqz", "docs") for j in JOBS}
    # fndsa-precompile FP-15 (the Merkle hash plan, Task 8): the Falcon vectors, falcon-rs's vendoring records and the
    # vendor script start the pqz job; another vendoring record and vendor/README.md only docs
    for p in (
        "smartcontracts/vectors/fndsa/verify.json",
        "smartcontracts/vectors/fndsa/check.py",
        "pqz-core/nethermind/pq_price.py",
        "pqz-core/nethermind/mldsa-rows.json",
        "clients/clientkeys/package-lock.json",
        "vendor/falcon-rs-0.4.0.VENDORED.md",
        "vendor/falcon-rs-0.3.1.VENDORED.md",
        "scripts/vendor.sh",
    ):
        assert needed([p])["pqz"], p
    assert needed(["vendor/falcon-rs-0.4.0.VENDORED.md"]) == {j: j in ("pqz", "docs") for j in JOBS}
    for p in ("vendor/forge-std-1.17.0.VENDORED.md", "vendor/README.md"):
        assert needed([p]) == {j: j == "docs" for j in JOBS}, p
    for p in (
        "pqz-core/ffi/src/x.rs",
        "pqz-core/stmt/src/x.rs",
        "pqz-core/pqzh/ligero/src/x.rs",
        "pqz-core/fuzz/run.sh",
        "pqz-core/nethermind/chain/patch-chainspec.py",
        "pqz-core/nethermind/chain/provisional-rows.py",
        "pqz-core/nethermind/chain/check-provisional-ids.py",
        "pqz-core/nethermind/chain/engine-pqz.json",
        "pqz-core/nethermind/chain/engine-pqz-provisional-n2560.json",
        "pqz-core/nethermind/Nethermind.Pqz/PqzSetIds.cs",
        "smartcontracts/vectors/ua/pq_external.json",
        "smartcontracts/vectors/ua/rs_signatures.json",
    ):
        assert needed([p])["pqz"], p
    for p in (
        "pqz-core/nethermind/chain/e2e.py",
        "pqz-core/nethermind/Nethermind.Pqz/X.cs",
        "pqz-core/gate.sh",
        "pqz-core/artifact/results.py",
        "pqz-core/glic/absence.sh",
    ):
        assert not needed([p])["pqz"], p  # chain scripts, plugin, local gates: not read by the pqz job
    # the plugin's suite: the plugin, the library it loads and its crates, the sets, the vectors; not the fuzz or gate scripts
    for p in (
        "pqz-core/nethermind/Nethermind.Pqz/X.cs",
        "pqz-core/nethermind/run-tests.sh",
        "pqz-core/ffi/src/x.rs",
        "pqz-core/pqzl/rust/src/x.rs",
        "pqz-core/pqzh/ligero/src/x.rs",
        "pqz-core/stmt/src/x.rs",
        "pqz-core/params/sets/n2816-kmax65536/set.toml",
        "smartcontracts/vectors/pqz/n2560-kmax16384/selftest.json",
    ):
        assert needed([p])["nethermind-plugin"], p
    for p in (
        "pqz-core/fuzz/run.sh",
        "pqz-core/gate.sh",
        "pqz-core/nethermind/runs/a.txt",
        "smartcontracts/evm/src/x.sol",
    ):
        assert not needed([p])["nethermind-plugin"], p
    assert needed([""], ["ci-full"])["nethermind-plugin"] and not needed([""], ["ci-full-pqz"])["nethermind-plugin"]
    assert needed(["clients/ua-rs/src/lib.rs"])["ua-c"] and not needed(["clients/ua-py/x.py"])["pqz"]
    assert (
        needed(["smartcontracts/vectors/ua/nested.json"])["ua-py"] and needed(["smartcontracts/vectors/pqz/a"])["pqz"]
    )
    # each family: its own directory runs its job and no other family's; shared scripts and vectors run them all
    for fam, d in [
        ("evm", "evm"),
        ("soroban", "soroban"),
        ("solana", "solana"),
        ("near", "near"),
        ("algorand", "algorand"),
        ("aptos", "move/aptos"),
        ("sui", "move/sui"),
        ("cosmos", "cosmos"),
        ("ton", "ton"),
    ]:
        r = needed([f"smartcontracts/{d}/x"])
        own = {f"contract-{fam}"} | ({"contract-evm-pins"} if fam == "evm" else set())
        assert {j for j in r if j.startswith("contract-") and r[j]} == own, fam
    assert all(needed(["pqz-core/params/sets/a"])[j] for j in ("contract-evm", "pqz"))
    # Fable G-3: the pool tests' calibrated schedule and the router's SDK gas row start the contract jobs
    for p in ("pqz-core/nethermind/runs/2026-12-13-t13-pool-n2304-kmax4096-engine-pqz.json",
              "clients/scaas-sdk/gas/reference/GovernanceRouter.json"):  # fmt: skip
        assert needed([p])["contract-evm"], p
    for f in ("pool_ceilings.py", "test_pool_ceilings.py", "pool-ceilings.json", "pool-prices.json", "pool-evm-bounds/bounds.json"):  # fmt: skip
        assert needed([f"pqz-core/nethermind/{f}"])["contract-evm"], f
    assert not needed(["pqz-core/nethermind/runs/2026-12-13-t13-pool-schedule.md"])["contract-evm"]
    # the script tests run genesis-hash.py --check and every Python producer of chain_uid over eth.py and the genesis files
    for p in ("genesis-hash.py", "eth.py", "scaas-testnet/genesis.json", "scaas-testnet/reset4-rescue-vault.json"):
        assert needed([f"pqz-core/nethermind/chain/{p}"])["contract-evm"], p
    for p in ("smartcontracts/scripts/test.sh", "smartcontracts/vectors/metatx/legacy/ua-mtx-merge/paymeta.json"):
        assert all(needed([p])[j] for j in GROUPS["ci-full-contracts"]), p
    # groups: a label on a docs-only pull request runs `docs` and that group, nothing else
    for g, js in GROUPS.items():
        assert needed(["docs/x.md"], [g]) == {j: j == "docs" or j in js for j in JOBS}, g
    assert set(GROUPS["ci-full-contracts"]) == {
        f"contract-{f}" for f in "evm evm-pins soroban solana near algorand aptos sui cosmos ton".split()
    }
    assert set(GROUPS["ci-full-clients"]) == {
        "clientkeys",
        "zether-prover",
        "scaas-ct",
        "ua-rs",
        "ua-rs-fndsa-wasm",
        "ua-cxx",
        "ua-c",
        "ua-qt",
        "ua-py",
        "ua-go",
        "ua-cs",
        "ua-dart-frb",
        "ua-dart",
        "test-features",
        "ua-deps",
        "scaas-sdk",
        "scaas-sdk-wasm",
        "keystore-vectors",
        "scaas-cli",
        "scaas-tui",
        "pqvault-core",
        "pqchat-core",
        "scaas-profile",
        "scaas-qr",
        "scaas-matrix",
    }
    # plan T20: the SDK's jobs; its generator under runs/ starts the bindings' drift check, other runs/ files nothing
    sdk = {j for j, r in needed(["clients/scaas-sdk/src/lib.rs"]).items() if r}
    assert sdk >= {
        "scaas-sdk",
        "scaas-sdk-wasm",
        "keystore-vectors",
        "scaas-cli",
        "scaas-tui",
        "pqvault-core",
        "pqchat-core",
    }, sdk
    assert not needed(["clients/scaas-sdk/runs/2026-11-17-scaas-sdk-summary.txt"])["scaas-sdk"]
    # ARCH-POS-0041 (review V-1 / X-3): the reference table's generator check reads the pins' rule table and the pins
    for p in ("smartcontracts/evm/test/vectors/sdk_gas_map.json", "smartcontracts/evm/test/vectors/sdk_gas/Token.json"):
        assert needed([p])["scaas-sdk"], p
    # pq-kind-path KP-22: the edge rows' generator --check runs in clientkeys (its noble): the generator, the file and
    # the Falcon rows it reads select it
    for f in (
        "smartcontracts/vectors/ua/gen_pq_edge.mjs",
        "smartcontracts/vectors/ua/pq_precompile_edge.json",
        "smartcontracts/vectors/fndsa/verify.json",
    ):
        assert needed([f])["clientkeys"], f
    # owner 2026-12-27: a client directory the pins job alone reads starts that job (follow-up FF-2), no other forge job;
    # every path of contract-evm starts the pins too
    for p in (
        "clients/clientkeys/src/ua.js",
        "clients/clientkeys/package-lock.json",
        "clients/ua-rs/src/wallet/pool/scan.rs",
        "clients/zether-prover/pool/src/lib.rs",
    ):
        assert needed([p])["contract-evm-pins"] and not needed([p])["contract-evm"], p
    for p in [f"{x}x" for x in JOBS["contract-evm"]] + list(RUNS_READ) + [f"{d}x.json" for d in VECTORS_READ]:
        assert needed([p])["contract-evm-pins"] >= needed([p])["contract-evm"], p
    # follow-up FC-2: and the two forge files whose `_row(...)` pins generate.py reads (inputs.json)
    for p in ("smartcontracts/evm/test/pqchat/PqChatGas.t.sol", "smartcontracts/evm/test/ua/UAVerifyOnlyGas.t.sol"):
        assert needed([p])["scaas-sdk"], p
    # scaas-tui plan T1: its own crate starts its job (and the crate-wide checks), no other client's; pqvault-core and
    # pqchat-core (its features `pqvault`, `pqchat`) start it too; its runs/ records start only `docs`
    assert {j for j, r in needed(["clients/scaas-tui/src/lib.rs"]).items() if r} == {
        "scaas-tui",
        "test-features",
        "ua-deps",
        "docs",
    }
    assert needed(["clients/pqvault-core/src/lib.rs"])["scaas-tui"]
    assert needed(["clients/pqchat-core/src/topics.rs"])["scaas-tui"]
    assert not needed(["clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"])["scaas-tui"]
    # owner 2026-11-27: the profile store starts its own job and every job over the SDK; the SDK alone does not start its job
    prof = {j for j, r in needed(["clients/scaas-profile/src/store.rs"]).items() if r}
    assert prof >= {"scaas-profile"} | sdk and not needed(["clients/scaas-sdk/src/lib.rs"])["scaas-profile"], prof
    assert bind_cells(["clients/scaas-profile/src/store.rs"]) == bind_cells(["clients/scaas-sdk/src/lib.rs"])
    # CLI-QR-0001: the format core starts its own job and every job over the SDK, a row of its vectors its own and the generator's;
    # the SDK alone does not start it
    core = {j for j, r in needed(["clients/scaas-qr/src/lib.rs"]).items() if r}
    assert core >= {"scaas-qr"} | sdk and not needed(["clients/scaas-sdk/src/lib.rs"])["scaas-qr"], core
    rows = needed(["smartcontracts/vectors/qr/pay_request.json"])
    assert rows["scaas-qr"] and rows["clientkeys"] and rows["scaas-sdk"]
    assert needed(["smartcontracts/vectors/keystore/keystore.json"])["keystore-vectors"]
    assert all(needed(["docs/x.md"], ["ci-full"]).values())
    # owner 2026-12-27: a change of the node alone, with no label
    node = needed(["scaas-node/src/submit.rs"])
    assert [j for j in JOBS if node[j]] == ["node", "docs", "clientkeys"], node
    assert needed([SELF]) == {j: j == "docs" for j in JOBS}
    assert needed(["docs/x.md"], ["bug", "ci-full-node"]) == needed(
        ["docs/x.md"], ["ci-full-node"]
    )  # other labels ignored
    assert needed([""], ["ci-full-pqz"]) == {j: j in ("pqz", "fndsa-multi-arm64", "docs") for j in JOBS}  # manual run
    for p in (
        "pqz-core/fndsa-multi/src/lib.rs",
        "vendor/aerie-49b6c21.local/0004-round3.patch",
        "smartcontracts/vectors/fndsa-multi/vectors.json",
    ):
        assert needed([p])["fndsa-multi-arm64"], p
    assert (
        not needed(["pqz-core/ffi/src/x.rs"])["fndsa-multi-arm64"]
        and not needed(["vendor/aerie-49b6c21.VENDORED.md"])["fndsa-multi-arm64"]
    )
    # the pqz job's fndsa512-multi step (plan 2026-12-13-fndsa-multi-l01 Task 10) and what its lock check reads
    for p in (
        "pqz-core/fndsa-multi/backends.sh",
        "smartcontracts/vectors/fndsa-multi/vectors.json",
        "scripts/aerie_lock_check.py",
        "vendor/aerie-49b6c21.VENDORED.md",
    ):
        assert needed([p])["pqz"], p
    # the plugin's suite loads a library with FNDSA_MULTI (Task 13): the crate and its vectors start it
    for p in ("pqz-core/fndsa-multi/src/lib.rs", "smartcontracts/vectors/fndsa-multi/vectors.json"):
        assert needed([p])["nethermind-plugin"], p
    # plan Task 20 (spec §9 item 21): copygen's --check runs in the pqz job's chain self-checks, so copygen alone selects
    # pqz (and docs) only; copy-genesis.py (copy.sh init's genesis step) is a chain script with a --check
    assert needed(["smartcontracts/evm/script/onchain/copygen.py"])["pqz"]
    # plan Task 23 Step 3: the three pass files and the eight-row file, which the plugin's test of the installed schedule
    # reads, each alone select nethermind-plugin (and docs) only
    for p in (
        *(
            f"pqz-core/nethermind/runs/2026-12-16-calib-fndsa-multi-23b-pass{i}-fndsa-multi-engine-pqz.json"
            for i in (1, 2, 3)
        ),
        "pqz-core/nethermind/runs/2026-12-16-calib-fndsa-multi-23b-max-of-passes-1-3-engine-pqz.json",
        "pqz-core/nethermind/runs/2026-12-26-tax-n2304-kmax4096-prices.json",
        "pqz-core/nethermind/runs/2026-12-31-aud2-n2304-kmax4096-prices-held.json",
    ):
        assert needed([p]) == {j: j in ("nethermind-plugin", "docs") for j in JOBS}, (p, needed([p]))
    for p in ("copy-genesis.py", "test_local_chain.py", "local-chain.sh", "copy.sh", "scaas-testnet/genesis.json"):
        assert needed([f"pqz-core/nethermind/chain/{p}"])["pqz"], p
    assert needed(["smartcontracts/evm/script/onchain/matrix.sh"])["pqz"]
    # the chain-uid vectors start their four readers; a crate's own test file its job and test-features, no binding cell;
    # the shared test support and a source file (the control) keep the wide rule
    uid = {j for j, r in needed(["smartcontracts/vectors/chainuid/chain_uid.json"]).items() if r}
    assert uid == {"docs", "contract-evm", "contract-evm-pins", "ua-rs", "zether-prover", "scaas-sdk"}, uid
    for crate in ("ua-rs", "zether-prover"):
        t = [f"clients/{crate}/tests/chain_uid.rs"]
        assert {j for j, r in needed(t).items() if r} == {"docs", "test-features", crate}, crate
        assert bind_cells(t) == []
        assert needed([f"clients/{crate}/src/lib.rs"])["scaas-sdk"], crate
    for p in ("support/pool_history.rs", "fndsa/wasm/src/lib.rs"):
        assert needed([f"clients/ua-rs/tests/{p}"])["scaas-sdk"], p
    # Markdown and everything under runs/ start only `docs`; code beside them still counts
    only_docs = {j: j == "docs" for j in JOBS}
    for p in (
        "scaas-node/runs/2026-11-01-x.txt",
        "smartcontracts/evm/runs/a/b.log",
        "pqz-core/sv/runs/g.jsonl",
        "pqz-core/README.md",
        "smartcontracts/evm/src/README.md",
        "runs/top.txt",
    ):
        assert needed([p]) == only_docs, p
    # docker/ (ARCH-POS-0045): its static tests run in `docs`; no job builds an image
    for p in ("docker/docker-compose.yml", "docker/scaas-node/Dockerfile", "docker/test_bundle.py"):
        assert needed([p]) == only_docs, p
    for p in (
        "smartcontracts/evm/runs/2026-11-04-gov-smoke-7622.sh",
        "pqz-core/ffi/vectors/runs/probe/kat.json",
        "pqz-core/nethermind/runs/2026-11-04-mldsa87-probe.py",
        "smartcontracts/evm/runs/x/Probe.t.sol",
    ):
        assert needed([p]) == only_docs, p  # one-off scripts and probe data under runs/
    for p, js in RUNS_READ.items():  # a runs/ file a test reads starts exactly its readers (and docs)
        assert needed([p]) == {j: j == "docs" or j in {*js, *readers(p)} for j in JOBS}, p
    assert {j for j, r in needed(["rust-toolchain.toml"]).items() if r} == {
        "docs",
        "contract-soroban",
        "contract-solana",
        "contract-near",
        "contract-cosmos",
        "node",
        "scaas-pqz-verifier",
        "pqz",
        "fndsa-multi-arm64",
        "nethermind-plugin",
        "zether-prover",
        "scaas-ct",
        "ua-rs",
        "ua-rs-fndsa-wasm",
        "ua-cxx",
        "ua-c",
        "ua-qt",
        "ua-dart-frb",
        "test-features",
        "ua-py",
        "ua-go",
        "ua-cs",
        "ua-deps",
        "scaas-rpc",
        "scaas-sdk",
        "scaas-sdk-wasm",
        "keystore-vectors",
        "scaas-cli",
        "scaas-tui",
        "pqvault-core",
        "pqchat-core",
        "scaas-profile",
        "scaas-qr",
        "scaas-matrix",
    }
    # CLI-MTX-0001: the Matrix crate's job on its own crate, the trait crate and pqchat-core, never on the SDK alone
    assert all(
        needed([p])["scaas-matrix"]
        for p in (
            "clients/scaas-matrix/src/lib.rs",
            "clients/pqchat-transport/src/lib.rs",
            "clients/pqchat-core/src/matrix.rs",
        )
    )
    assert needed(["clients/pqchat-transport/src/lib.rs"])["pqchat-core"]
    assert not needed(["clients/scaas-sdk/src/lib.rs"])["scaas-matrix"]
    # the network crate: its own job and the node's (the node builds it); ua-rs (its depth scan) runs it too
    assert {j for j, r in needed(["clients/scaas-rpc/src/evm.rs"]).items() if r} >= {
        "scaas-rpc",
        "node",
        "scaas-pqz-verifier",
    }
    assert needed(["pqz-core/ffi/offchain/src/lib.rs"])["scaas-pqz-verifier"]
    assert needed(["pqz-core/ffi/offchain/src/lib.rs"])["node"]
    assert {j for j, r in needed(["scaas-pqz-verifier/src/lib.rs"]).items() if r} == {
        "scaas-pqz-verifier",
        "node",
        "docs",
    }
    assert needed(["clients/ua-rs/src/json.rs"])["scaas-rpc"] and not needed(["scaas-node/src/chain.rs"])["scaas-rpc"]
    # zether-pool L3 Task 25b: ua-dart's own job, and frb's whose signing path reads its digests
    assert {j for j, r in needed(["clients/ua-dart/lib/src/pool.dart"]).items() if r} >= {"ua-dart", "ua-dart-frb"}
    # ua-rs-sign T18: every job over ua-rs reads the crates ua-rs builds; the bindings over libscaas_ua_c read ua-c and ua-rs
    over = ["ua-rs", "ua-c", "ua-cxx", "ua-qt", "ua-dart-frb", "ua-py", "ua-go", "ua-cs"]
    for p in (
        "pqz-core/ffi/src/lib.rs",
        "pqz-core/pqzl/rust/src/lib.rs",
        "pqz-core/pqzl/x.c",
        "pqz-core/stmt/src/lib.rs",
        "pqz-core/pqzh/ligero/src/x.rs",
        "pqz-core/params/sets/a",
        "clients/zether-prover/src/api.rs",
        "clients/scaas-ct/src/lib.rs",
    ):
        assert all(needed([p])[j] for j in over), p
    for p in ("clients/ua-rs/src/lib.rs", "clients/ua-c/src/lib.rs"):
        assert all(needed([p])[j] for j in ("ua-py", "ua-go", "ua-cs", "ua-deps")), p
    assert not any(needed(["pqz-core/fuzz/run.sh"])[j] for j in over)  # a directory only the pqz job reads
    assert needed(["clients/scaas-ct/src/lib.rs"])["zether-prover"] and needed(["scaas-node/Cargo.lock"])["ua-deps"]
    # the pool prover's own crate (zether-pool, plan 2026-12-02-zether-anonymity-l0 T1) runs in the zether-prover job, its deny in ua-deps
    assert all(needed(["clients/zether-prover/pool/src/lib.rs"])[j] for j in ("zether-prover", "ua-deps"))
    assert {j for j, r in needed(["clients/scaas-ct/src/lib.rs"]).items() if r} >= {
        "scaas-ct",
        "ua-rs",
        "zether-prover",
    }
    assert not needed(["clients/ua-rs/src/lib.rs"])["scaas-ct"]  # its own directory only
    # FR-4: the wasm32 Falcon gate runs on ua-rs, vendor/ and the vectors, not on another family's contracts
    for p in (
        "clients/ua-rs/src/falcon/soft.rs",
        "vendor/falcon-rs-0.3.1/src/sign.rs",
        "smartcontracts/vectors/ua/pq_kat.json",
    ):
        assert needed([p])["ua-rs-fndsa-wasm"], p
    assert not needed(["smartcontracts/evm/src/x.sol"])["ua-rs-fndsa-wasm"]
    # ARCH-POS-0024, TODO 8b-9 (4b): a pin change in vendor.sh reaches the jobs that build over the forge libraries and the
    # pqz job, which installs and checks the kat and research groups
    assert all(needed(["scripts/vendor.sh"])[j] for j in ("contract-evm", "zether-prover", "clientkeys", "pqz", "node"))
    for p in (  # the crates only ua-deps compiles, each by its own source
        "smartcontracts/evm/script/pqz/wallet/src/main.rs",
        "clients/ua-rs/fuzz/src/lib.rs",
        "pqz-core/nethermind/fresh-proofs/src/main.rs",
        "clients/pqchat-core/ffi/src/lib.rs",
        "pqz-core/pqzh/ligero/wasm/lib.rs",
    ):
        assert needed([p])["ua-deps"], p
    assert not needed(["scaas-node/src/main.rs"])["ua-deps"] and not needed(["clients/ua-py/x.py"])["ua-c"]
    assert needed(["smartcontracts/evm/foundry.txt"])["contract-evm"]  # a .txt outside runs/ counts
    assert needed(["scaas-node/runs/a.txt", "scaas-node/src/x.rs"])["node"]
    assert needed(["smartcontracts/evm/runs/a.txt"], ["ci-full-contracts"])["contract-evm"]  # a label still forces
    # the bindings' cells (decisions CLI-SDK-0033 (102)): the committed list enables all nine; a language's own directory needs
    # its cell only, what every cell builds needs them all, a left-out language none; an unknown or repeated name is refused
    nine = ["cpp", "cs", "python", "kotlin", "swift", "java", "go", "dart", "js"]
    assert LANGS.enabled(LANGS.FILE.read_text()) == nine and list(LANGS.KNOWN) == nine
    assert bind_cells(None) == nine and bind_cells(["docs/x.md"], ["ci-full-clients"]) == nine
    assert bind_cells(["clients/scaas-sdk/bindings/go/smoke/smoke_test.go"]) == ["go"]
    assert bind_cells(["clients/scaas-sdk/bindings/js/test/smoke.test.mjs", "clients/scaas-sdk/bindings/cs/X.cs"]) == [
        "cs",
        "js",
    ]
    for p in (
        "clients/scaas-sdk/src/lib.rs",
        "clients/scaas-sdk/ffi/src/lib.rs",
        "clients/scaas-sdk/bindings/lib.sh",
        "clients/scaas-sdk/bindings/rows.py",
        "clients/scaas-sdk/bindings/langs",
        "clients/scaas-sdk/runs/2026-11-17-scaas-sdk-gen.sh",
        "clients/ua-rs/src/lib.rs",
        "smartcontracts/vectors/keystore/keystore.json",
    ):
        assert bind_cells([p]) == nine, p
    for p in ("clients/scaas-sdk/runs/2026-11-17-scaas-sdk-summary.txt", "docs/x.md", "scaas-node/src/main.rs"):
        assert bind_cells([p]) == [], p
    some = ["cpp", "python", "js"]
    assert bind_cells(["clients/scaas-sdk/bindings/go/x.go"], langs=some) == [], "a left-out language has no cell"
    assert bind_cells(["clients/scaas-sdk/src/lib.rs"], langs=some) == some
    assert bind_cells([""], ["ci-full-pqz"]) == []  # a manual run of another group
    for bad in ("cpp\nrust\n", "go\ngo\n"):
        try:
            LANGS.enabled(bad)
            raise AssertionError(bad)
        except ValueError:
            pass
    assert LANGS.enabled("# all off\n") == [] and LANGS.enabled("cpp # the C++ one\njs\n") == ["cpp", "js"]
    # a spec a test reads starts that test's job; every such file is listed
    named = docs_named()
    assert len(named) >= 4 and named <= set(MD_READ), named - set(MD_READ)
    for p, js in MD_READ.items():
        if p.startswith("docs/"):
            assert p in named and needed([p]) == {j: j == "docs" or j in js for j in JOBS}, p
    # VECTORS_READ: a vector subdirectory with known readers starts exactly those jobs; no other family, not the node
    on = lambda ps: {j for j, r in needed(ps).items() if r}
    fams = set(GROUPS["ci-full-contracts"]) - {"contract-evm-pins"}
    pins = {"contract-evm-pins"}
    pool = "smartcontracts/vectors/pqz-pool/n2304-kmax4096/stmts.json"
    assert on([pool]) == {"docs", "contract-evm", "pqz", "clientkeys", "ua-dart"} | pins | set(FFI_BUILDERS), on([pool])
    # pqz-pool L3 Tasks 22-24 (P-27): each named reader of the rows, not only as a builder of pqz-ffi
    assert set(ZPOOL_WRAPPERS) | {"ua-rs", "ua-rs-fndsa-wasm", "ua-dart"} <= set(PQZ_POOL_READERS)
    assert on([pool]) & fams == {"contract-evm"} and not needed([pool])["node"]
    assert {"ua-rs", "scaas-sdk", "scaas-pqz-verifier"} <= set(FFI_BUILDERS)  # pqz-ffi's build.rs reads the pool rows
    # pqz-pool L3 Task 1 (P-27): ua-rs reads seeds.json itself, a named reader, not only as a builder of pqz-ffi
    seeds = "smartcontracts/vectors/pqz-pool/n2304-kmax4096/seeds.json"
    assert "ua-rs" in PQZ_POOL_READERS and needed([seeds])["ua-rs"], on([seeds])
    # pqz-pool L3 Task 3: viewkeys.json, the one file beside the set directories, starts the same readers
    vk = "smartcontracts/vectors/pqz-pool/viewkeys.json"
    assert on([vk]) == on([pool]), on([vk])
    assert bind_cells([pool]) == nine  # every cell builds the SDK over pqz-ffi
    zpool = "smartcontracts/vectors/zether-pool/derive.json"
    zreaders = {
        "docs",
        "contract-evm",
        "zether-prover",
        "clientkeys",
        "ua-rs",
        "ua-rs-fndsa-wasm",
        "ua-dart",
        "scaas-sdk",
    }
    zreaders |= pins | set(ZPOOL_WRAPPERS)
    assert on([zpool]) == zreaders, on([zpool])
    tax = on(["smartcontracts/vectors/tax/rule.json"])
    treaders = {"docs", "contract-evm", "pqz", "clientkeys", "zether-prover", "ua-rs", "ua-dart", "scaas-sdk", "node"}
    assert tax == treaders | pins | set(ZPOOL_WRAPPERS) and tax & fams == {"contract-evm"}, tax
    # review D-1: each reader of a path starts: ua-dart reads typed.json, ua-rs-fndsa-wasm compiles in derivations.json and
    # delivery.json; ua-qt builds ua-cxx's C++ and the Rust it links
    assert needed(["smartcontracts/vectors/zether-pool/typed.json"])["ua-dart"]
    assert needed(["smartcontracts/vectors/zether-pool/delivery.json"])["ua-rs-fndsa-wasm"]
    assert needed(["clients/ua-cxx/src/wallet.rs"])["ua-qt"]
    assert (
        bind_cells([zpool]) == nine
    )  # the SDK reads the pool's rows (zether-pool L4 Task 3): its cells, as the rule is
    for p in ("smartcontracts/vectors/pqz-pool/README.md", "smartcontracts/vectors/zether-pool/runs/a.txt"):
        assert needed([p]) == only_docs and bind_cells([p]) == [], p
    # the positive control: every other vector subdirectory (pqz/ beside pqz-pool/) keeps the wide rule
    assert fams <= on(["smartcontracts/vectors/pqz/a.json"]) and needed(["smartcontracts/vectors/pqz/a.json"])["node"]
    assert fams <= on(["smartcontracts/vectors/pqz-poolx/a.json"])  # a prefix of the name is not the directory
    # a family's own path: its contract job only among the families (node, clientkeys and ua-rs read soroban's vectors,
    # scripts and contracts), no client job over the vectors
    sor = on(["smartcontracts/soroban/contracts/x/src/lib.rs"])
    assert sor == {"docs", "contract-soroban", "node", "clientkeys", "ua-rs"}, sor
    # EVM_UNREAD: no listed file is read by the jobs it is listed for, by their own code as it is now
    evm = EvmReads(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    for job in EVM_CLIENTS:
        assert any(x == "smartcontracts/" or x == EVM for x in JOBS[job]), job
        wrong = evm_unread_wrong(job, evm.of(job), evm.files)
        assert not wrong, f"{job} reads what EVM_UNREAD says it does not: {wrong[:5]}"
    for d, js, but in EVM_UNREAD:  # an entry names files that are there, and only the listed jobs
        assert set(js) <= set(EVM_CLIENTS) and any(f.startswith(d) for f in evm.files), d
        assert all(d + f in evm.files for f in but), (d, but)
    # EVM_NAMED: what a live test of the crate reads starts its job, and no prefix is there without a reader
    for job in EVM_NAMED:
        reads = evm.live(job)
        wrong = sorted(f for f in reads if not needed([f])[job])
        assert not wrong, f"{job} reads EVM files that JOBS does not name for it: {wrong[:5]}"
        for x in JOBS[job]:
            assert not x.startswith(EVM) or any(f.startswith(x) for f in reads), f"{job}: nothing reads {x}"
        for text in (
            'include_str!("../../../smartcontracts/evm/test/vectors/sdk_gas/UARegistry.json")',
            'let src = format!("{DIR}../../evm/src"); read(format!("{src}/dex/SCaaSDex.sol"))',
            'read_dir(root.join("smartcontracts/evm/test/vectors/selector_audit/"))',
        ):
            assert any(not needed([f])[job] for f in evm.live(job, text)), (job, text)
    assert f"{EVM}src/pqz/pool/IPqzPool.sol" in evm.live("scaas-pqz-verifier")
    assert not evm.live("pqchat-core") | evm.live("pqvault-core")  # their chain tests are ignored: local gates
    assert not needed([f"{EVM}src/dex/SCaaSDex.sol"])["scaas-pqz-verifier"]
    # scaas-sdk: its reads below test/ only (`src/` is its own directory there; its Python generator reads the others)
    assert all(needed([f])["scaas-sdk"] for f in evm.live("scaas-sdk") if f.startswith(f"{EVM}test/"))
    # its controls: a reader the scan must see, in each way a job names a file, and the readers it does see today
    zt, pg = f"{EVM}test/vectors/sdk_gas/ZetherToken.json", f"{EVM}test/vectors/pqz-pool-gas/n2304-kmax4096.json"
    assert {zt, pg} <= evm.of("node") and not needed([f"{EVM}test/vectors/sdk_gas/UARegistry.json"])["node"]
    assert f"{EVM}test/liquidity/DexLiquidityMldsa.t.sol" in evm.of("clientkeys")
    assert f"{EVM}test/zether/ZetherProverCross.t.sol" in evm.of("zether-prover")
    for text in (
        'include_str!("../../../smartcontracts/evm/test/vectors/sdk_gas/UARegistry.json")',
        'let d = evm.join("test").join("vectors").join("sdk_gas"); read(d.join(format!("{name}.json")))',
        'os.ReadFile("../../smartcontracts/evm/test/vectors/sdk_gas/" + name + ".json")',
        'Command::new("forge").args(["build", "test/gas/SdkGasRegistry.t.sol"])',
        'read(&format!("{sc}/out/SdkGasRegistry.t.sol/SdkGasRegistry.json"))',
        'for f in walkdir("../../smartcontracts/evm/test") {}',
    ):
        assert evm_unread_wrong("ua-dart", evm.of("ua-dart", text), evm.files), text
    assert not evm_unread_wrong("ua-dart", evm.of("ua-dart", '// "test/gas/SdkGasRegistry.t.sol"'), evm.files)
    gas = needed([f"{EVM}test/gas/SdkGasOps.sol", f"{EVM}test/pqz/pool/PqzPoolPins.sol"])
    assert {j for j, r in gas.items() if r} == {"docs", "contract-evm", "contract-evm-pins"}, gas
    assert needed([zt])["node"] and needed([zt])["scaas-sdk"] and not needed([zt])["ua-rs"]
    assert needed([pg])["node"] and not needed([pg])["clientkeys"]
    # closed: a path nobody listed, a kept file, the contracts and the build's own files start them all
    for p in (
        "test/new-dir/A.t.sol",
        "test/vectors/new.json",
        "test/zether/pool/PoolSecondAuditorGas.t.sol",
        "test/zether/pool/PoolWithdrawTaxGas.t.sol",
        "test/gasx/A.sol",
    ):
        assert all(needed([EVM + p])[j] for j in EVM_CLIENTS), p
    for p in ("src/ua/UAKinds.sol", "script/DeployBase.sol", "foundry.toml", "test/ua/UAStoreLayout.t.sol"):
        assert all(needed([EVM + p])[j] for j in EVM_CLIENTS), p
    # a manual run with full=auto: the branch's diff from merge-base(base, HEAD), as a pull request would select
    import tempfile

    with tempfile.TemporaryDirectory() as t:

        def git(*a):
            cmd = ["git", "-c", "user.name=ci", "-c", "user.email=ci@invalid", "-c", "commit.gpgsign=false", *a]
            subprocess.run(cmd, cwd=t, check=True, capture_output=True)

        def put(p):
            os.makedirs(os.path.join(t, os.path.dirname(p)), exist_ok=True)
            with open(os.path.join(t, p), "a") as f:
                f.write(p + "\n")
            git("add", p)
            git("commit", "-q", "-m", p)

        git("init", "-q", "-b", "dev")
        put("README.md")
        put("smartcontracts/near/m.rs")
        git("checkout", "-q", "-b", "work")
        put("smartcontracts/soroban/a.rs")
        git("checkout", "-q", "dev")
        put("smartcontracts/evm/b.sol")  # on the base after the branch point: not the branch's change
        git("checkout", "-q", "work")
        assert auto_paths("dev", t) == ["smartcontracts/soroban/a.rs"], auto_paths("dev", t)
        got = diff_paths("dev", t)
        assert got == ["smartcontracts/evm/b.sol", "smartcontracts/soroban/a.rs"], got  # the control: no merge base
        r = needed(auto_paths("dev", t))
        assert [j for j in fams if r[j]] == ["contract-soroban"], r
        put(pool)
        assert on(auto_paths("dev", t)) == sor | on([pool])
        os.makedirs(os.path.join(t, "smartcontracts", "ton"))
        git("mv", "smartcontracts/near/m.rs", "smartcontracts/ton/m.rs")
        git("commit", "-q", "-m", "move")
        r = needed(auto_paths("dev", t))  # a move counts at both paths: near's job and ton's
        assert {j for j in fams if r[j]} == {"contract-evm", "contract-soroban", "contract-near", "contract-ton"}, r
        for bad in ("no-such-ref", "origin/no-such-branch", "--output=x", ""):
            assert auto_paths(bad, t) is None, bad  # unresolved: every job
        put("smartcontracts/ton/\u00e9.rs")  # git quotes a non-ASCII name unless -z: the path must keep its prefix
        assert "smartcontracts/ton/\u00e9.rs" in auto_paths("dev", t)
        put(SELF)
        assert SELF in auto_paths("dev", t)  # this script alone: the other paths still select
        put(".github/\u00e9.yml")
        assert auto_paths("dev", t) is None  # a change under .github/, even a quoted name: every job
    main()
