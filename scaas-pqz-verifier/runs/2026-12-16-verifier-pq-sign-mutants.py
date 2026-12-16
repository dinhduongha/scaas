# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""verifier-pq-sign mutants (plan docs/superpowers/plans/2026-12-16-verifier-pq-sign.md; ARCH-POS-0023 through
scripts/mutant_guard.py, by runs/mutants_lib.py): one list per task, one mutant per refusal, each naming the test that must
kill it (its `expect` text). mutants_lib writes runs/2026-12-16-verifier-pq-sign-<task>-mutants.txt and a git-ignored .log.
  VPS_TASK=<task> python3 -I scaas-pqz-verifier/runs/2026-12-16-verifier-pq-sign-mutants.py check | run [name...]"""

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "runs"))
from mutants_lib import main

CAP = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --offline --locked"
UA_SIGNER = f"cd clients/ua-rs && {CAP} --no-default-features --features wallet,vectors --test mldsa_signer"
M = "clients/ua-rs/src/wallet/mldsa_signer.rs"

TASKS = {
    "0a": [
        (
            "0a the source wallet's wipe removed",
            [(M, "        drop(w);\n", "        std::mem::forget(w);\n")],
            UA_SIGNER,
            "the source wallet's chunks released",
        ),
        (
            "0a the per-key store shares the wallet's",
            [
                (
                    M,
                    "let s = k.secret.with(|xi| Self::from_seed(kind, xi, purposes))??;",
                    (
                        "let s = Self { key: UaKey { kind, account, index, key_data: k.key_data.clone(), ua: k.ua, "
                        "secret: k.secret.dup(), imported: false }, purposes: purposes.to_vec() };"
                    ),
                )
            ],
            UA_SIGNER,
            "KeyRevoked",
        ),
        (
            "0a the kind ignored (the seed read as mldsa65)",
            [(M, "pqsign::keypair(kind, xi)?", "pqsign::keypair(0x0131, xi)?")],
            UA_SIGNER,
            "kind 0x0130 0/0",
        ),
        (
            "0a the derived path ignores the account",
            [(M, "w.ua_key(kind, account, index)?", "w.ua_key(kind, 0, index)?")],
            UA_SIGNER,
            "1/0",
        ),
        (
            "0a the derived path ignores the index",
            [(M, "w.ua_key(kind, account, index)?", "w.ua_key(kind, account, 0)?")],
            UA_SIGNER,
            "0/1",
        ),
        (
            "0a the purpose check removed",
            [(M, "if !self.purposes.contains(purpose) {", "if false {")],
            UA_SIGNER,
            "PolicyRefused",
        ),
    ],
}

if __name__ == "__main__":
    task = os.environ.get("VPS_TASK", "")
    if task not in TASKS:
        sys.exit(f"VPS_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-16-verifier-pq-sign")
