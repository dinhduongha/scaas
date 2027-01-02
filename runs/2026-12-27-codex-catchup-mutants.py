# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the fixes of the Codex catch-up runs S1 to S3 (rows S1-01, S2-01, S2-03 to S2-07, S3-1 to S3-3): each rule taken
back, one at a time. runs/mutants_lib.py on scripts/mutant_guard.py; one task per component, chosen by CATCHUP_TASK; record
runs/2026-12-27-codex-catchup-<task>-mutants.txt (full output in the git-ignored .log).
Usage: CATCHUP_TASK=<task> python3 runs/2026-12-27-codex-catchup-mutants.py check | run [name ...]. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

UA = "clients/ua-rs/src/"
RULE = UA + "wallet/pool/custody_rule.rs"
GROUP = UA + "wallet/pool/group_record.rs"
DOOR = UA + "facade/pool_door.rs"
EXIT = UA + "facade/pqz_pool/exit.rs"
SDK = "clients/scaas-sdk/src/confidential/pqz_pool/ragequit.rs"
C = "clients/ua-c/src/lib.rs"
JS = "clients/clientkeys/src/pqz-pool.js"
V = "scaas-pqz-verifier/src/"


def ua(test, features="vectors"):
    return f"cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 --features {features} {test}"


def service(test):
    return f"cd scaas-pqz-verifier && CARGO_INCREMENTAL=0 ../scripts/capped cargo test --locked --offline -j2 --test service {test}"


ZETHER = ua("--test zether_pool_display group_records_need_the_attestation")
PQZ = ua("--test pqz_pool_typed group_records_need_the_attestation")
SHOWN = ua("--lib debug_of_a_wallets_answer_links_no_records")
FORM = ua("--test pqz_pool_surface envelope_form_through_the_door")
CREDIT = ua("--test pqz_pool_withdraw credit_ragequit_refused_on_other_value")
SDK_WORLD = (
    "cd clients/scaas-sdk && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked -j2"
    " --features vault,account,wallet,zether,pqz,pqz-set-n2304-kmax4096,admin,vectors --lib"
    " a_public_ragequit_is_proved_and_waits_for_its_key"
)
STATUS = "cd clients/ua-c && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked -j2 --lib payment_record_refusals_have_their_status"
WIRE = "cd clients/clientkeys && ../../scripts/capped node --test --test-name-pattern='the wire form is' test/pqz-pool-forms.test.js"

TASKS = {
    "ua-rs": [
        # S2-01: an msig's signer holds the custody check, in each call
        (
            "kem-record-signed-unattested",
            [(GROUP, "        custody.of_kem_record(record, digest)?;\n", "        let _ = custody;\n")],
            ZETHER,
            "poolSignGroupKemRecord: ",
        ),
        (
            "request-signed-unattested",
            [(GROUP, "        custody.of_request(record, registered)?;\n", "        let _ = custody;\n")],
            PQZ,
            "poolSignGroupRequest: ",
        ),
        (
            "request-cosigned-unattested",
            [
                (
                    UA + "wallet/pool/issue.rs",
                    "        custody.of_request(r, registered)?;\n",
                    "        let _ = custody;\n",
                )
            ],
            ZETHER,
            "poolCosignPaymentRequest: ",
        ),
        (
            "role-not-compared",
            [(RULE, "a.msig != *msig || a.role != role ||", "a.msig != *msig ||")],
            ZETHER,
            "another role",
        ),
        ("digest-not-compared", [(RULE, " || a.record_digest != want {", " {")], PQZ, "another record"),
        (
            "msig-not-compared",
            [(RULE, "a.msig != *msig || a.role != role ||", "a.role != role ||")],
            ZETHER,
            "another msig",
        ),
        (
            "attested-member-not-the-one-shown",
            [(RULE, "Verified { member } if member == self.member =>", "Verified { .. } =>")],
            PQZ,
            "another member shown",
        ),
        (
            "not-verified-signs",
            [
                (
                    RULE,
                    "            _ => Err(Error::Argument),\n        }\n    }\n\n    /// The attestation is the KEM",
                    "            CustodyVerdict::NotVerified => Ok(()),\n            _ => Err(Error::Argument),\n        }\n    }\n\n    /// The attestation is the KEM",
                )
            ],
            ZETHER,
            "no attestation kept for the version",
        ),
        (
            "reads-not-agreed-signs",
            [(RULE, "        if r.family == 2 && !self.reads_agreed {", "        if false {")],
            PQZ,
            "the reads not agreed",
        ),
        (
            "zether-asks-the-reads",
            [(RULE, "        if r.family == 2 && !self.reads_agreed {", "        if !self.reads_agreed {")],
            ZETHER,
            "the door: the control",
        ),
        (
            "current-structure-ignored",
            [(RULE, "            current: self.current,\n", "            current: &|_, _| None,\n")],
            ZETHER,
            "the attesting member removed since",
        ),
        (
            "door-agrees-for-the-caller",
            [(DOOR, ' && c.bool("readsAgreed")?', "")],
            PQZ,
            "the door: reads",
        ),
        # S2-03
        (
            "exclusion-in-another-chains-registry",
            [(DOOR, "    if registry.as_ref().is_some_and(|r| r.chain_uid != *chain_uid) {", "    if false {")],
            ua("--test zether_pool_display exclu"),
            "exclu",
        ),
        (
            "exclusion-by-ignored",
            [(DOOR, "    let Some(by) = by else {", "    let Some(by) = by.filter(|_| false) else {")],
            ua("--test pqz_pool_typed exclu"),
            "exclu",
        ),
        # S2-05
        (
            "envelope-form-unread-at-the-door",
            [(UA + "facade/pqz_pool/cmd.rs", "        pqz_pool_form(&td, m)?;\n", "")],
            FORM,
            "envelope_form_through_the_door",
        ),
        # S1-01
        (
            "a-recovery-prints-its-spends",
            [
                (UA + "wallet/pool/recover.rs", "    PoolTaxPaid,\n    RecoverOut\n", "    PoolTaxPaid\n"),
                (UA + "wallet/pool/recover.rs", "pub struct RecoverOut {", "#[derive(Debug)]\npub struct RecoverOut {"),
            ],
            SHOWN,
            "debug_of_a_wallets_answer_links_no_records",
        ),
        (
            "a-link-prints-its-deposit",
            [
                (UA + "facade/pqz_pool/tax.rs", "name_alone!(PqzPoolTaxLink);\n", ""),
                (
                    UA + "facade/pqz_pool/tax.rs",
                    "pub struct PqzPoolTaxLink {",
                    "#[derive(Debug)]\npub struct PqzPoolTaxLink {",
                ),
            ],
            SHOWN,
            "PqzPoolTaxLink { sender",
        ),
        # S2-04
        (
            "credit-value-from-the-note",
            [
                (
                    EXIT,
                    "                PqzPoolRagequitTo::Credit { value, .. }\n                | PqzPoolRagequitTo::Cooperative",
                    "                PqzPoolRagequitTo::Credit { .. } => note.v,\n                PqzPoolRagequitTo::Cooperative",
                )
            ],
            CREDIT,
            "credit_ragequit_refused_on_other_value",
        ),
    ],
    "sdk": [
        ("confirmed-value-not-compared", [(SDK, "if !own || value != v =>", "if !own =>")], SDK_WORLD, "another value"),
    ],
    "ua-c": [
        (
            f"internal-for-{name}",
            [(C, f"            {arm} => {status},\n", f"            {arm} => SCAAS_UA_ERR_INTERNAL,\n")],
            STATUS,
            "payment_record_refusals_have_their_status",
        )
        for name, arm, status in [
            ("the-family", "PaymentKemFamily(_)", "SCAAS_UA_ERR_PAYMENT_KEM_FAMILY"),
            ("the-token", "PaymentRequestToken", "SCAAS_UA_ERR_PAYMENT_REQUEST_TOKEN"),
            ("the-length", "PaymentRequestLength(_)", "SCAAS_UA_ERR_PAYMENT_REQUEST_LENGTH"),
        ]
    ],
    "clientkeys": [
        # no row takes the `0x` prefix check away: equivalent, the pattern the bytes are read by asks the prefix too
        (
            "wire-length-unread",
            [(JS, "    if (v.length !== 2 + 2 * len) refuse(`${n}: ${len} bytes`);\n", "")],
            WIRE,
            "odd digits",
        ),
        (
            "wire-array-as-fields",
            [(JS, "o !== null && !Array.isArray(o) ? o", "o !== null ? o")],
            WIRE,
            "an empty array",
        ),
        ("wire-any-name", [(JS, "    if (!WIRE_LEN.has(n)) refuse(`field ${n}`);\n", "")], WIRE, "an unknown name"),
    ],
    "verifier": [
        (
            "every-kind-asked-the-view",
            [(V + "lib.rs", "        if !KINDS_TAX.contains(&kind) {", "        if false {")],
            service("tax_view_asked_of_its_kinds_alone"),
            "tax_view_asked_of_its_kinds_alone",
        ),
        (
            "kind-13-has-no-view",
            [(V + "lib.rs", "const KINDS_TAX: [u8; 2] = [12, 13];", "const KINDS_TAX: [u8; 1] = [12];")],
            service("tax_"),
            "FAILED",
        ),
        (
            "a-kind-that-reverts-has-no-view",
            [
                (
                    V + "lib.rs",
                    "        let kind = self.read(at, t.at, IPqzToken::kindCall {}).await?;\n",
                    "        let kind = self.read(at, t.at, IPqzToken::kindCall {}).await.unwrap_or(0);\n",
                )
            ],
            service("tax_leg_owner_lookup_refuses"),
            "tax_leg_owner_lookup_refuses",
        ),
        (
            "proof-bound-refuses-the-bound",
            [(V + "lib.rs", "req.proof.len() > stmt::MAX_PROOF_PQZL", "req.proof.len() >= stmt::MAX_PROOF_PQZL")],
            service("oversized_proof_refused_before_any_read"),
            "oversized_proof_refused_before_any_read",
        ),
        (
            "proof-bound-after-the-reads",
            [
                (
                    V + "lib.rs",
                    "        if req.proof.len() > stmt::MAX_PROOF_PQZL {",
                    "        let op = lean::Operation {\n            entry: lean::entry_of(&req.op.entry)?,\n            plan,\n            binding,\n            subject_role: 0,\n            sender_counter: 0,\n        };\n        let r = self.request(&Req::Verdict(&req, &op)).await;\n        if req.proof.len() > stmt::MAX_PROOF_PQZL {",
                ),
                (
                    V + "lib.rs",
                    "        let op = lean::Operation {\n            entry: lean::entry_of(&req.op.entry)?,\n            plan,\n            binding,\n            subject_role: 0,\n            sender_counter: 0,\n        };\n        self.request(&Req::Verdict(&req, &op)).await\n    }",
                    "        r\n    }",
                ),
            ],
            service("oversized_proof_refused_before_any_read"),
            "oversized_proof_refused_before_any_read",
        ),
        (
            "a-name-twice-taken",
            [
                (
                    V + "http.rs",
                    "            if let Some(k) = names.replace(k) {",
                    "            if let Some(k) = names.replace(k).filter(|_| false) {",
                )
            ],
            service("name_given_twice_is_refused"),
            "name_given_twice_is_refused",
        ),
    ],
}

if __name__ == "__main__":
    task = os.environ.get("CATCHUP_TASK", "")
    if task not in TASKS:
        sys.exit(f"CATCHUP_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-27-codex-catchup")
