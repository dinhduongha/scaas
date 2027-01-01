# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task A4 (PFS-0005, PFS-0009): the payments a UA received, from state. The taxed list is the same walk, so the spec's mutant of a
second mapping has no line to change."""

RECEIVED = "clients/scaas-sdk/src/confidential/pqz_received.rs"
SELLER = "clients/scaas-sdk/src/confidential/zether_tax_seller.rs"
ZRECEIVED = "clients/scaas-sdk/src/confidential/zether_received.rs"
PQZ_SDK = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,test-hooks"
ZETHER_SDK = "vault,account,wallet,zether,zether-anon"
STATE = "pqz_received_from_state_alone"


TAXED = "tax_received_reads_the_landing_from_state"
POOL_SELLER = "zpool_tax_credited_to_the_seller"
ROLES = "pqz_received_names_the_leg_and_the_role"


def sdk_pqz(name):
    return cargo("scaas-sdk", PQZ_SDK, "--test confidential_pqz", name)


TASKS["A4"] = [
    (
        "a-failed-opening-as-zero",
        [(RECEIVED, 'if e.code() == "Argument" => Ok(None),', 'if e.code() == "Argument" => Ok(Some("0".into())),')],
        sdk_pqz(STATE),
        STATE,
    ),
    (
        "a-failed-opening-as-zero-zether",
        [(ZRECEIVED, "        return (None, F::Unopened, None);\n", '        return (Some("0".into()), F::Unopened, None);\n')],
        sdk(ZETHER_SDK, "ztax_receivers_credits"),
        "ztax_receivers_credits",
    ),
    (
        "a-node-read-after-the-key",
        [
            (
                RECEIVED,
                "    let (key_version, handled, complete) = w.next;\n",
                "    walk(sdk, r, &PQZ_KINDS, false).await?;\n    let (key_version, handled, complete) = w.next;\n",
            )
        ],
        sdk(PQZ_SDK, "no_request_after_a_facade_call"),
        "no_request_after_a_facade_call",
    ),
    (
        "another-uas-leg-taken",
        [(RECEIVED, "|| j >= m || to != p.ua {", "|| j >= m || to.is_empty() {")],
        sdk_pqz(STATE),
        STATE,
    ),
    (
        "the-payers-bound-ignored",
        [(RECEIVED, "max: alloy::primitives::U256::from(p.payers),", "max: alloy::primitives::U256::from(256),")],
        sdk_pqz(STATE),
        STATE,
    ),
    (
        "pool-taxed-credit-dropped",
        [
            (
                SELLER,
                "                Ok(ZetherCredit::PoolTaxed(c)) => {\n",
                "                Ok(ZetherCredit::PoolTaxed(_)) if seq > 0 => continue,\n"
                "                Ok(ZetherCredit::PoolTaxed(c)) => {\n",
            )
        ],
        sdk(ZETHER_SDK + ",vectors,test-hooks", POOL_SELLER),
        POOL_SELLER,
    ),
    (
        "a-damaged-payment-passed-over",
        [
            (
                RECEIVED,
                "    let b = MainBlob::parse(&t.code, &t.record).map_err(|_| bad())?;\n",
                "    let Ok(b) = MainBlob::parse(&t.code, &t.record) else {\n        return Ok(None);\n    };\n",
            )
        ],
        cargo("scaas-sdk", PQZ_SDK, "--test confidential_tax", TAXED),
        TAXED,
    ),
    (
        "the-payers-left-unsaid",
        [(RECEIVED, "total: records(&s.word),", "total: payers.len() as u32,")],
        sdk_pqz(STATE),
        STATE,
    ),
    (
        "a-slot-prints-its-blob",
        [
            (
                RECEIVED,
                "#[derive(Clone, PartialEq)]\nstruct Slot {",
                "#[derive(Clone, Debug, PartialEq)]\nstruct Slot {",
            ),
            (RECEIVED, "    Slot,\n", ""),
        ],
        sdk(PQZ_SDK, "a_received_payment_prints_no_field"),
        "a_received_payment_prints_no_field",
    ),
    (
        "a-credit-prints-its-nullifier",
        [
            (
                ZRECEIVED,
                "#[derive(Clone, PartialEq)]\nstruct Credit {",
                "#[derive(Clone, Debug, PartialEq)]\nstruct Credit {",
            ),
            (ZRECEIVED, "name_only!(Credit, Of,", "name_only!(Of,"),
        ],
        sdk(ZETHER_SDK, "a_received_credit_prints_no_field"),
        "a_received_credit_prints_no_field",
    ),
    (
        "the-tax-account-named-the-payee",
        [
            (
                RECEIVED,
                "(false, _) if b.tax_account == p.ua => PqzTaxRole::TaxAccount,",
                "(false, _) if b.tax_account == p.ua => PqzTaxRole::Payee,",
            )
        ],
        sdk_pqz(ROLES),
        ROLES,
    ),
    (
        "the-auditors-copy-not-counted",
        [(RECEIVED, "32 + VP * (1 + usize::from(audited))", "32 + VP * (1 + usize::from(audited && m > 1))")],
        sdk_pqz(ROLES),
        ROLES,
    ),
    (
        "a-node-behind-ends-the-walk",
        [
            (
                ZRECEIVED,
                "        return Err(short.at(at));\n",
                "        return Ok(Raw { rec, code, psid, last: handled, credits: vec![], number: at.number });\n",
            )
        ],
        sdk(ZETHER_SDK, "ztax_credits_ask_past_a_node_behind"),
        "ztax_credits_ask_past_a_node_behind",
    ),
]
