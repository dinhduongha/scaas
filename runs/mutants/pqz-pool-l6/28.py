# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 28: a landed link proved again (PFS-0030).
_S = "clients/scaas-sdk/src/confidential/pqz_pool/link_again.rs"
_U = "clients/ua-rs/src/facade/pqz_pool"
_V = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"


def _t(name):
    return sdk_test(f"--lib pqz_pool::audit::world_tests::again::{name}", _V)


_RESTORED = _t("a_landed_link_is_proved_again_after_a_restore")
_RECORDED = _t("a_landed_link_is_proved_again_for_the_recorded_key")
_ASKED = _t("a_link_proved_again_asks_what_a_scan_asks")
_REFUSED = _t("a_link_not_to_be_proved_again_is_refused")
_UNHELD = _t("a_link_of_a_note_the_scan_does_not_hold_is_refused")
_ANOTHER = _t("a_link_that_is_not_the_records_is_not_given_out")

TASKS["28"] = [
    (
        # neither the call nor `scaas-ua`'s evidence takes a sender: an account in the place of none
        "link-proof-sender-from-caller",
        [(f"{_U}/exit.rs", "    relayer: [0; 20],\n    fee_recipient: [0; 32],\n", "    relayer: [0; 20],\n    fee_recipient: [9; 32],\n")],
        _RESTORED,
        "assertion `left == right` failed",
    ),
    (
        "link-proof-landable",
        [(f"{_U}/exit.rs", "    valid_until_block: 0,\n", "    valid_until_block: u64::MAX,\n")],
        _RESTORED,
        "18446744073709551615",
    ),
    (
        "link-proof-current-key",
        [(_S, "pages.key(&st.held, ua, l.keyVersion)", "pages.key(&st.held, ua, l.keyVersion + 1)")],
        _RECORDED,
        "Waits",
    ),
    (
        "link-proof-ciphertext-unchecked",
        [(f"{_U}/exit.rs", "Evidence { stored } if *stored == [&u[..], &v].concat() => {", "Evidence { stored } if !stored.is_empty() => {")],
        _ANOTHER,
        'left: "ok"',
    ),
    ("link-proof-before-landing", [(_S, "w.spend(nf)?.filter(|s| s.link.linked)", "w.spend(nf)?")], _REFUSED, 'left: "ok"'),
    (
        # no note of the wallet's: a number tried in its place
        "link-proof-searches-n",
        [(_S, "spent(&w, nf).await?);", "spent(&w, nf).await.unwrap_or(0));")],
        _UNHELD,
        'left: ("ok", 0)',
    ),
    (
        "link-proof-on-view-handle",
        [(_S, "    on.who.tier.may(Restricted::LinkProof)?;\n", "    let _ = Restricted::LinkProof;\n")],
        _REFUSED,
        'right: "AnonTierRefused"',
    ),
    (
        "link-proof-fixed-randomness",
        [
            (
                "pqz-core/ffi/src/pool.rs",
                "    getrandom::getrandom(&mut rnd).map_err(|_| crate::ProveError::Pqzh(\"OS randomness\"))?;\n    prove_rnd(op, stmt, wit, rnd)\n",
                "    rnd.fill(7);\n    prove_rnd(op, stmt, wit, rnd)\n",
            )
        ],
        _RESTORED,
        "assertion `left != right` failed",
    ),
    (
        "link-proof-read-by-nullifier",
        [
            (
                _S,
                "    // --- no request from here ---\n    let (_, _, pool) = evm(on.who.sdk, on.chain)?;\n",
                "    let (profile, _, pool) = evm(on.who.sdk, on.chain)?;\n"
                "    let (fin, at) = (crate::op::final_block(&profile), super::pages::link_slot(&key));\n"
                "    let of = crate::confidential::words::PURPOSE;\n"
                "    let own = |b| {\n"
                "        let pool = &pool;\n"
                "        async move { crate::confidential::words::word(pool, &b, Address::from(on.token), &at).await }\n"
                "    };\n"
                "    crate::line::read_one(&pool, fin, of, own).await?;\n",
            )
        ],
        _ASKED,
        "assertion `left == right` failed",
    ),
]
