# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the small round after Zether L4: AL2 (OPL-0010, 8: a paid reference is named, handed back and compared at the submit), S13 (§4: a pool row names
every own account that sent it), SENT (PTX-0045, ZTX-0033: a holder's own taxed payments listed by its send counter),
REFNAME (OPL-0010, 8: a paid reference outlives its row by its keyed name, whichever account or note of the seed paid it), LOOKS (OPL-0010, 2: a landing between two looks),
CLEARED (CLI-SDK-0002: a plaintext is written to buffers that are cleared), KEYFILE (PTX-0043: a file's keys are checked here),
SPENT (OPL-0010, 2 and 4: a spent nonce beside a landing is named), VAULT (a batch of an import is a call the SDK takes),
KEPT (OPL-0010, 3 and 4: what makes a prepare stale, and what bounds the kept records), L1FEE (what
an endpoint is shown before the row is written), POOLTAX (PPX-0014, PPX-0042, PPX-0043: the refusals and layouts of the
pool's taxed payment that had no test), TRACE (OPL-0007: what is asked tells no outcome), PROOF (the length of a `proof` argument
and of any other `bytes`), DEX (who may sign an order), TYPED (the length of a typed-data JSON, and work that does not grow faster than it).
One list per task, chosen by AL4_TASK=<id>; record runs/2026-12-26-after-l4-small-<id>-mutants.txt (full output in the git-ignored
.log beside it). runs/mutants_lib.py on scripts/mutant_guard.py. Each mutant names its killing test and that test's failure text.
Usage: AL4_TASK=<id> python3 runs/2026-12-26-after-l4-small-mutants.py check | run [name ...]. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

FEATURES = (
    "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,dex,admin,classical-roots,app-core,"
    "pqchat-records,near,algorand,cosmos,aptos,solana,soroban,sui,ton"
)
QUOTE = "clients/scaas-sdk/src/op/quote.rs"
STATE = "clients/scaas-sdk/src/op/state.rs"
ZTAX = "clients/scaas-sdk/src/confidential/zether_tax.rs"
SHARED = "clients/scaas-sdk/src/confidential/second_shared.rs"
PTAX = "clients/scaas-sdk/src/confidential/pqz_tax.rs"
SUBMIT = "clients/scaas-sdk/src/op/submit.rs"
FOLLOW = "clients/scaas-sdk/src/op/follow.rs"
POOL = "clients/scaas-sdk/src/confidential/pool_withdraw.rs"


def sdk(target, name, more=""):
    """One test of the SDK, by its name in one target; `more`: further features that target is built with."""
    run = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline"
    return f"cd clients/scaas-sdk && {run} --features {FEATURES}{more} {target} -- --exact {name}"


WRITE = sdk("--lib", "op::tests::taxpay_reference_compared_in_the_write")
ZETHER = sdk("--lib", "confidential::zether_tax::tests::taxpay_reference_compared_at_submit")
WARNS = sdk("--lib", "confidential::zether_tax::tests::ztax_warns_paid_pay_id_and_changed_account")
HIDDEN = sdk("--lib", "confidential::pool_tax::tests::pay::taxpay_reference_of_a_hidden_set")
PAID = sdk("--test confidential_tax", "tax_warns_paid_pay_id")
_POOL = "confidential::pool_withdraw::tests::"
HELD = sdk("--lib", f"{_POOL}pool_relayer_held_by_first_account")
BEFORE = sdk("--lib", f"{_POOL}pool_relayer_nonces_read_before_the_row")
SELF = sdk("--lib", f"{_POOL}self_relay_holds_its_gateway_while_it_may_land")
_READ = """        // before the rows' states, never after them
        let nonces = follow::nonces(sdk, &all).await;
"""
_OVER = "at.is_some_and(|at| at >= *block) && "
_LOOK = "let all = ops.iter().filter(|r| r.hidden == row.hidden).chain(main);"
_ALL = "now.others.iter().all(shown)"

TASKS = {}
TASKS["AL2"] = [
    ("own-name-alone", [(STATE, " || !paying.is_none_or(told) {", " {\n            let _ = told;")], WRITE, "signed"),
    (
        "looked-up-before-the-write",
        [
            (STATE, "    let mut stale = false;\n", "    let mut stale = false;\n    let early = rows(sdk).await?;\n"),
            (STATE, _LOOK, "let all = early.iter().chain(main);"),
        ],
        WRITE,
        'left: "Ok"',
    ),
    (
        "the-payment-is-another-of-itself",
        [(STATE, "        .filter(|(of, _)| of != name)\n", "")],
        WRITE,
        "of the same payment",
    ),
    (
        "the-same-set-or-stale",
        [(STATE, _ALL, f"now.others.len() == p.told.others.len() && {_ALL}")],
        WRITE,
        "told, expired",
    ),
    (
        "a-spent-nonce-warns-of-nothing",
        [
            (
                STATE,
                "r.end() != Some(End::Expired) && (named",
                "!matches!(r.end(), Some(End::Expired | End::Consumed)) && (named",
            )
        ],
        WRITE,
        "spent",
    ),
    (
        "one-that-waits-for-its-verdict-is-not-counted",
        [(STATE, "r.end() != Some(End::Expired) && (named", "r.end() != Some(End::Expired) && !r.pending() && (named")],
        WRITE,
        "waits",
    ),
    (
        "no-reference-is-one",
        [(STATE, "    if id.bytes().all(|b| b == b'0') {", "    if id.is_empty() {")],
        WRITE,
        'left: "PreparedStale"',
    ),
    (
        "a-hidden-set-looks-at-its-own",
        [(STATE, _LOOK, _LOOK.replace("chain(main)", "chain(main.iter().take(0))"))],
        HIDDEN,
        "the hidden set's",
    ),
    (
        "the-warning-names-nothing",
        [
            (
                ZTAX,
                'let v = format!("a payment of this wallet already carries this reference: {ops}");',
                'let v = format!("a payment of this wallet already carries this reference{}", &ops[..0]);',
            )
        ],
        ZETHER,
        "taxpay_reference_compared_at_submit",
    ),
    (
        "a-pruned-spent-nonce-warns-of-nothing",
        [(STATE, "filter(|_| end != End::Expired)", "filter(|_| end == End::Landed)")],
        WARNS,
        "consumed",
    ),
    (
        "any-word-confirms-all",
        [(PTAX, "match paid.iter().all(|op| shown.contains(op)) {", "match paid.is_empty() || !shown.is_empty() {")],
        PAID,
        "one more since: refused, not warned of",
    ),
]

STUB = sdk("--lib", "op::state::tests::a_pruned_payment_keeps_the_references_it_paid")
NAMED = sdk("--lib", "confidential::zether_tax::tests::taxpay_reference_name_keyed")
FAR = sdk("--test confidential_tax", "tax_warns_reference_paid_from_another_account")
ZFAR = sdk("--lib", "confidential::zether_tax::tests::ztax_warns_reference_paid_from_another_account")
UFAR = sdk("--lib", "confidential::pool_tax::tests::pay::zpool_tax_warns_reference_paid_under_another_ua")
PRUNED = sdk("--test confidential_tax", "tax_warns_paid_pay_id_after_the_prune")
ZREAD = "clients/scaas-sdk/src/confidential/zether_tax_read.rs"
PREAD = "clients/scaas-sdk/src/confidential/tax_read.rs"
_OF = '[&b"reference/"[..], chain_uid, token, pay_id].concat()'
_KEEPS = "filter(|_| end != End::Expired)"
_ENDS = "                payments.insert(name.clone(), end);\n"

_BY = "by: (seed, w32(uid)?),"
NOTETAX = "clients/scaas-sdk/src/confidential/pool_tax.rs"
TASKS["REFNAME"] = [
    ("the-prune-drops-the-name", [(STATE, _KEEPS, "filter(|_| false)")], PRUNED, "consumed: Ok"),
    (
        "one-that-spent-nothing-warns",
        [(STATE, _KEEPS, "filter(|_| true)")],
        PRUNED,
        "expired: PayIdPaid",
    ),
    (
        "a-landing-drops-a-spent-ones-name",
        [(STATE, _ENDS, "                references.remove(name);\n" + _ENDS)],
        STUB,
        "landed",
    ),
    (
        "the-stubs-name-alone",
        [(STATE, "                held.insert(r.clone());", "                *held = [r.clone()].into();")],
        STUB,
        "consumed",
    ),
    (
        "the-submit-looks-at-no-stub",
        [(STATE, "add(&mut st.ops, &[], &st.references, now)?;", "add(&mut st.ops, &[], &References::new(), now)?;")],
        WRITE,
        "landed, told false",
    ),
    (
        "the-review-looks-at-no-stub",
        [(PTAX, "same_reference(&rows, &stubs,", "same_reference(&rows, &Default::default(),")],
        PRUNED,
        "consumed: Ok",
    ),
    (
        "the-zether-review-looks-at-no-stub",
        [(ZTAX, "same_reference(&t.rows, &t.stubs,", "same_reference(&t.rows, &Default::default(),")],
        WARNS,
        "consumed",
    ),
    (
        "a-kept-row-hides-the-stub",
        [(STATE, "if here && of != name {", "if here && of != name && !others.iter().any(|o| o.0 == *of) {")],
        STUB,
        "a kept one and a pruned one",
    ),
    ("a-payment-is-told-of-itself", [(STATE, "if here && of != name {", "if here {")], STUB, 'p, Some("r3")'),
    (
        "the-row-is-written-without-the-name",
        [(SUBMIT, ".and_then(|p| p.told.reference.clone())", ".and_then(|_| None)")],
        PRUNED,
        "consumed: Ok",
    ),
    (
        "the-pay-id-is-the-name",
        [(PREAD, "then(|| keyed(seed, &of))", "then(|| keyed(seed, &of).map(|_| hex(pay_id)))")],
        PRUNED,
        "consumed: the store tells the reference",
    ),
    ("one-name-for-every-token", [(ZREAD, _OF, _OF.replace("token, ", "&[0; 20], "))], NAMED, "contains(&one)"),
    ("one-name-for-every-chain", [(ZREAD, _OF, _OF.replace("chain_uid, ", "&[0; 32], "))], NAMED, "contains(&one)"),
    ("a-payments-kind-of-input", [(ZREAD, _OF, _OF.replace("reference/", "payment/"))], NAMED, "payment.contains"),
    # the lookup narrowed to who pays: the account, the note's route, the UA
    (
        "the-pqz-review-looks-at-its-own-account",
        [
            (
                PTAX,
                "same_reference(&rows, &stubs,",
                "same_reference(rows.iter().filter(|x| x.from.eq_ignore_ascii_case(&hex(&ua))), &stubs,",
            )
        ],
        FAR,
        "another account's row: Ok",
    ),
    (
        "the-zether-review-looks-at-its-own-account",
        [
            (
                ZTAX,
                "same_reference(&t.rows, &t.stubs,",
                "same_reference(t.rows.iter().filter(|x| r.from.is_none_or(|ua| x.from.eq_ignore_ascii_case(&hex(&ua)))), &t.stubs,",
            )
        ],
        ZFAR,
        "another account's row",
    ),
    (
        "the-reference-is-named-by-account",
        [
            (
                ZTAX,
                _BY,
                "by: (seed, { let (u, a) = (w32(uid)?, k.read.from.unwrap_or_default()); std::array::from_fn(|i| u[i] ^ a[i]) }),",
            )
        ],
        ZFAR,
        "another account's stub",
    ),
    (
        "a-notes-review-looks-at-no-other-notes-row",
        [
            (
                ZTAX,
                "same_reference(&t.rows, &t.stubs,",
                "same_reference(t.rows.iter().filter(|x| r.from.is_some() || x.pool.is_none()), &t.stubs,",
            )
        ],
        UFAR,
        "another UA's row",
    ),
    (
        "the-reference-is-named-by-the-notes-ua",
        [(NOTETAX, "by: (&*set, at.chain_uid),", "by: (&*set, std::array::from_fn(|i| at.chain_uid[i] ^ ua[i])),")],
        UFAR,
        "another UA's stub",
    ),
]

DEX = "clients/scaas-sdk/src/dex.rs"

TASKS["DEX"] = [
    (
        "a-group-is-shown-an-order",
        [(DEX, "    if matches!(signer, KeyRef::BlsMulti { .. }) {", "    if false {")],
        sdk("--test dex", "a_group_is_no_order_signer"),
        "Argument",
    ),
]

LOOKS = sdk("--lib", "confidential::zether_tax::tests::taxpay_first_attempt_lands_between_the_looks")
_AGAIN = "    if all.iter().any(|(_, now, _)| over(now)) {"

TASKS["LOOKS"] = [
    ("each-is-looked-at-once", [(FOLLOW, _AGAIN, "    if false && over(&all[0].1) {")], LOOKS, "PaymentNonceSpent"),
    (
        "a-spent-nonce-looks-no-further",
        [(FOLLOW, "OpState::Landed { .. } | OpState::Consumed { .. });\n    if", "OpState::Landed { .. });\n    if")],
        LOOKS,
        "PaymentNonceSpent",
    ),
    (
        "the-second-look-is-dropped",
        [(FOLLOW, "                (*now, *at) = look(&r.op).await?;", "                look(&r.op).await?;")],
        LOOKS,
        "PaymentNonceSpent",
    ),
    (
        "a-review-goes-by-the-rows-alone",
        [
            (
                ZTAX,
                "        let looks = follow::attempts(sdk, own, fresh).await?;",
                "        let mut looks = follow::attempts(sdk, own, fresh).await?;\n        looks.retain(|_| !fresh);",
            )
        ],
        sdk("--lib", "confidential::zether_tax::tests::taxpay_landing_told_while_the_send_writes"),
        "told",
    ),
]

CLEARED = sdk("--lib", "confidential::pool_notes::tests::a_kept_plaintext_is_in_no_command")
_SHOWN = "    let b = super::json_bytes(&(fields, changes))?;"

TASKS["CLEARED"] = [
    (
        "the-shown-fields-in-a-plain-buffer",
        [(SHARED, _SHOWN, "    let b = serde_json::to_vec(&(fields, changes)).map_err(|_| SdkError::Internal)?;")],
        CLEARED,
        "second_shared.rs",
    ),
    (
        "a-record-in-a-plain-buffer",
        [
            (
                PREAD,
                "let plain = super::json_bytes(&(&self.name, r))?;",
                "let plain = serde_json::to_vec(&(&self.name, r)).map_err(|_| SdkError::Internal)?;",
            )
        ],
        CLEARED,
        "tax_read.rs",
    ),
    (
        "the-tags-words-in-a-plain-buffer",
        [
            (
                "clients/ua-rs/src/wallet/store_seal.rs",
                "&Zeroizing::new([&r[..], data].concat())",
                "&[&r[..], data].concat()",
            )
        ],
        CLEARED,
        "a_kept_plaintext_is_in_no_command",
    ),
    (
        "the-debit-in-a-plain-string",
        [
            (
                "clients/ua-rs/src/facade/pqz/step1.rs",
                "let debit = crate::facade::json_bytes(|w| serde_json::to_writer(w, &debit))?;",
                "let debit = Value::Object(debit).to_string().into_bytes();",
            )
        ],
        CLEARED,
        "step1.contains",
    ),
]

PKEYS = "clients/ua-rs/src/facade/pqz/tax_read.rs"
KEYFILE = (
    "cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline "
    "--no-default-features --features wallet,zether,pqz,pqz-set-n2304-kmax4096,fam-evm,vectors --test tax_build -- --exact tax_key_cache"
)

TASKS["KEYFILE"] = [
    (
        "a-file-is-taken-as-checked",
        [(PKEYS, "            imported: entries.clone(),", "            imported: vec![],")],
        KEYFILE,
        "its own",
    ),
    ("a-file-is-checked-at-every-use", [(PKEYS, "        self.imported.retain(|x| *x != e);\n", "")], KEYFILE, "once"),
]

BYTES = sdk("--lib", "op::tests::kept_records_are_bounded_by_their_bytes")
LIVE = sdk("--lib", "op::tests::a_live_payments_record_never_gives_way")
MOVED = sdk("--lib", "confidential::zether_tax::tests::taxpay_two_prepares_one_payment")
_SUM = "            || self.tax.values().map(size).sum::<usize>() + size(v) > TAX_BYTES\n"

TASKS["KEPT"] = [
    ("by-count-alone", [(STATE, _SUM, "            || false && size(v) > TAX_BYTES\n")], BYTES, '"b"'),
    ("by-bytes-alone", [(STATE, "while self.tax.len() >= TAX_MAX\n            ||", "while")], LIVE, "decided"),
    (
        "the-one-written-over-counts-twice",
        [(STATE, "        self.tax.remove(name);\n        while", "        while")],
        BYTES,
        "written over",
    ),
    (
        "a-post-that-ended-is-a-change",
        [(STATE, ".map(|r| (r.op.clone(), r.end()))", ".map(|r| (r.op.clone() + &r.state, r.end()))")],
        MOVED,
        "signed, sent",
    ),
    (
        "an-end-is-no-change",
        [
            (STATE, ".map(|r| (r.op.clone(), r.end()))", ".map(|r| (r.op.clone(), None))"),
            (STATE, "ended: ours.filter_map(Row::end).chain(stub).max(),", "ended: stub,"),
        ],
        MOVED,
        "sent, expired",
    ),
]

L1FEE = sdk("--lib", "op::tests::no_signature_leaves_for_the_l1_fee")

TASKS["L1FEE"] = [
    (
        "the-signed-bytes-are-asked",
        [(QUOTE, "        _ => probe(signed),", "        _ => calldata.to_vec(),")],
        L1FEE,
        "unsigned",
    ),
    (
        "the-unsigned-length-is-asked",
        [(QUOTE, "        _ => probe(signed),", "        _ => probe(unsigned),")],
        L1FEE,
        "of its length",
    ),
]

PLIB = "smartcontracts/evm/src/pqz/pool/PqzPoolTaxLib.sol"


def pooltax(name):
    """One test of the pool's taxed payment on kind 12."""
    run = "../../scripts/capped forge test --match-path test/pqz/pool/PqzPoolTax.t.sol"
    return f"cd smartcontracts/evm && {run} --match-contract PqzPoolTax12Test --match-test '^{name}[(]'"


_PARTIES = "        _checkParties(b, payee);\n"
_CLASS = "        ConfTaxLib.requireLive(b.taxClass);\n"
_RECORD = "        (payee, feeB) = _checkRecord(b);\n"
_ENV1 = "        if (o.envTax.length != 0) m = "

TASKS["POOLTAX"] = [
    (
        "the-keys-before-the-class",
        [(PLIB, _PARTIES, ""), (PLIB, _RECORD, _RECORD + _PARTIES)],
        pooltax("test_refusalOrder"),
        "StaleKeyVersion",
    ),
    (
        "the-record-before-a-live-class",
        [(PLIB, _CLASS + _RECORD, _RECORD + _CLASS)],
        pooltax("test_refusalOrder"),
        "PoolStepAUnknown",
    ),
    (
        "the-recorded-fee-has-no-cap",
        [(PLIB, "        PqzPoolWithdrawLib._feeAmounts(0, feeB, 0);\n", "")],
        pooltax("test_recordBackstops_refused"),
        "next call did not revert as expected",
    ),
    (
        "the-payee-may-be-the-auditor",
        [(PLIB, "if (h[3] != 0 && ua[j] == ua[3])", "if (j != 0 && h[3] != 0 && ua[j] == ua[3])")],
        pooltax("test_recordBackstops_refused"),
        "KeyReused",
    ),
    (
        "keys-compared-by-pointer",
        [
            (PLIB, "h[3] = ka.codehash;", "h[3] = bytes32(uint256(uint160(ka)));"),
            (PLIB, "h[j] = k.codehash;", "h[j] = bytes32(uint256(uint160(k)));"),
        ],
        pooltax("test_keyReused_eachPair"),
        "!= KeyReused(",
    ),
    (
        "the-second-envelope-lost-in-one-layout",
        [(PLIB, _ENV1, "        if (o.envTax.length != 0 && !(f.shared && o.envPayee.length != 0)) m = ")],
        pooltax("test_everyForm_precompile"),
        "the main blob",
    ),
    (
        "the-floor-in-force-without-a-fee-leg",
        [
            (
                PLIB,
                "abi.encode(b.minAmt, b.feeRateLo, b.feeFloor,",
                "abi.encode(b.minAmt, b.feeRateLo, f.feeLeg ? b.feeFloor : 7,",
            )
        ],
        pooltax("test_noFeeLeg_floorsInForce_wordsZero"),
        "the fee words",
    ),
]

PTRACE = sdk("--lib", "confidential::pool_tax::tests::pay::zpool_tax_prepare_and_quote_trace")
ZTRACE = sdk("--lib", "confidential::zether_tax::tests::ztax_prepare_and_quotes_trace")
POOLT = "clients/scaas-sdk/src/confidential/pool_tax.rs"
_SHORT = "            let short = matches!(e, SdkError::Tax(TaxRefusal::BalanceBelowTotal));\n"
_REST = "    let rest = rest.ok_or(TaxRefusal::BalanceBelowTotal)?;\n"

TASKS["TRACE"] = [
    (
        "a-short-balance-asks-once-more",
        [
            (
                ZTAX,
                _SHORT,
                _SHORT
                + '            let _ = Op::reads(sdk, &r.chain, "zether", &KeyRef::Signed { signer: hex(&ua) }, None).await;\n',
            )
        ],
        ZTRACE,
        "left == right",
    ),
    (
        "a-short-note-asks-once-more",
        [
            (
                POOLT,
                _REST,
                '    if rest.is_none() {\n        let _ = Op::reads(sdk, at.chain, "zether", &signer, None).await;\n    }\n'
                + _REST,
            )
        ],
        PTRACE,
        "left == right",
    ),
]

_TO_COME = 'true => !matches!(self.detail.as_str(), "SimRefused" | "TxReplaced")'
TASKS["S13"] = [
    (
        "the-last-own-account-alone",
        [
            (
                STATE,
                "        let held = self.tried.get_or_insert_default()",
                "        self.tried = None;\n        let held = self.tried.get_or_insert_default()",
            )
        ],
        HELD,
        "each account, its nonce",
    ),
    (
        "an-account-without-its-nonce",
        [(SUBMIT, "            noted.sent_by(who, nonce);", "            noted.sent_by(who, nonce * 0);")],
        HELD,
        "one record an account",
    ),
    (
        "the-last-nonce-not-the-higher",
        [(STATE, "        *held = nonce.max(*held);", "        *held = nonce;")],
        HELD,
        "one record an account",
    ),
    (
        "a-copy-drops-a-record",
        [(STATE, "in old.tried.into_iter().flatten() {", "in old.tried.into_iter().flatten().take(0) {")],
        HELD,
        "what either copy holds",
    ),
    (
        "recorded-before-the-simulation",
        [
            (
                SUBMIT,
                "                Ok(g) => {\n",
                "                Ok(g) => {\n                    row.sent_by(String::new(), 0);\n",
            )
        ],
        HELD,
        "nothing went out",
    ),
    (
        "freed-on-the-rows-own-word",
        [
            (
                POOL,
                "self.settled.contains(&r.op) &&",
                (
                    'let word = ["SimRefused", "TxFinalFailed", "TxReplaced"].contains(&r.detail.as_str());\n'
                    "                (word || self.settled.contains(&r.op)) &&"
                ),
            )
        ],
        HELD,
        "the first one's stands",
    ),
    (
        "freed-on-no-answer",
        [(STATE, "tried.is_empty() || read.is_some_and(past)", "tried.is_empty() || read.is_none_or(past)")],
        HELD,
        "no answer",
    ),
    (
        "never-freed-by-a-nonce",
        [(STATE, "tried.is_empty() || read.is_some_and(past)", "tried.is_empty() || read.is_some_and(past) && false")],
        HELD,
        "both are past",
    ),
    (
        "an-older-builds-row-is-free",
        [(STATE, "            return self.raw.is_none();\n", "            return true;\n")],
        HELD,
        "an older build's row",
    ),
    (
        "an-older-builds-row-is-held-without-a-transaction",
        [(STATE, "            return self.raw.is_none();\n", "            return false;\n")],
        HELD,
        "no own account's transaction",
    ),
    (
        "the-nonces-read-after-the-row",
        [
            (POOL, _READ, ""),
            (
                POOL,
                "        let (mut rows, mut settled) = (vec![], vec![]);\n",
                "        let nonces = follow::nonces(sdk, &all).await;\n        let (mut rows, mut settled) = (vec![], vec![]);\n",
            ),
        ],
        BEFORE,
        "lands as asked: freed while its row looks live",
    ),
    (
        "the-rows-block-is-not-compared",
        [(STATE, _OVER, "at.is_some() && *block > 0 && ")],
        BEFORE,
        "behind",
    ),
    (
        "a-relayer-with-the-job-is-free",
        [(POOL, 'let moved = r.path == "self" && without;', 'let moved = r.path == "self" && (without || true);')],
        SELF,
        "its gateway holds it",
    ),
    ("a-send-still-to-come-is-over", [(STATE, _TO_COME, "true => false")], SELF, "it may still be sent"),
    ("a-refused-simulation-holds", [(STATE, _TO_COME, "true => true")], SELF, "refused before it was sent"),
    ("a-replaced-one-is-still-to-come", [(STATE, ' | "TxReplaced")', ")")], SELF, "its nonce went to another one"),
    (
        "an-imported-refused-row-holds",
        [(STATE, _TO_COME, _TO_COME + ' || self.state == "imported"')],
        HELD,
        "imported, refused",
    ),
    (
        "an-imported-row-is-over",
        [(STATE, _TO_COME, _TO_COME + ' && self.state != "imported"')],
        HELD,
        "imported, never sent",
    ),
    (
        "an-earlier-nonce-says-this-one-is-out",
        [(STATE, "own && self.tx_nonce.is_some_and(|t| *n >= t)", "own && (self.tx_nonce.is_some() || *n > 0)")],
        HELD,
        "still to be sent",
    ),
]

LANDED = sdk("--test confidential_tax", "taxpay_landing_outlives_a_spent_nonce")
_SPENT = "over && !landed.iter().any(|l| l.same_nonce(x))"
TASKS["SPENT"] = [
    ("a-spent-one-is-not-named", [(PTAX, "over && !x.spends_note() && !landed.iter().any(|l| l.same_nonce(x))", "over && !x.spends_note() && !landed.iter().any(|l| l.same_nonce(x)) && false")], LANDED, "its own nonce"),
    ("nonces-compared-by-number", [(PTAX, "l.same_nonce(x)", "l.nonce == x.nonce")], LANDED, "another account"),
    ("one-on-the-landed-ones-nonce-is-named", [(PTAX, "over && !x.spends_note() && !landed.iter().any(|l| l.same_nonce(x))", "over && !x.spends_note()")], LANDED, "first"),
    (
        "a-stub-beside-a-row-is-not-named",
        [(PTAX, "all.pruned() || paid.is_empty()", "paid.is_empty()")],
        LANDED,
        "two landed, one pruned",
    ),
]

VAULT = "clients/pqvault-core/src/vault.rs"
TASKS["VAULT"] = [
    (
        "a-batch-as-long-as-any-typed-data",
        [(VAULT, "const TYPED_MAX: usize = 64 * 1024;", "const TYPED_MAX: usize = 1_310_720;")],
        (
            "cd clients/pqvault-core && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline "
            "--test devices -- --exact every_batch_is_a_call_the_sdk_takes"
        ),
        "Argument",
    )
]

ZSENT = "clients/scaas-sdk/src/confidential/zether_tax_sent.rs"
PSENT = "clients/scaas-sdk/src/confidential/pqz_tax_sent.rs"


def zsent(name):
    return sdk("--lib", f"confidential::zether_tax::tests::sent::ztax_sent_{name}")


def psent(name):
    return sdk("--test confidential_tax_sent", f"tax_sent_{name}")


_REFUSED = "(1, 1, 0) => Err(SdkError::PqzOpeningUnsupported),"
PFAULT = sdk("--lib", "confidential::pqz_tax_sent::tests::tax_sent_fault_ends_the_call")
_TAXED = "read.await?.into_iter().flatten().collect();"
_TOLD = "for s in read.await?.into_iter().flatten() {"
_HEAVY = "    sdk.heavy(move || {"
_END = "    .await\n}\n\nimpl super::Confidential {"
_AGAIN = """    .await;
    if got.as_ref().is_ok_and(|g| !g.refused.is_empty()) {
        let again = |b: At| fetch(&pool, b, at, who, r.from);
        pool.read_at_block(final_block(&chain_profile), PURPOSE, again).await?;
    }
    got
}

impl super::Confidential {"""
_FINAL = ".read_at_block(final_block(&chain_profile), PURPOSE, read)"
_HEAD = ".read_at_block(scaas_rpc::pool::BlockChoice::Latest, PURPOSE, read)"


def ended(file, text, walk, fault, refuse):
    """What both routes' lists share: the head, a request after a key, a refusal and a fault taken for each other."""
    return [
        (
            "a-request-after-a-key",
            [(file, _HEAVY, "    let got = sdk.heavy(move || {"), (file, _END, _AGAIN)],
            walk,
            "one that is refused",
        ),
        ("a-refused-payment-hides-the-next", [(file, refuse, text)], walk, "requests_before_the_key"),
        ("a-fault-is-answered", [(file, "Err(e) => return Err(e.into()),", "Err(_) => break,")], fault, "fault"),
    ]


TASKS["SENT"] = [
    (
        "another-payment-kem-slot",
        [("clients/scaas-sdk/src/confidential/words.rs", "PAYMENT_KEM_SLOT: u64 = 27;", "PAYMENT_KEM_SLOT: u64 = 28;")],
        sdk("--lib", "confidential::pqz_tax_sent::tests::taxed_blob_record_is_the_contracts"),
        "the payment KEM slot",
    ),
    *(
        (f"zether-{n}", *rest)
        for n, *rest in ended(
            ZSENT,
            "                refused.push(*counter);\n                break;",
            zsent("requests_before_the_key"),
            zsent("fault_ends_the_call"),
            "                refused.push(*counter);\n                continue;",
        )
    ),
    *(
        (f"pqz-{n}", *rest)
        for n, *rest in ended(
            PSENT,
            "            Err(Error::Argument) => {\n                refused.push(*counter);\n                break;\n            }",
            psent("requests_before_the_key"),
            PFAULT,
            "            Err(Error::Argument) => refused.push(*counter),",
        )
    ),
    (
        "zether-the-walk-stops-at-another-payment",
        [(ZSENT, _TOLD, _TOLD.replace("flatten()", "map_while(|s| s)"))],
        zsent("walks_the_counter"),
        "the first call",
    ),
    (
        "zether-a-refused-payment-ends-the-call",
        [(ZSENT, "            Err(Error::Argument) => {", "            Err(Error::Argument) if words.is_empty() => {")],
        zsent("requests_before_the_key"),
        "Argument",
    ),
    (
        "zether-an-envelope-that-does-not-open-is-filled",
        [
            (
                ZSENT,
                "        SentReference::Unavailable => TaxSentReference::Unavailable,",
                """        SentReference::Unavailable => TaxSentReference::Opened {
            reference: InvoiceReference {
                salt: hex(&[9; 32]),
                pay_no: hex(&[9; 32]),
            },
        },""",
            )
        ],
        zsent("reference_unavailable"),
        "the key is another now",
    ),
    ("zether-the-words-are-the-heads", [(ZSENT, _FINAL, _HEAD)], zsent("final_block_only"), "the final block"),
    (
        "pqz-the-walk-stops-at-another-debit",
        [(PSENT, _TAXED, _TAXED.replace("flatten()", "map_while(|s| s)"))],
        psent("walks_the_counter"),
        "Registry",
    ),
    (
        "pqz-a-refused-payment-ends-the-call",
        [
            (
                PSENT,
                "            Err(Error::Argument) => refused.push(*counter),",
                "            Err(Error::Argument) if words.is_empty() => refused.push(*counter),",
            )
        ],
        psent("requests_before_the_key"),
        "Argument",
    ),
    ("pqz-the-words-are-the-heads", [(PSENT, _FINAL, _HEAD)], psent("final_block_only"), "the final block"),
    (
        "pqz-an-opening-tokens-debit-to-the-plain-reader",
        [(PSENT, "(1, own, 1) => Ok(Class::Opening { own: own == 1 }),", "(1, _, 1) => Ok(Class::Registry),")],
        psent("walks_the_counter"),
        "Opening",
    ),
    (
        "pqz-an-own-key-tokens-debit-to-the-registry-key",
        [(PSENT, _REFUSED, "(1, 1, 0) => Ok(Class::Registry),")],
        psent("own_key_token_refused"),
        "PqzOpeningUnsupported",
    ),
    (
        "pqz-the-sdk-accepts-the-exposure-itself",
        [
            (PSENT, _REFUSED, "(1, 1, 0) => Ok(Class::Token),"),
            (PSENT, "    Registry,\n    /// with", "    Registry,\n    Token,\n    /// with"),
            (
                PSENT,
                "    Registry(Box<PqzKey>),",
                "    Registry(Box<PqzKey>),\n    Token(scaas_ua::facade::pqz::PqzTokenKey),",
            ),
            (
                PSENT,
                "            Class::Opening { own } => Key::Opening(",
                """            Class::Token => Key::Token(w.pqz_token_key_without_opening(
                account,
                index,
                &self.chain_uid,
                &self.token,
                version,
            )?),
            Class::Opening { own } => Key::Opening(""",
            ),
            (
                PSENT,
                "            Key::Registry(k) => k.read_sent_tax(at),",
                "            Key::Registry(k) => k.read_sent_tax(at),\n            Key::Token(k) => k.read_sent_tax(at, Some(&scaas_ua::facade::pqz::AcceptTokenKeyExposure { chain_uid: at.chain_uid, token: at.token })),",
            ),
        ],
        psent("own_key_token_refused"),
        "PqzOpeningUnsupported",
    ),
    (
        "pqz-the-holders-counter-before-the-refusal",
        [(PSENT, " && class_of(&slot0).is_ok()", "")],
        psent("own_key_token_refused"),
        "no word of the holder",
    ),
    (
        "pqz-the-key-class-out-of-the-blob",
        [
            (PSENT, "    let holder = Holder {", "    let mut holder = Holder {"),
            (
                PSENT,
                "            let v = s.version.ok_or(Error::Argument)?;\n",
                """            let v = s.version.ok_or(Error::Argument)?;
            holder.class = match s.record.opening {
                true => Class::Opening { own: true },
                false => Class::Registry,
            };
""",
            ),
        ],
        psent("walks_the_counter"),
        "SharedOpening",
    ),
    (
        "pqz-one-version-reads-all",
        [(PSENT, "holder.key(v)?", "holder.key(0)?")],
        psent("after_key_rotation"),
        "Registry",
    ),
    (
        "pqz-the-auditor-is-the-tokens-current-one",
        [(PSENT, 'match epoch == field(&self.slot0, "auditorEpoch") {', "match epoch == epoch {")],
        psent("walks_the_counter"),
        "Opening",
    ),
    (
        "pqz-a-listed-auditor-is-not-looked-for",
        [(PSENT, "            if !listed {", "            if r.auditor_on {")],
        psent("walks_the_counter"),
        "Opening",
    ),
    (
        "pqz-the-second-envelope-is-not-tried",
        [(PSENT, "            if got.reference.is_none() {", "            if got.reference.is_none() && false {")],
        psent("reference_unavailable"),
        "the other envelope",
    ),
]

ENTRIES = "clients/ua-rs/src/wallet/entries/mod.rs"
BOUND = (
    "cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --test entries"
    " -- --exact entries_proof_has_its_own_bound"
)
TASKS["PROOF"] = [
    (
        "a-proof-of-64-KiB-at-most",
        [(ENTRIES, "const MAX_PROOF: usize = 512 * 1024;", "const MAX_PROOF: usize = 64 * 1024;")],
        BOUND,
        "proof of 65537 bytes",
    ),
    (
        "every-bytes-as-long-as-a-proof",
        [(ENTRIES, '("bytes", "proof") if', '("bytes", _) if')],
        BOUND,
        "accHint of 65537 bytes",
    ),
]

EIP712 = "clients/ua-rs/src/wallet/eip712.rs"
_RS = "cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline"
ONCE = f"{_RS} --lib -- --exact wallet::eip712::tests::a_type_is_looked_up_once_per_pass"
_LEN = "const MAX_LEN: usize = 1_310_720;"
TASKS["TYPED"] = [
    (
        "typed-data-of-64-KiB-at-most",
        [(EIP712, _LEN, "const MAX_LEN: usize = 64 * 1024;")],
        f"{_RS} --test wallet_typed -- --exact typed_data_takes_a_pqzh_proof",
        "a proof of 327,680 B",
    ),
    (
        "typed-data-one-past-the-cap",
        [(EIP712, _LEN, "const MAX_LEN: usize = 1_310_721;")],
        f"{_RS} --test wallet_typed -- --exact typed_data_of_small_members_at_the_cap",
        "left: None",
    ),
    (
        "a-type-text-looked-up-for-every-value",
        [(EIP712, "            return *s;\n", "            let _ = s;\n")],
        ONCE,
        "a text looked up again",
    ),
    (
        "a-type-hashed-for-every-text",
        [(EIP712, "(fields, *hash)", "(fields, (*hash, keccak256(self.encode_type_of(name).as_bytes())).1)")],
        ONCE,
        "a type hashed again",
    ),
    (
        "a-chat-record-as-long-as-any-typed-data",
        [
            (
                "clients/ua-rs/src/wallet/pqchat.rs",
                "const TYPED_MAX: usize = 64 * 1024;",
                "const TYPED_MAX: usize = 1_310_720;",
            )
        ],
        sdk("--test pqchat_keys", "message_envelope_payload_and_content_rows", ",vectors"),
        "left: Ok(32784)",
    ),
]

if __name__ == "__main__":
    task = os.environ.get("AL4_TASK", "")
    if task not in TASKS:
        sys.exit(f"AL4_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-26-after-l4-small")
