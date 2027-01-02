# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z11: a second auditor of a Zether payment in `scaas-sdk`: the payer's side (SAU-0004, SAU-0040, SAU-0070), its own reader and
the payee's credit (SAU-0038, SAU-0042, SAU-0077)."""

_C11 = "clients/scaas-sdk/src/confidential"
_SEC = f"{_C11}/zether_second.rs"
_BOTH = f"{_C11}/second_shared.rs"  # what the payments of both schemes share
_READ11 = f"{_C11}/zether_second_read.rs"
_POOL11 = f"{_C11}/pool_withdraw.rs"
_FIT11 = f"{_C11}/zether_tax_fit.rs"


def _sdk11(module, name):
    """One lib test of scaas-sdk, by its whole path."""
    of = f"confidential::{module}::{name}"
    return f"cd clients/scaas-sdk && {CAPPED and '../../' + CAPPED}cargo test --locked -j 2 --features zether,zether-anon --lib -- --exact {of}"


_T = "zether_tax::tests::second"
_shown = _sdk11(_T, "second_transfer_shown_built_and_read")
_first = _sdk11(_T, "second_transfer_refused_first")
_legs = _sdk11(_T, "second_transfer_every_leg")
_taxed = _sdk11(_T, "second_tax_shown_built_and_read")
_tax_first = _sdk11(_T, "second_tax_refused_first")
_hidden_fee = _sdk11(_T, "second_tax_hidden_fee_unfit")
_listed = _sdk11(_T, "second_list_counts_each_reference_once")
_place = _sdk11(_T, "second_read_of_its_own_place")
_pool_c = _sdk11("pool_withdraw::tests", "second_hidden_withdraw_shown_built_and_read")
_pool_public = _sdk11("pool_withdraw::tests", "second_auditor_of_a_public_withdraw_is_unsupported")
_scan = _sdk11("pool_tax::tests", "second_auditor_payouts_stop_no_scan")

TASKS["Z11"] = [
    (
        "a-party-as-the-second-auditor",
        [(_SEC, "match parties.contains(&self.ua) {", "match parties.is_empty() {")],
        _first,
        "the payer",
    ),
    (
        "a-party-of-a-taxed-payment",
        [(f"{_C11}/zether_tax.rs", "            c.apart(&parties)?;\n", "")],
        _tax_first,
        'right: "SecondAuditorAsParty"',
    ),
    (
        "a-party-of-a-pool-payout",
        [(_POOL11, "    s.apart(&parties)?;\n", "")],
        _pool_c,
        "the payee",
    ),
    (
        "nobody-named",
        [(_BOTH, "ua if ua == [0; 32] => Err(SdkError::SecondAuditorRequired),\n        ", "")],
        _first,
        "nobody",
    ),
    (
        "a-key-that-is-nowhere",
        [(_SEC, "match shared.filter(|a| a.ua == ua) {", "match shared {")],
        _first,
        "no key",
    ),
    (
        "built-with-no-word",
        [(_BOTH, "match review || n.confirm.is_some() {", "match true {")],
        _shown,
        "no word",
    ),
    (
        "the-word-of-another-payment",
        [(_BOTH, "is_some_and(|c| *c != w)", "is_some_and(|c| c.is_empty())")],
        _shown,
        'right: "ConfirmationMissing"',
    ),
    (
        "every-leg-not-told",
        [(_SEC, "Form::Transfer(1) => {", "Form::Transfer(1..) => {")],
        _legs,
        "EVERY payee",
    ),
    (
        "the-second-auditor-drawn-as-a-decoy",
        [
            (
                f"{_C11}/zether.rs",
                "                                exclude.extend(p.second.iter().map(|s| hex(&s.named.ua)));\n",
                "",
            )
        ],
        _legs,
        "nobody to draw but C",
    ),
    (
        "the-cost-not-told",
        [(_SEC, """            out.push(own("secondAuditor.cost", POOL_COST.into()));\n""", "")],
        _pool_c,
        "no secondAuditor.cost",
    ),
    (
        "a-figure-guessed-for-a-transfer",
        [(_BOTH, "over(cost.ok_or(SdkError::GasUnquoted)?, l)", "over(cost.unwrap_or_default(), l)")],
        _first,
        'right: "GasUnquoted"',
    ),
    (
        "a-figure-guessed-for-a-pool-payout",
        [(_POOL11, "if second.is_some() && !priced {", "if second.is_some() && priced && variants.is_empty() {")],
        _pool_c,
        "no row",
    ),
    (
        "a-hidden-fee-with-no-proposal",
        [
            (
                _FIT11,
                "        if self.fee_leg {\n            let public",
                "        if self.envelopes > 9 {\n            let public",
            )
        ],
        _hidden_fee,
        "TxExceedsChainLimit",
    ),
    (
        "a-public-fee-proposed-that-does-not-fit",
        [(_FIT11, "cost(&public)?.filter(|c| within(*c, l.regular, l.block))", "cost(&public)?")],
        _hidden_fee,
        "HiddenFeeUnfit",
    ),
    (
        "a-form-without-one-goes-on",
        [(_BOTH, "Some(_) => Err(SdkError::SecondAuditorFormUnsupported),\n        None => Ok(()),", "_ => Ok(()),")],
        _pool_public,
        "public",
    ),
    (
        "a-position-of-another-list",
        [(_READ11, "filter(|s| s.ua == ua && s.index == *index)", "filter(|s| s.index == *index)")],
        _listed,
        "assertion `left == right` failed",
    ),
    (
        "a-reference-counted-twice",
        [(_READ11, "filter(|s| s.ua == ua && s.index == *index)", "filter(|s| s.ua == ua)")],
        _listed,
        "assertion `left == right` failed",
    ),
    (
        "the-as-given-mark-dropped",
        [
            (_READ11, "            of_the_read: s.pool(),", "            of_the_read: false,"),
            (_READ11, "hex(token), given, hex(entry_ref))", "hex(token), given && false, hex(entry_ref))"),
        ],
        _pool_c,
        "got.place.of_the_read",
    ),
    (
        "a-word-of-the-entry-from-another-address",
        [
            (
                _READ11,
                "    let words = second_at(pool, at, t, of).await?;\n    let s =",
                "    second_at(pool, at, Address::ZERO, of).await?;\n    let words = second_at(pool, at, t, of).await?;\n    let s =",
            )
        ],
        _place,
        "no word from a third address",
    ),
    (
        "the-tax-record-of-the-built-form",
        [
            (
                f"{_C11}/zether_tax_sent.rs",
                """            "secondAuditorPtrs[V]",
            "secondAuditorRecords[V]",
            "secondAuditorMemos[V]",
""",
                """            "entryPtrs[V]",
            "entries[V]",
            "memos[V]",
""",
            )
        ],
        _taxed,
        "called `Result::unwrap()` on an `Err` value: Ua(Argument)",
    ),
    (
        "a-scan-that-stops-at-a-second-auditor",
        [
            (
                f"{_C11}/pool_read.rs",
                "(1..=KIND_TAX_SECOND).contains(&rec[31])",
                "(1..=KIND_TAX).contains(&rec[31])",
            )
        ],
        _scan,
        "called `Result::unwrap()` on an `Err` value",
    ),
    (
        "a-payees-credit-with-a-second-auditor-missed",
        [
            (
                f"{_C11}/pool_read.rs",
                "matches!(rec[31], KIND_CREDIT | KIND_CREDIT_SECOND)",
                "matches!(rec[31], KIND_CREDIT)",
            )
        ],
        _scan,
        "assertion `left == right` failed",
    ),
    (
        "a-token-of-another-chain",
        [(_READ11, "match env.1.chain_uid == self.uid {", "match env.1.chain_uid != [0; 32] {")],
        _place,
        "the token's own chain",
    ),
    (
        "the-chain-not-asked-who-it-is",
        [
            (
                "clients/scaas-rpc/src/evm.rs",
                "        if id != self.number {\n            misfit(None);\n            return Ok(false);",
                "        if id == self.number {\n            misfit(None);\n            return Ok(true);",
            )
        ],
        _place,
        "nothing of a token is asked of another chain's node",
    ),
]
