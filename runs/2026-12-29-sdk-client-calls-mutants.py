# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the SDK calls the end-user clients lacked (docs/superpowers/plans/2026-12-28-sdk-client-calls.md): NOTICE (Part 4: the
notice before a Zether pool view key's import), SELLER (Part 2: a PQZ token's invoice), OFFER (Part 3: an invoice checked without a
read, then offered), REFERENCE (Part 5: the reference string's size and progress), FORMAT and CARRIER (Part 1: the QR format
core, and the SDK's reader and builder over it).
One list per task, chosen by SCC_TASK=<id>; record runs/2026-12-29-sdk-client-calls-<id>-mutants.txt (full output in the
git-ignored .log beside it). runs/mutants_lib.py on scripts/mutant_guard.py. Each mutant names its killing test and that test's
failure text. Usage: SCC_TASK=<id> python3 runs/2026-12-29-sdk-client-calls-mutants.py check | run [name ...]. UNAUDITED
tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

FEATURES = (
    "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,dex,admin,classical-roots,app-core,"
    "pqchat-records,near,algorand,cosmos,aptos,solana,soroban,sui,ton"
)
SRC = "clients/scaas-sdk/src/"
CONF, INVOICE = SRC + "confidential/", SRC + "tax/invoice.rs"
OFFER, SRS, VIEW = CONF + "tax_offer.rs", CONF + "pool_srs.rs", CONF + "pool_view.rs"
CLI = "clients/scaas-cli/src/calls.rs"
RUN = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline"


def sdk(target, name):
    """One test of the SDK, by its name in one target."""
    return f"cd clients/scaas-sdk && {RUN} --features {FEATURES} {target} -- --exact {name}"


def cli(name):
    return f"cd clients/scaas-cli && {RUN} --features dev-chain-profiles --test cli -- --exact {name}"


# the token's read asks for a word that names whoever `token_of` was given beside the token
_NAMED_IN_THE_READ = [
    (
        OFFER,
        "    let p = &pool;\n",
        "    let p = &pool;\n    let named: [u8; 32] = unhex(&buyer)?.try_into().unwrap_or_default();\n",
    ),
    (
        OFFER,
        "        let rec = word(p, &at, factory, &rec_slot(&to.into_array())).await?;",
        "        let _ = word(p, &at, factory, &named).await;\n"
        "        let rec = word(p, &at, factory, &rec_slot(&to.into_array())).await?;",
    ),
]

TASKS = {}

_NOTICE = sdk("--lib", "confidential::pool_view::tests::unconfirmed_check_issues_nothing")
TASKS["NOTICE"] = [
    (
        "a-request-by-the-notice",
        [
            (
                VIEW,
                "        let (ua, _, _) = named(&self.sdk, &scope)?;\n        Ok(before_import(&ua))",
                "        let (ua, _, _) = named(&self.sdk, &scope)?;\n"
                "        let (_, _, pool) = crate::op::evm(&self.sdk, &scope.chain)?;\n"
                "        std::thread::spawn(move || {\n"
                "            let rt = tokio::runtime::Runtime::new().unwrap();\n"
                "            let _ = rt.block_on(pool.at(scaas_rpc::pool::BlockChoice::Latest, None));\n"
                "        })\n"
                "        .join()\n"
                "        .unwrap();\n"
                "        Ok(before_import(&ua))",
            )
        ],
        _NOTICE,
        "a read before the notice",
    ),
    (
        "the-other-pools-text",
        [
            (
                CLI,
                'named("notice", sdk(cx)?.confidential().zether_anon_view_key_import_notice(scope)?)',
                'named("notice", format!("{} (PQZ)", sdk(cx)?.confidential().zether_anon_view_key_import_notice(scope)?))',
            )
        ],
        cli("view_key_tests::the_watching_notice_is_answered_before_anything_is_read"),
        "the SDK's words",
    ),
]

_ISSUED = sdk("--test confidential_tax", "tax_seller_issues_its_invoice")
_REFUSED = sdk("--test confidential_tax", "tax_seller_refused_as_its_buyer_would_be")
TASKS["SELLER"] = [
    (
        "a-fixed-salt",
        [(OFFER, "        salt: hex(&salt32()?),", "        salt: hex(&[7; 32]),")],
        _ISSUED,
        "a fresh salt each",
    ),
    (
        "signed-when-not-asked",
        [(CONF + "tax_seller.rs", "    match r.sign {\n", "    match r.sign || !r.sign {\n")],
        _ISSUED,
        "left",
    ),
    (
        "a-class-in-the-invoice",
        [
            (
                INVOICE,
                "    /// `None`: not signed\n    pub signed: Option<InvoiceSigned>,\n}",
                "    /// `None`: not signed\n    #[serde(rename = \"class\")]\n    pub signed: Option<InvoiceSigned>,\n}",
            )
        ],
        _ISSUED,
        "no class is stated",
    ),
    (
        "price-and-tax-in-different-scales",
        [
            (
                INVOICE,
                "        shielded(price.ok_or(SdkError::QrMalformed)?, scale)?;",
                "        price.ok_or(SdkError::QrMalformed)?;",
            )
        ],
        _REFUSED,
        "left",
    ),
    (
        "a-token-without-live-classes",
        [(OFFER, "    if token.classes.iter().all(|c| c.retired) {", "    if token.classes.is_empty() {")],
        _REFUSED,
        "left",
    ),
    ("the-payer-in-the-read", _NAMED_IN_THE_READ, _ISSUED, "a field of the invoice asked"),
]

_CHECKED = sdk("--test confidential_tax", "tax_offer_reads_after_the_check")
_ZETHER = sdk("--lib", "confidential::zether_tax::tests::ztax_offer_reads_after_the_check")
_FIRST = "    let checked = check(sdk, chain, &buyer, i)?;\n"
_THEN = "    let token = token_of(sdk, chain, &checked.invoice.token, buyer, kinds).await?;\n"
_LATE = [
    (
        OFFER,
        _FIRST + _THEN,
        "    let token = token_of(sdk, chain, &i.invoice.token, buyer.clone(), kinds).await?;\n" + _FIRST,
    )
]
_CHECK = "        super::tax_offer::check(&self.sdk, &chain, &buyer, &{})"
_READS = (
    "        super::tax_offer::offer(&self.sdk, &chain, buyer.clone(), &{}, &[10, 11, 12, 13])\n"
    "            .await\n"
    "            .ok();\n"
)


def check_reads(file, arg):
    line = _CHECK.format(arg)
    return [(CONF + file, line, _READS.format(arg) + line)]


_RETIRED = "        retired: of(true, &matching_classes(&every, stated)),"
_UNTAXED = "        untaxed: stated == StatedTax::Nothing,"
_CLASSES = sdk("--test confidential_tax_invoice", "tax_invoice_class_match")
TASKS["OFFER"] = [
    ("a-single-class-chosen", [(INVOICE, _UNTAXED, _UNTAXED[:-1] + " && ids.len() > 1,")], _CLASSES, "offer.untaxed"),
    (
        "a-retired-class-dropped",
        [(INVOICE, _RETIRED, "        retired: Vec::from(&of(true, &matching_classes(&every, stated))[..0]),")],
        _CHECKED,
        "left",
    ),
    (
        "the-payee-in-the-read",
        _NAMED_IN_THE_READ
        + [(OFFER, _THEN, _THEN.replace("buyer, kinds", "checked.invoice.to.clone(), kinds"))],
        _CHECKED,
        "the same requests",
    ),
    ("the-check-reads", check_reads("pqz_tax.rs", "invoice"), _CHECKED, "nothing asked"),
    ("the-check-reads-zether", check_reads("zether_tax_seller.rs", "i"), _ZETHER, "nothing asked"),
    ("read-before-the-signature", _LATE, _CHECKED, "nothing asked"),
    ("read-before-the-signature-zether", _LATE, _ZETHER, "nothing asked"),
    (
        "another-chains-invoice-signed-over-ours",
        [(INVOICE, "        if !same(&self.invoice.chain_uid, chain_uid) {", "        if chain_uid.is_empty() {")],
        _CHECKED,
        "left",
    ),
]

_LOAD = sdk("--test zether_pool_reference", "reference_string_fetched_checked_and_kept")
TASKS["REFERENCE"] = [
    (
        "a-count-above-the-size",
        [(SRS, "a.2 = n as u64,", "a.2 += n as u64,")],
        _LOAD,
        "r.received <= size",
    ),
    (
        "a-count-that-goes-on-over-a-failover",
        [(SRS, "                *a = (sha, a.1.wrapping_add(1), 0);", "                a.0 = sha;")],
        _LOAD,
        "panicked",
    ),
    (
        "a-second-constant",
        [(SRS, "        let size = POOL_TRANSCRIPT_LEN as u64;", "        let size = 3_552_322;")],
        _LOAD,
        "left",
    ),
    (
        "a-request-by-the-progress",
        [
            (
                SRS,
                "        let (_, sha) = release(&self.sdk, &chain)?;\n",
                "        let (row, sha) = release(&self.sdk, &chain)?;\n"
                "        let list = crate::list(&row.transcript, scaas_rpc::Policy::Failover)?;\n"
                "        std::thread::spawn(move || {\n"
                "            let rt = tokio::runtime::Runtime::new().unwrap();\n"
                "            let _ = rt.block_on(scaas_rpc::file::fetch(&list, 1, &sha, |_, _| ()));\n"
                "        })\n"
                "        .join()\n"
                "        .unwrap();\n",
            )
        ],
        _LOAD,
        "the size asks nothing",
    ),
]

if __name__ == "__main__":
    task = os.environ.get("SCC_TASK", "")
    if task not in TASKS:
        sys.exit(f"SCC_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-29-sdk-client-calls")
