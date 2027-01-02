// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! One command per SDK call (CLI-SDK-0017): `"<group> <call>"`, the SDK call it runs, its flags (one struct's fields, flattened,
//! or one flag per parameter) and what it returns. `tests/cli.rs` holds this table equal to the SDK's public calls both ways,
//! with [`EXCLUDED`] named and reasoned.
use crate::flex::Flex;
use crate::{
    handle, hexed, js, named, review, unsigned, Cx, Fail, Out, Pool, Receive, Withdraw, H,
};
use scaas_sdk::account::*;
use scaas_sdk::admin::delay::HolderKind;
use scaas_sdk::admin::pqz_anon::*;
use scaas_sdk::admin::zether_anon::*;
use scaas_sdk::admin::*;
use scaas_sdk::app_core::*;
use scaas_sdk::confidential::pool_audit::*;
use scaas_sdk::confidential::pool_custody::*;
use scaas_sdk::confidential::pool_deposit::*;
use scaas_sdk::confidential::pool_notes::*;
use scaas_sdk::confidential::pool_ragequit::*;
use scaas_sdk::confidential::pool_tax::*;
use scaas_sdk::confidential::pool_view::*;
use scaas_sdk::confidential::pool_withdraw::*;
use scaas_sdk::confidential::*;
use scaas_sdk::dex::*;
use scaas_sdk::events::Subscription;
use scaas_sdk::op::{
    BlsMultiPart, ImportExpect, KeyRef, OpState, Prepared, SignedOpBlob, SubmitPath, SubmitQuote,
};
use scaas_sdk::pqchat_keys::*;
use scaas_sdk::pqchat_records::*;
use scaas_sdk::tax::invoice::{IssuedInvoice, TaxInvoice};
use scaas_sdk::tax::seller::{TaxOpened, TaxReceived};
use scaas_sdk::user_profile::{
    ConfirmDeleteProfile, ConfirmDeleteUnbacked, ConfirmDeleteUnreadable, ConfirmExportProfile,
    ConfirmMigratedSeeds, ConfirmPurgeTombstones, ConfirmRebuildIndex, ExportTarget, ImportChoices,
    ImportReview, ImportSource, KdfParams, ProfilePart, ProfileSettings, ReviewItem, Setting,
    UserProfile, UserProfileInfo,
};
use scaas_sdk::vault::{
    keystore, store, ConfirmRemove, ConfirmRemoveUnbacked, DeriveChild, DeriveFromKey,
    DeriveFromSignature, Generate, ImportKey, ImportWords, ImportedKey, Keystore, Remove,
    SeedBackup, Unlock,
};
use scaas_sdk::wallet::*;
use scaas_sdk::{GasTable, Sdk, SdkError, SecretBytes};
use serde_json::{json, Map, Value};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

/// SDK calls without a command of their own, each with its reason.
pub const EXCLUDED: &[(&str, &str)] = &[
    (
        "Op::end_preview",
        "ends a wasm32 watch's pause for a prepare that is not submitted (BCF-0006); this program is native and one command long",
    ),
    (
        "ImportReview::plain_http",
        "shown as `plain_http` of each endpoint that `import-review settings` and `profile import-preview` answer",
    ),
    (
        "AppPrepared::sign",
        "signed inside `app-core prepare-app-record` / `prepare-pqvault-record`, after the confirm on its review (T26 A-5)",
    ),
    (
        "PqChatPrepared::sign",
        "signed inside `app-core prepare-pqchat-*` / `pqchat-prepare-session` / `-epoch`, after the confirm on its review (T26 A-5)",
    ),
    (
        "AppCore::pqchat_tree_registry",
        "a step of the tree state machine over `PqTreeReads` the caller gathers round by round (pqchat-core's `tree_run` drives it); no single command's input",
    ),
    (
        "AppCore::pqchat_tree_genesis",
        "a step of the tree state machine over `PqTreeReads` the caller gathers round by round (pqchat-core's `tree_run` drives it); no single command's input",
    ),
    (
        "AppCore::pqchat_tree_prepare_commit",
        "a step of the tree state machine over `PqTreeReads` the caller gathers round by round (pqchat-core's `tree_run` drives it); no single command's input",
    ),
    (
        "AppCore::pqchat_tree_prepare_pathless",
        "a step of the tree state machine over `PqTreeReads` the caller gathers round by round (pqchat-core's `tree_run` drives it); no single command's input",
    ),
    (
        "AppCore::pqchat_tree_replay",
        "a step of the tree state machine over `PqTreeReads` the caller gathers round by round (pqchat-core's `tree_run` drives it); no single command's input",
    ),
    (
        "AppCore::pqchat_tree_resume",
        "a step of the tree state machine over `PqTreeReads` the caller gathers round by round (pqchat-core's `tree_run` drives it); no single command's input",
    ),
    (
        "PqTreeReads::put_kem_key_at",
        "fills the tree state machine's reads (Rust-only, between its rounds)",
    ),
    (
        "PqTreeReads::put_msig_at",
        "fills the tree state machine's reads (Rust-only, between its rounds)",
    ),
    (
        "PqTreeReads::put_msig_state",
        "fills the tree state machine's reads (Rust-only, between its rounds)",
    ),
    (
        "PqTreeReads::put_registration",
        "fills the tree state machine's reads (Rust-only, between its rounds)",
    ),
    (
        "PqTreeReplay::adopt",
        "moves a replay's node keys into the next replay (Rust-only, pqchat-core's resume)",
    ),
    (
        "PqTreeCommit::sign",
        "the commit the tree state machine built, signed by its caller after the review (no command builds one)",
    ),
    (
        "PqTreeCommitSigned::page_hashes",
        "the page hashes of a signed commit the caller holds, which each `addPathList` carries (ARCH-POS-33); no chain read",
    ),
    (
        "PqTreeExit::sign",
        "signed inside `app-core prepare-pqchat-tree-leave` / `-remove`, after the confirm on its review",
    ),
    (
        "PqGas::asked",
        "arithmetic over the tree gas rows a caller holds; no chain read",
    ),
    (
        "PqLimits::fits",
        "arithmetic over `pqchat-tree-limits`' answer; no chain read",
    ),
    (
        "PqPathlessCheck::form",
        "the path-less form's rule over a state the caller holds; no chain read",
    ),
    (
        "invoice::invoice_offer",
        "the rule behind `confidential pqz-invoice-offer`, over a build read; no chain read",
    ),
    (
        "invoice::invoice_payment",
        "the rule behind `confidential prepare-pqz-tax-payment` and `zether-tax-review` with an invoice; no chain read",
    ),
    (
        "seller::seller_match",
        "the rule behind `confidential pqz-tax-seller-match`; no chain read",
    ),
    (
        "pqchat_tree::adds_cap",
        "a planning helper of the tree mode over values the caller holds (gas rows, a plan, a record); no chain read",
    ),
    (
        "pqchat_tree::adds_per_commit",
        "a planning helper of the tree mode over values the caller holds (gas rows, a plan, a record); no chain read",
    ),
    (
        "pqchat_tree::creation_gas",
        "a planning helper of the tree mode over values the caller holds (gas rows, a plan, a record); no chain read",
    ),
    (
        "pqchat_tree::create_cap",
        "a planning helper of the tree mode over values the caller holds (gas rows, a plan, a record); no chain read",
    ),
    (
        "pqchat_tree::deferred_cost",
        "a planning helper of the tree mode over values the caller holds (gas rows, a plan, a record); no chain read",
    ),
    (
        "pqchat_tree::kem_hash",
        "a planning helper of the tree mode over values the caller holds (gas rows, a plan, a record); no chain read",
    ),
    (
        "pqchat_tree::margined",
        "a planning helper of the tree mode over values the caller holds (gas rows, a plan, a record); no chain read",
    ),
    (
        "pqchat_tree::next_send",
        "a planning helper of the tree mode over values the caller holds (gas rows, a plan, a record); no chain read",
    ),
    (
        "pqchat_tree::plan_commit",
        "a planning helper of the tree mode over values the caller holds (gas rows, a plan, a record); no chain read",
    ),
    (
        "pqchat_tree::record_unknown",
        "a planning helper of the tree mode over values the caller holds (gas rows, a plan, a record); no chain read",
    ),
    (
        "pqchat_tree::refresh_line",
        "a planning helper of the tree mode over values the caller holds (gas rows, a plan, a record); no chain read",
    ),
    (
        "pqchat_tree::registry_name",
        "a planning helper of the tree mode over values the caller holds (gas rows, a plan, a record); no chain read",
    ),
    (
        "pqchat_tree::signer_name",
        "a planning helper of the tree mode over values the caller holds (gas rows, a plan, a record); no chain read",
    ),
    (
        "pqchat_tree::split_adds",
        "a planning helper of the tree mode over values the caller holds (gas rows, a plan, a record); no chain read",
    ),
    (
        "PqCardPrepared::sign",
        "signed inside `app-core prepare-pqchat-card`, after the confirm on its review (T26 A-5)",
    ),
    (
        "app_core::msig_versions_up",
        "CTR-UA-74 step 6 over values a reader holds along its chain (`verify-*-record-versions` give them); no chain read",
    ),
    (
        "AppUaSig::without_tags",
        "A-1: a pure transform of a kept signature a reader already holds (the replica compare); no chain read",
    ),
    (
        "lib::load_check",
        "a binding's load check against the library it loads (spec §16.3); the CLI links the SDK it was built with",
    ),
    (
        "Sdk::open",
        "every command's `Sdk` is its profile's (`UserProfile::sdk`, the chain profiles and the profile's settings)",
    ),
    (
        "SdkError::code",
        "every refusal the CLI prints is the SDK's code",
    ),
    (
        "SdkError::own_variants",
        "the SDK's own tests of its code names",
    ),
    (
        "lib::features",
        "the same as `Sdk::features` (`sdk features`)",
    ),
    (
        "Sdk::spawn",
        "Rust-only: the executor of the SDK's own calls",
    ),
    (
        "Sdk::authenticator",
        "Rust-only: the CLI configures no authenticator",
    ),
    ("Sdk::vault", "the group `vault`"),
    ("Sdk::account", "the group `account`"),
    ("Sdk::wallet", "the group `wallet`"),
    ("Sdk::confidential", "the group `confidential`"),
    ("Sdk::dex", "the group `dex`"),
    ("Sdk::admin", "the group `admin`"),
    ("Sdk::op", "the group `op`"),
    ("AppCore::new", "the group `app-core`, from `--app <file>`"),
    (
        "StoreLock::new",
        "the store's own lock: the CLI's store is the profile's",
    ),
    (
        "MemoryStore::new",
        "the CLI's store is the profile's sealed store",
    ),
    ("FileStore::new", "the CLI's store is the profile's sealed store"),
    (
        "Wallet::native_sign",
        "feature raw-native: off in the CLI (no input that signs undecoded bytes, as CLI-TUI-17)",
    ),
    ("AllowRawNative::new", "feature raw-native: off in the CLI"),
    (
        "AllowOpaqueCall::new",
        "feature opaque-calls: off in the CLI",
    ),
    // T41.arweave (CLI-SDK-0021): an Arweave upload is public and permanent (a live one is the owner's, plan T21)
    (
        "ArweaveFiles::new",
        "feature arweave: off in the CLI (a permanent public upload)",
    ),
    (
        "ArweaveFiles::upload_file",
        "feature arweave: off in the CLI (a permanent public upload)",
    ),
    ("ArweaveFiles::keep_up", "feature arweave: off in the CLI"),
    (
        "ArweaveFiles::fetch_file",
        "feature arweave: off in the CLI",
    ),
    (
        "AppCore::seal_for_arweave",
        "feature arweave: off in the CLI",
    ),
    // the user profiles (CLI-UPR-0016; plan W6): every command opens its profile; these calls are the options and the frame
    (
        "Sdk::close",
        "at every command's end, inside `UserProfile::lock`",
    ),
    (
        "ProfilesConfig::new",
        "every command, from `--data-dir` (else the platform's root)",
    ),
    (
        "PartStore::new",
        "an app core's store face; the CLI's `Sdk` is the profile's (`UserProfile::sdk`)",
    ),
    (
        "UserProfiles::new",
        "every command starts the profile root of `--data-dir` (else the platform's root)",
    ),
    (
        "UserProfiles::open",
        "every command opens `--profile <name>`, else `--profile-name-fd`, else \"default\" (never `last`)",
    ),
    (
        "UserProfiles::open_hidden",
        "the option `--profile-hidden` (its name and passphrase from descriptors or the terminal)",
    ),
    (
        "UserProfiles::open_hidden_match",
        "the option `--profile-hidden-match <match>` beside `--profile-hidden` (after `profile hidden-matches`)",
    ),
    (
        "UserProfiles::events",
        "printed on stderr by every command (`profile event: <name>`)",
    ),
    (
        "UserProfile::sdk",
        "every command's `Sdk`: the profile's, with its settings applied",
    ),
    (
        "UserProfile::lock",
        "at every command's end (a session's end)",
    ),
    (
        "UserProfile::part_store",
        "an app core's store face; no CLI app core holds one",
    ),
    (
        "UserProfile::matrix_store",
        "the Matrix store key of an app's Matrix client; the CLI has no Matrix client",
    ),
    (
        "UserProfile::pqchat_part",
        "Rust-only: pqchat-core's store adapter over the raw face (plan W1)",
    ),
    (
        "UserProfile::on_lock",
        "Rust-only: an app's Matrix client closed at lock (plan W2), no CLI client",
    ),
    ("UserProfile::core", "feature test-hooks: debug-build tests only, never a command"),
    (
        "UserProfile::reseal_hook",
        "feature test-hooks: debug-build tests only, never a command",
    ),
    ("mod::set_sdk_hook", "feature test-hooks: debug-build tests only, never a command"),
    ("mod::open_sets", "feature test-hooks: debug-build tests only, never a command"),
    (
        "Sdk::open_with_checkpoints",
        "feature test-fixtures: debug-build tests only (the vector-pinned suites' checkpoint opener), never a command",
    ),
    (
        "Sdk::verify_at",
        "test-only (`test-fixtures`): names a fake verifier known once the SDK is open; no program builds it",
    ),
    (
        "Confidential::pqz_anon_request_review",
        "printed inside `confidential pqz-anon-request-auth`, before its confirm",
    ),
    (
        "Confidential::pqz_anon_payout_review",
        "printed inside `confidential pqz-anon-payout-auth`, before its confirm",
    ),
    (
        "Confidential::pqz_anon_replay",
        "the user's own reread of the pool from its first record: never offered (the PQZ pool's L6 plan, Task 29)",
    ),
    (
        "PqzAnonLinkReview::fields",
        "shown inside `confidential pqz-anon-link-proof`, before its confirm",
    ),
    (
        "PqzAnonLinkReview::prove",
        "run inside `confidential pqz-anon-link-proof`, after the confirm on its review",
    ),
];

/// The record inputs of the taxed commands and of the payments with a `PayMeta`: each also has a file form, `--<name>-file <file>` (`-`: stdin), and an inline value
/// that holds a `salt` is refused (the L6 plan's Part E: another user reads the process list). So has each record that can hold a pool's
/// proof, which may be above what one argument carries.
pub const RECORDS: &[(&str, &[&str])] = &[
    ("confidential zether-tax-review", &["payment"]),
    ("confidential prepare-zether-tax-payment", &["payment"]),
    ("confidential zether-tax-match", &["credit", "meant"]),
    ("confidential zether-tax-invoice-check", &["invoice"]),
    ("confidential zether-anon-tax-review", &["req"]),
    ("confidential zether-anon-tax-pay", &["req"]),
    ("confidential zether-anon-ragequit-sign", &["handoff"]),
    ("confidential pqz-anon-deposit-hidden", &["group"]),
    ("confidential pqz-anon-deposit-hidden-propose", &["req"]),
    ("confidential pqz-anon-custody-attest", &["req"]),
    ("confidential pqz-anon-custody-check", &["req"]),
    ("confidential pqz-anon-tax-review", &["req"]),
    ("confidential pqz-anon-tax-continue", &["req"]),
    ("confidential pqz-anon-ragequit-sign", &["handoff"]),
    ("confidential pqz-anon-request-auth", &["handoff"]),
    ("confidential pqz-anon-payout-auth", &["handoff"]),
    ("confidential pqz-anon-audit-import", &["item"]),
    ("confidential prepare-pqz-tax-payment", &["pay"]),
    ("confidential pqz-tax-fit", &["pay"]),
    ("confidential pqz-invoice-offer", &["invoice"]),
    ("confidential pqz-tax-invoice-check", &["invoice"]),
    ("confidential zether-invoice-offer", &["invoice"]),
    ("qr pay-request", &["invoice"]),
    ("qr sign-request", &["invoice"]),
    ("qr export", &["invoice"]),
    (
        "confidential pqz-tax-seller-match",
        &["received", "invoice", "opened"],
    ),
    ("wallet prepare-pay", &["meta"]),
    ("wallet prepare-pay-with-tax", &["meta"]),
    ("wallet prepare-payee-fee", &["meta"]),
    ("wallet prepare-pay-under-mandate", &["meta"]),
];

/// The fields of a request this program fills itself, never an input (ZAP-0059 "The own account"): the confirmation of the account
/// that sends is the answer at its prompt; where the path names that account, `--path` is its one flag.
pub const OWN: &[(&str, &[&str])] = &[
    ("confidential zether-anon-deposit-hidden", &["own_link"]),
    ("confidential zether-anon-withdraw", &["own_link"]),
    ("confidential zether-anon-withdraw-hidden", &["own_link"]),
    (
        "confidential zether-anon-withdraw-hidden-second-auditor-review",
        &["own_link"],
    ),
    ("confidential zether-anon-tax-review", &["own_link"]),
    ("confidential zether-anon-tax-pay", &["own_link"]),
    ("confidential zether-anon-ragequit", &["own_account"]),
    ("confidential zether-anon-ragequit-sign", &["own_account"]),
    ("admin zether-anon-set-asp-root", &["own_account"]),
    ("confidential pqz-anon-deposit-hidden", &["own_link"]),
    (
        "confidential pqz-anon-deposit-hidden-propose",
        &["own_link"],
    ),
    ("confidential pqz-anon-ragequit", &["own_link"]),
    ("confidential pqz-anon-ragequit-sign", &["own_link"]),
];

/// The other flags whose value names a payment, or an amount the pool hides.
const PAYMENT_FLAGS: &[(&str, &[&str])] = &[
    (
        "confidential zether-tax-invoice",
        &["amount", "tax_amount", "pay_no"],
    ),
    (
        "confidential pqz-tax-invoice",
        &["amount", "tax_amount", "pay_no"],
    ),
    ("confidential zether-anon-deposit-hidden", &["amount"]),
    ("confidential zether-anon-withdraw", &["change"]),
    (
        "confidential zether-anon-withdraw-hidden",
        &["amount", "change"],
    ),
    (
        "confidential zether-anon-withdraw-hidden-second-auditor-review",
        &["amount", "change"],
    ),
    ("confidential pqz-anon-deposit-hidden", &["amount"]),
    ("confidential pqz-anon-withdraw", &["amount", "change"]),
    // a hidden exit states no amount on the chain
    ("confidential pqz-anon-ragequit", &["value"]),
    (
        "confidential prepare-pqz-tax-payment",
        &["hidden_fee", "reference"],
    ),
    ("confidential pqz-tax-fit", &["hidden_fee", "reference"]),
    ("op revise", &["change", "payout"]),
];

/// The commands whose answer's type holds an invoice's `salt`: written to a new file (`--out-file <file>`) or, asked for by
/// name, to standard output (`--stdout`). Without either: `true`, `Argument`; `false`, printed without the salt. So is the item that
/// ties whoever hands it over to a withdraw.
pub const SINKS: &[(&str, bool)] = &[
    ("confidential zether-tax-invoice", true),
    ("confidential pqz-tax-invoice", true),
    ("qr pay-request", true),
    ("qr sign-request", true),
    ("qr export", true),
    ("qr import", true),
    ("confidential zether-tax-credits", true),
    ("confidential zether-tax-sent", true),
    ("confidential zether-tax-review", false),
    ("confidential zether-tax-invoice-check", false),
    ("confidential pqz-tax-invoice-check", false),
    ("confidential zether-anon-tax-review", false),
    // a taxed payment received: its line holds the reference its envelopes opened to
    ("confidential zether-anon-scan", false),
    ("confidential zether-anon-replay", false),
    ("confidential zether-anon-notes", false),
    ("confidential zether-anon-view-scan", false),
    ("confidential zether-anon-view-notes", false),
    // the same of a PQZ pool: the reference of a taxed payment paid from a note
    ("confidential pqz-anon-scan", false),
    ("confidential pqz-anon-notes", false),
    ("confidential pqz-anon-import-opening", false),
    ("confidential pqz-anon-view-scan", false),
    ("confidential pqz-anon-view-notes", false),
    ("confidential pqz-anon-view-import-opening", false),
    // a taxed payment's reference, on a token with the opening
    ("confidential pqz-anon-audit-scan", false),
    ("confidential pqz-anon-audit-import", false),
    ("confidential pqz-audit-read", false),
    ("confidential pqz-tax-received", true),
    ("confidential pqz-tax-sent", true),
    // the salt its reference is made with, in its review
    ("confidential prepare-pqz-tax-payment", false),
    ("prepared review", false),
    // the same payment from the pool, reviewed before a proof and again where a value changed
    ("confidential pqz-anon-tax-review", false),
    ("confidential pqz-anon-tax-continue", false),
    ("pqz-anon-tax-review fields", false),
    ("confidential pqz-anon-link-proof", true),
];

fn of(t: &[(&str, &'static [&'static str])], cmd: &str) -> &'static [&'static str] {
    t.iter().find(|(c, _)| *c == cmd).map_or(&[], |(_, n)| n)
}

/// The record inputs of command `cmd`.
pub fn records(cmd: &str) -> &'static [&'static str] {
    of(RECORDS, cmd)
}

/// The fields of `cmd` this program fills itself.
pub fn own(cmd: &str) -> &'static [&'static str] {
    of(OWN, cmd)
}

/// The input by which command `cmd` takes an account of the user's own as the sender of what it builds for one. `None`: it has none.
pub fn own_input(cmd: &str) -> Option<&'static str> {
    match cmd {
        "confidential pqz-anon-withdraw"
        | "confidential pqz-anon-withdraw-next"
        | "confidential pqz-anon-withdraw-owed" => Some("`--by` with the `Own` of its address"),
        "confidential pqz-anon-tax-review"
        | "confidential pqz-anon-tax-continue"
        | "confidential pqz-pool-withdraw-second-auditor-review" => {
            Some("`by` in `--req` with the `Own` of its address")
        }
        "confidential pqz-anon-deposit-hidden" => Some("`--payer <its key>` and `--own-steps`"),
        "confidential pqz-anon-deposit-hidden-propose" => {
            Some("`payer` (its key) and `own_steps` in `--req`")
        }
        "confidential zether-anon-tax-review" | "confidential zether-anon-tax-pay" => {
            Some("`--req.own-account <its address>`")
        }
        "op revise" => Some(
            "`--own-account <its address>` for a Zether pool's withdraw, `confidential pqz-anon-withdraw-next` with `--by` for a PQZ pool's",
        ),
        _ => {
            let listed = describe(cmd)?.contains(&"own_account") && !own(cmd).contains(&"own_account");
            listed.then_some("`--own-account <its address>`")
        }
    }
}

/// Whether command `cmd` asks before it signs or sends.
pub fn confirms(cmd: &str) -> bool {
    CALLS.iter().any(|(c, _, k)| *c == cmd && k.is_some())
}

const EXPOSURE: Option<&str> = Some("accept_token_key_exposure");
const EXPOSED: &str = "asks when --accept-token-key-exposure is true";
const GIVEN: &str = "asks when --accept-token-key-exposure names a token";

/// The commands of no confirm class that ask in one case, and what `scaas commands` says of it: the flag that makes the case, or
/// `None` where a field of the request does.
const ASKS: &[(&str, Option<&str>, &str)] = &[
    (
        "confidential pqz-anon-tax-review",
        None,
        "asks when `by` in the request is an account of the user's own",
    ),
    (
        "confidential pqz-pool-withdraw-second-auditor-review",
        None,
        "asks when `by` in the request is an account of the user's own",
    ),
    ("confidential pqz-anon-audit-scan", EXPOSURE, EXPOSED),
    ("confidential pqz-anon-audit-import", EXPOSURE, EXPOSED),
    ("confidential pqz-audit-read", EXPOSURE, EXPOSED),
    ("confidential pqz-balance", EXPOSURE, GIVEN),
    ("confidential pqz-balance-all", EXPOSURE, GIVEN),
    ("confidential pqz-tax-fit", EXPOSURE, GIVEN),
    ("confidential pqz-received", EXPOSURE, GIVEN),
];

/// When command `cmd` of no confirm class asks.
pub fn asks(cmd: &str) -> Option<&'static str> {
    let row = ASKS.iter().find(|(c, ..)| *c == cmd)?;
    Some(row.2)
}

/// Whether command `cmd` with flags `m` may ask, as far as its flags tell: a request not read yet may.
pub fn may_ask(cmd: &str, m: &Map<String, Value>) -> bool {
    let no = |v: &Value| *v == Value::Bool(false) || v == "false";
    let given = |f: &str| m.get(f).is_some_and(|v| !no(v));
    let case = |(c, f, _): &(&str, Option<&str>, _)| *c == cmd && f.is_none_or(given);
    confirms(cmd) || ASKS.iter().any(case)
}

/// The flags of command `cmd` whose value names a payment, which `scaas commands` notes.
pub fn payment_flags(cmd: &str) -> impl Iterator<Item = &'static str> {
    records(cmd).iter().chain(of(PAYMENT_FLAGS, cmd)).copied()
}

fn take<T: serde::de::DeserializeOwned>(m: Map<String, Value>) -> Result<T, Fail> {
    Ok(T::deserialize(Flex(Value::Object(m)))?)
}

macro_rules! args {
    ($m:ident, (mut $r:ident : $t:ty), $body:expr) => {{
        let mut $r: $t = take($m)?;
        Ok($body)
    }};
    ($m:ident, ($r:ident : $t:ty), $body:expr) => {{
        let $r: $t = take($m)?;
        Ok($body)
    }};
    ($m:ident, { $($a:ident : $t:ty),* $(,)? }, $body:expr) => {{
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct A { $($a: $t),* }
        let A { $($a),* } = take($m)?;
        Ok($body)
    }};
}

macro_rules! desc {
    ((mut $r:ident : $t:ty)) => {
        desc!(($r: $t))
    };
    (($r:ident : $t:ty)) => {
        crate::flex::fields::<$t>()
    };
    ({ $($a:ident : $t:ty),* $(,)? }) => {
        vec![$(stringify!($a)),*]
    };
}

/// A command's confirm (`scaas commands`): `op` returns an operation object, which one command submits only after its review
/// and quote are confirmed (`finish`; the body's type must be one, [`crate::IntoOp`]); `sign` asks in its body before it signs
/// or submits; none neither signs nor submits.
macro_rules! class {
    (op) => {
        Some("op")
    };
    (sign) => {
        Some("sign")
    };
    () => {
        None
    };
}

macro_rules! body {
    (op; $body:expr) => {
        crate::IntoOp::into_op($body)
    };
    ($($c:ident)?; $body:expr) => {
        $body
    };
}

macro_rules! calls {
    ($cx:ident; $( $cli:literal $sdk:literal $args:tt $([$($s:literal),*])? $(@$class:ident)? => $body:expr; )*) => {
        /// Every command, the SDK call it runs and its confirm.
        pub const CALLS: &[(&str, &str, Option<&str>)] = &[ $( ($cli, $sdk, class!($($class)?)), )* ];

        /// Runs command `cmd` with flags `m`.
        pub async fn dispatch($cx: &mut Cx, cmd: &str, m: Map<String, Value>) -> Result<Out, Fail> {
            match cmd {
                $( $cli => apart(move || async move { args!(m, $args, body!($($class)?; $body)) }).await, )*
                _ => Err(Fail::cli("UnknownCommand", cmd)),
            }
        }

        /// The flags of command `cmd`.
        pub fn describe(cmd: &str) -> Option<Vec<&'static str>> {
            match cmd { $( $cli => Some(desc!($args)), )* _ => None }
        }

        /// The secrets of command `cmd`, each read from `--<name>-fd` or the terminal.
        pub fn secrets(cmd: &str) -> Vec<&'static str> {
            match cmd { $( $cli => vec![$($($s),*)?], )* _ => vec![] }
        }
    };
}

/// One command's future, on the heap and made in a frame of its own: a build without optimisation gives `dispatch` a place for each
/// command's at once, which is more than the main thread's stack.
fn apart<'a, F: Future<Output = Result<Out, Fail>> + 'a>(
    f: impl FnOnce() -> F,
) -> Pin<Box<dyn Future<Output = Result<Out, Fail>> + 'a>> {
    Box::pin(f())
}

fn sdk(cx: &Cx) -> Result<Arc<Sdk>, Fail> {
    cx.sdk()
}

fn prof(cx: &Cx) -> Result<Arc<UserProfile>, Fail> {
    cx.profile
        .clone()
        .ok_or_else(|| Fail::cli("Internal", "no profile open"))
}

/// `KdfParams` as a flag (`--kdf.m-kib N --kdf.t N`, or its JSON); `None`: the default (64 MiB, 3 passes).
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Kdf {
    m_kib: u32,
    t: u32,
}

fn kdf_of(k: Option<Kdf>) -> Option<KdfParams> {
    k.map(|k| KdfParams {
        m_kib: k.m_kib,
        t: k.t,
    })
}

/// A profile as listed or made: its name only when visible (spec §8: a hidden name is never drawn); never its id.
fn info(i: &UserProfileInfo) -> Out {
    js(
        json!({"name": (!i.hidden).then_some(&i.name), "protected": i.protected, "hidden": i.hidden}),
    )
}

/// An import review's settings, each by [`item`].
fn items(r: &ImportReview) -> Vec<Value> {
    let http = r.plain_http();
    r.settings().iter().map(|i| item(i, &http)).collect()
}

/// An import review's setting as named fields (its URL never: an endpoint's host, and whether it is plain `http`, which the
/// review's `plain_http` names by item id).
fn item(r: &ReviewItem, http: &[u32]) -> Value {
    let s = match &r.setting {
        Setting::Caps { chain, caps } => json!({"caps": caps, "chain": chain}),
        Setting::DefaultChain(c) => json!({"default_chain": c}),
        Setting::StrictMajority(c) => json!({"strict_majority": c}),
        Setting::Endpoint {
            chain,
            list,
            label,
            host,
        } => {
            json!({"endpoint": {"chain": chain, "list": list, "label": label, "host": host,
                "plain_http": http.contains(&r.id)}})
        }
        Setting::First { chain, list, label } => {
            json!({"first": {"chain": chain, "list": list, "label": label}})
        }
        Setting::IdleLock(s) => json!({"idle_lock_s": s}),
        Setting::Clipboard => json!({"clipboard": true}),
    };
    json!({"id": r.id, "kept": r.kept, "setting": s})
}

/// A part by name; never `pqchat` (review H-2: its counters never re-anchor lower; pqchat-core's remedy is a new device).
fn part_by(p: &str) -> Result<ProfilePart, Fail> {
    ProfilePart::ALL
        .into_iter()
        .filter(|x| *x != ProfilePart::PqChat)
        .find(|x| x.name() == p)
        .ok_or_else(|| Fail::cli("Argument", "--part sdk | pqvault"))
}

/// `Unlock` by its name (`passphrase` reads the secret `passphrase`).
fn unlock_by(cx: &mut Cx, by: &str) -> Result<Unlock, Fail> {
    match by {
        "passphrase" => Ok(Unlock::Passphrase(cx.secret("passphrase")?)),
        "passkey" => Ok(Unlock::Passkey),
        "platform" => Ok(Unlock::Platform),
        _ => Err(Fail::cli(
            "Argument",
            "--by passphrase | passkey | platform",
        )),
    }
}

/// `AppNonce` by name: `Random`, `FromKey`, or `{"FromHandle": "<key name>"}`.
#[derive(serde::Deserialize)]
enum Nonce {
    Random,
    FromKey,
    FromHandle(H<Arc<AppKey>>),
}

impl Nonce {
    fn sdk(self) -> AppNonce {
        match self {
            Nonce::Random => AppNonce::Random,
            Nonce::FromKey => AppNonce::FromKey,
            Nonce::FromHandle(k) => AppNonce::FromHandle(k.0),
        }
    }
}

/// The SDK's `Result<(), _>` as `{"ok": true}`.
fn ok() -> Out {
    named("ok", true)
}

/// The most bytes of a `.scaasqr` text (the QR format's own bound, which the SDK applies again).
const QR_FILE_MAX: u64 = 512 * 1024;

/// A carrier in the form `format` names, `text` (a `.scaasqr`) or `uri` (the readable one); each of its forms without it.
fn carried(c: InvoiceCarried, format: Option<String>) -> Result<Out, Fail> {
    match format.as_deref() {
        None => Ok(js(c)),
        Some("text") => Ok(js(c.text)),
        Some("uri") => match c.readable {
            Some(line) => Ok(js(line)),
            None => Err(Fail::cli(
                "QrNoReadableForm",
                "a request the readable form cannot hold",
            )),
        },
        Some(_) => Err(Fail::cli("Argument", "--format text | uri")),
    }
}

/// The most bytes of an ASP's leaf list: as many 36-byte records as the SDK rebuilds a tree of.
const ASP_LIST_MAX: u64 = 360_000;
/// The same count of a PQZ pool's records, whose label is 64 bytes.
const PQZ_ASP_LIST_MAX: u64 = 680_000;

/// The reference string for a command that proves or checks a proof: the app's one call before its first (ZAP-0078's Change of
/// 2026-12-22), made here because a command is a process of its own. A session makes it once.
async fn proves(cx: &Cx, chain: &str) -> Result<(), Fail> {
    let c = cx.sdk()?.confidential();
    if !c.zether_anon_ready() {
        c.zether_anon_load_reference(chain.into()).await?;
    }
    Ok(())
}

/// The load of the command that is only this, told on stderr as it goes: its start, a line at each tenth that arrived and at another
/// source, its end. The refusal is the command's own.
async fn load_reference(cx: &Cx, chain: String) -> Result<(), Fail> {
    let c = cx.sdk()?.confidential();
    let load = c.zether_anon_load_reference(chain.clone());
    let mut load = std::pin::pin!(load);
    let mut told = c.zether_anon_reference(chain.clone())?;
    if told.loaded {
        return Ok(load.await?);
    }
    eprintln!("reference string: {} bytes to load", told.size);
    let before = told.start;
    loop {
        let done = tokio::time::timeout(std::time::Duration::from_millis(200), &mut load).await;
        let now = c.zether_anon_reference(chain.clone())?;
        if let Ok(r) = done {
            r?;
            eprintln!("reference string: loaded, {} bytes", now.size);
            return Ok(());
        }
        // each source counts once: this load's first is no other one
        let anew = now.start != told.start && now.start > before + 1;
        if anew || now.received >= told.received + now.size / 10 {
            let from = if anew { ", another source" } else { "" };
            eprintln!(
                "reference string: {} of {} bytes{from}",
                now.received, now.size
            );
            told = now;
        }
    }
}

/// The ASP leaf lists a scan was given by file (ZAP-0026): the files handed to the SDK, in its order, and those refused here.
#[derive(Default)]
struct AspFiles {
    handed: Vec<String>,
    refused: Vec<Value>,
}

impl AspFiles {
    /// The lists of `files`, as hex. A file that cannot be read or is too large is left out alone. `named`: the request has lists.
    fn lists(
        named: bool,
        files: Option<Vec<String>>,
        max: u64,
    ) -> Result<(Option<Vec<String>>, AspFiles), Fail> {
        let mut out = AspFiles::default();
        let Some(files) = files else {
            return Ok((None, out));
        };
        if named {
            return Err(Fail::cli(
                "Argument",
                "--asp-file: the request names lists of its own",
            ));
        }
        let mut lists = vec![];
        for f in files {
            match crate::config::read_bytes(&f, max) {
                Ok(b) => {
                    lists.push(crate::hex(&b));
                    out.handed.push(f);
                }
                Err(e) => out.refused.push(json!({"file": f, "code": e.code()})),
            }
        }
        Ok((Some(lists), out))
    }

    /// `req` with [`Self::lists`] of `files`.
    fn read(
        mut req: ZetherAnonScanRequest,
        files: Option<Vec<String>>,
    ) -> Result<(ZetherAnonScanRequest, AspFiles), Fail> {
        let (lists, out) = AspFiles::lists(req.asp.is_some(), files, ASP_LIST_MAX)?;
        let limit = ASP_LIST_MAX;
        req.asp = lists
            .map(|lists| ZetherAnonAspLists { limit, lists })
            .or(req.asp);
        Ok((req, out))
    }

    /// `asp`, or [`Self::lists`] of `files`, for a scan of a PQZ pool.
    fn pqz(
        asp: Option<PqzAnonAspLists>,
        files: Option<Vec<String>>,
    ) -> Result<(Option<PqzAnonAspLists>, AspFiles), Fail> {
        let (lists, out) = AspFiles::lists(asp.is_some(), files, PQZ_ASP_LIST_MAX)?;
        let limit = PQZ_ASP_LIST_MAX;
        let read = lists.map(|lists| PqzAnonAspLists { limit, lists });
        Ok((read.or(asp), out))
    }

    /// [`Self::read`] for the scan of the payment `r`.
    fn of(
        mut r: ZetherAnonTaxPay,
        files: Option<Vec<String>>,
    ) -> Result<(ZetherAnonTaxPay, AspFiles), Fail> {
        let (scan, out) = AspFiles::read(r.scan, files)?;
        r.scan = scan;
        Ok((r, out))
    }

    /// `out` with the files that could not be handed to the SDK.
    fn beside(self, out: Out) -> Out {
        match out {
            Out::Json(mut v) if !self.refused.is_empty() => {
                crate::set(&mut v, "asp_files_refused", self.refused.into());
                Out::Json(v)
            }
            out => out,
        }
    }

    /// The files that could not be handed to the SDK, printed now: the answer of the command is an operation's.
    fn told(self, cx: &Cx) -> Result<(), Fail> {
        match self.refused.is_empty() {
            true => Ok(()),
            false => crate::print_out(&cx.g, &json!({ "asp_files_refused": self.refused })),
        }
    }

    /// The notes as the SDK gives them, each refused list by its file and code, and what an older root means where one is used.
    fn shown(self, notes: &ZetherAnonNotes) -> Value {
        let older = ZetherAnonNoteState::SpendableOlderRoot;
        let older = notes.notes.iter().any(|n| n.state == older);
        self.put(json!(notes), &notes.asp_refused, older)
    }

    /// [`Self::shown`] of a PQZ pool's notes.
    fn shown_pqz(self, notes: &PqzAnonNotes) -> Value {
        let older = PqzAnonNoteState::SpendableOlderRoot;
        let older = notes.notes.iter().any(|n| n.state == older);
        self.put(json!(notes), &notes.asp_refused, older)
    }

    fn put(mut self, mut v: Value, dropped: &[u32], older: bool) -> Value {
        let dropped = dropped.iter().filter_map(|i| self.handed.get(*i as usize));
        self.refused
            .extend(dropped.map(|f| json!({"file": f, "code": "AspListRefused"})));
        if !self.refused.is_empty() {
            crate::set(&mut v, "asp_files_refused", self.refused.into());
        }
        if older {
            crate::set(&mut v, "older_root", "spendable using an older root, at risk: spend before newer posts of the ASP push that root out".into());
        }
        v
    }
}

/// What is shown of the export `e` of a PQZ pool's view key: the SDK's `check`, terms and lines, and the rest of PQP-0114's row, which
/// is the client's to say. A dedicated version's block and the versions before it are `confidential pqz-anon-versions`'.
fn pqz_view_export(scope: &PqzAnonViewScope, e: &PqzAnonViewExport) -> Value {
    let reads = match scope.tier {
        PqzAnonTier::Full => "a full key reads all an incoming key may, and the spends, changes and hidden amounts of every note this seed built or received and of their lines, in every pool on every chain, past and future; a guessed amount of an own hidden deposit can be confirmed from it, and a public ragequit can link earlier steps of its line",
        PqzAnonTier::Incoming => "an incoming key reads every note delivered to or opened for this UA's addresses of its scope and, on a token whose depositor can revoke, those notes' spends, their amounts and changes, and those of the other steps of their lines, the line's deposit amount included",
    };
    let covers = match scope.version {
        Some(_) => "one payment KEM version: nothing delivered under another version reaches it, and its holder issues requests for the pools it carries alone",
        None => "every payment KEM version of this seed, later ones included",
    };
    let terms = serde_json::from_str(&e.terms).unwrap_or_else(|_| json!(e.terms));
    json!({"check": e.check, "terms": terms, "lines": e.lines, "means": [reads, covers,
        "more may be inferred from the key with the chain's public data",
        "its holder can issue requests in this UA's name and so direct payments away from it: a payer cannot check a request's address",
        "two devices that issue requests for one UA do not see each other's `k`: let one of them issue, or two payers can be handed one address",
        "it cannot be revoked; no withdraw is proved from it, and what this wallet refuses on a view handle binds this API, not the bytes"]})
}

fn key_shown() -> Value {
    json!({"key": "an app key handle (never readable)"})
}

calls! { cx;
    // ---- Sdk
    "sdk api-version" "Sdk::api_version" {} => named("api_version", Sdk::api_version());
    "sdk features" "Sdk::features" {} => named("features", Sdk::features());
    "sdk limits" "Sdk::limits" {} => js(cx.sdk()?.limits());
    "sdk heavy-peak" "Sdk::heavy_peak" {} => named("heavy_peak", cx.sdk()?.heavy_peak());
    "sdk subscribe" "Sdk::subscribe" {} => handle(cx.sdk()?.subscribe(), json!({"subscription": "open"}));
    "sdk watch" "Sdk::watch" {account: String, chains: Vec<String>} => { cx.sdk()?.watch(account, chains).await?; ok() };
    "sdk state-rev" "Sdk::state_rev" {} => named("state_rev", cx.sdk()?.state_rev().await?);
    "sdk poll" "Sdk::poll" {} => { cx.sdk()?.poll().await?; ok() };
    "subscription next" "Subscription::next" {subscription: H<Arc<Subscription>>, timeout_ms: u64} => named("event", subscription.0.next(timeout_ms).await);
    "op-state is-terminal" "OpState::is_terminal" (s: OpState) => named("is_terminal", s.is_terminal());
    "gas-table parse" "GasTable::parse" {text: String} => js(GasTable::parse(&text)?);

    // ---- vault
    "vault seeds" "Vault::seeds" {} => js(sdk(cx)?.vault().seeds().await?);
    "vault accept-rollback" "Vault::accept_rollback" {} => { sdk(cx)?.vault().accept_rollback().await?; ok() };
    "vault seed" "Vault::seed" {seed: String} => js(sdk(cx)?.vault().seed(seed).await?);
    "vault generate" "Vault::generate" {label: String} ["vault-passphrase"] => {
        let vault_passphrase = cx.secret("vault-passphrase")?;
        Out::Seed(sdk(cx)?.vault().generate(Generate { label, vault_passphrase }).await?)
    };
    "vault derive-child" "Vault::derive_child" {parent: String, label: String} ["vault-passphrase"] => {
        let vault_passphrase = cx.secret("vault-passphrase")?;
        Out::Seed(sdk(cx)?.vault().derive_child(DeriveChild { parent, label, vault_passphrase }).await?)
    };
    "vault import-words" "Vault::import_words" {label: String} ["words", "vault-passphrase"] => {
        let words = cx.secret("words")?;
        let vault_passphrase = cx.secret("vault-passphrase")?;
        js(sdk(cx)?.vault().import_words(ImportWords { label, words, vault_passphrase }).await?)
    };
    "vault import-key" "Vault::import_key" {seed: String, network: String} ["secret", "vault-passphrase"] => {
        let secret = cx.secret("secret")?;
        let vault_passphrase = cx.secret("vault-passphrase")?;
        js(sdk(cx)?.vault().import_key(ImportKey { seed, network, secret, vault_passphrase, key_passphrase: None }).await?)
    };
    "vault word-in-list" "Vault::word_in_list" {} ["word"] => { let w = cx.secret("word")?; named("in_list", sdk(cx)?.vault().word_in_list(w)) };
    "vault confirm-backup" "Vault::confirm_backup" {seed: String} => { sdk(cx)?.vault().confirm_backup(seed).await?; ok() };
    "vault rename" "Vault::rename" {seed: String, label: String} => { sdk(cx)?.vault().rename(seed, label).await?; ok() };
    "vault remove" "Vault::remove" {seed: String, unbacked: bool} @sign => {
        cx.confirm(json!({"remove": seed, "unbacked": unbacked}))?;
        sdk(cx)?.vault().remove(Remove { seed, confirm: ConfirmRemove {}, unbacked: unbacked.then_some(ConfirmRemoveUnbacked {}) }).await?;
        ok()
    };
    "vault unlock" "Vault::unlock" {seed: String, by: String} ["passphrase"] => { let u = unlock_by(cx, &by)?; sdk(cx)?.vault().unlock(seed, u).await?; ok() };
    "vault open-hidden" "Vault::open_hidden" {seed: String, by: String} ["passphrase", "bip39-passphrase"] => {
        let u = unlock_by(cx, &by)?;
        let p = cx.secret("bip39-passphrase")?;
        js(sdk(cx)?.vault().open_hidden(seed, u, p).await?)
    };
    "vault lock" "Vault::lock" {seed: String} => named("locked", sdk(cx)?.vault().lock(seed).await);
    "vault lock-all" "Vault::lock_all" {} => named("locked", sdk(cx)?.vault().lock_all().await);
    "vault keystore-rollback" "Vault::keystore_rollback" {} => named("rollback", sdk(cx)?.vault().keystore_rollback().await?);
    "vault memory-protection" "Vault::memory_protection" {seed: String} => named("memory_protection", format!("{:?}", sdk(cx)?.vault().memory_protection(seed)?));
    "vault enable-passkey-unlock" "Vault::enable_passkey_unlock" {seed: String} ["vault-passphrase"] => {
        let p = cx.secret("vault-passphrase")?; sdk(cx)?.vault().enable_passkey_unlock(seed, p).await?; ok()
    };
    "vault enable-platform-unlock" "Vault::enable_platform_unlock" {seed: String, policy: scaas_sdk::platform::KeyPolicy} ["vault-passphrase"] => {
        let p = cx.secret("vault-passphrase")?; sdk(cx)?.vault().enable_platform_unlock(seed, p, policy).await?; ok()
    };
    "vault disable-prf-unlock" "Vault::disable_prf_unlock" {seed: String} => { sdk(cx)?.vault().disable_prf_unlock(seed).await?; ok() };
    "vault change-passphrase" "Vault::change_passphrase" {seed: String} ["old", "new"] => {
        let (old, new) = (cx.secret("old")?, cx.secret("new")?); sdk(cx)?.vault().change_passphrase(seed, old, new).await?; ok()
    };
    "vault key-derivation-typed-data" "Vault::key_derivation_typed_data" {account_hex: String, set: u32} => named("typed_data", sdk(cx)?.vault().key_derivation_typed_data(account_hex, set)?);
    "vault signature-from-compact" "Vault::signature_from_compact" {} ["sig"] => {
        // the expanded signature is itself secret material of a root (d): it stays in this process
        let s = cx.secret("sig")?; let _ = sdk(cx)?.vault().signature_from_compact(s)?; named("ok", "the signature is valid; it is not printed")
    };
    "vault derive-from-signature" "Vault::derive_from_signature" {label: String, account: String, set: u32} ["signature1", "signature2", "derivation-passphrase", "vault-passphrase"] => {
        let (signature1, signature2) = (cx.secret("signature1")?, cx.secret("signature2")?);
        let (derivation_passphrase, vault_passphrase) = (cx.secret("derivation-passphrase")?, cx.secret("vault-passphrase")?);
        Out::Seed(sdk(cx)?.vault().derive_from_signature(DeriveFromSignature { label, account, set, signature1, signature2, derivation_passphrase, vault_passphrase }).await?)
    };
    "vault derive-from-key" "Vault::derive_from_key" {label: String, network: String, index: u32} ["key", "derivation-passphrase", "vault-passphrase"] => {
        let key = cx.secret("key")?;
        let (derivation_passphrase, vault_passphrase) = (cx.secret("derivation-passphrase")?, cx.secret("vault-passphrase")?);
        Out::Seed(sdk(cx)?.vault().derive_from_key(DeriveFromKey { label, network, key, derivation_passphrase, index, vault_passphrase }).await?)
    };
    // plan W3: the key lock (spec §7.4), its own passphrase on `--key-passphrase-fd`
    "vault import-key-locked" "Vault::import_key_locked" {seed: String, network: String} ["secret", "vault-passphrase", "key-passphrase"] => {
        let secret = cx.secret("secret")?;
        let vault_passphrase = cx.secret("vault-passphrase")?;
        let key_passphrase = cx.secret("key-passphrase")?;
        js(sdk(cx)?.vault().import_key_locked(ImportKey { seed, network, secret, vault_passphrase, key_passphrase: None }, key_passphrase).await?)
    };
    "vault unlock-key" "Vault::unlock_key" {seed: String, key: ImportedKey} ["key-passphrase"] => {
        let p = cx.secret("key-passphrase")?; sdk(cx)?.vault().unlock_key(seed, key, Unlock::Passphrase(p)).await?; ok()
    };
    "vault lock-key" "Vault::lock_key" {seed: String, key: ImportedKey} => { sdk(cx)?.vault().lock_key(seed, key).await?; ok() };
    "vault imported-keys" "Vault::imported_keys" {seed: String} => js(sdk(cx)?.vault().imported_keys(seed).await?);
    "vault lock-key-separately" "Vault::lock_key_separately" {seed: String, key: ImportedKey} ["key-passphrase"] => {
        let p = cx.secret("key-passphrase")?; sdk(cx)?.vault().lock_key_separately(seed, key, p).await?; ok()
    };
    "seed-backup reveal" "SeedBackup::reveal" {backup: H<Arc<SeedBackup>>} => {
        if !cx.typed_reveal() {
            return Err(Fail::cli("NotConfirmed", "the words stay hidden"));
        }
        let words = backup.0.reveal()?;
        let text = words.with(|w| String::from_utf8_lossy(w).into_owned());
        named("words", zeroize::Zeroizing::new(text).as_str())
    };
    "seed-backup challenge" "SeedBackup::challenge" {backup: H<Arc<SeedBackup>>} => named("positions", backup.0.challenge()?);
    "seed-backup verify" "SeedBackup::verify" {backup: H<Arc<SeedBackup>>} ["answers"] => { let a = cx.secret("answers")?; named("verified", backup.0.verify(a)?) };
    "keystore parse" "Keystore::parse" {bytes: Vec<u8>} => js(Keystore::parse(&bytes)?);
    "keystore serialize" "Keystore::serialize" (k: Keystore) => named("keystore", k.serialize()?);
    "keystore rev-of" "store::rev_of" {bytes: Vec<u8>} => named("rev", store::rev_of(&bytes));
    "keystore is-uuid4" "keystore::is_uuid4" {s: String} => named("is_uuid4", keystore::is_uuid4(&s));
    "keystore label-ok" "keystore::label_ok" {label: String} => named("label_ok", keystore::label_ok(&label));
    "keystore new-label-ok" "keystore::new_label_ok" {label: String} => named("new_label_ok", keystore::new_label_ok(&label));
    "keystore accounts-json" "keystore::accounts_json" {rows: Vec<scaas_sdk::vault::AccountRow>} => named("accounts", keystore::accounts_json(&rows));

    // ---- account
    "account accounts" "Account::accounts" {seed: String} => js(sdk(cx)?.account().accounts(seed).await?);
    "account next-account" "Account::next_account" {seed: String} => named("next_account", sdk(cx)?.account().next_account(seed).await?);
    "account add-ua" "Account::add_ua" (r: scaas_sdk::account::AddUa) => js(sdk(cx)?.account().add_ua(r).await?);
    "account add-native" "Account::add_native" (r: scaas_sdk::account::AddNative) => js(sdk(cx)?.account().add_native(r).await?);
    "account create-passkey-key" "Account::create_passkey_key" (r: scaas_sdk::account::CreatePasskeyKey) => js(sdk(cx)?.account().create_passkey_key(r).await?);
    "account create-se-key" "Account::create_se_key" (r: scaas_sdk::account::CreateSeKey) => js(sdk(cx)?.account().create_se_key(r).await?);
    "account add-watch" "Account::add_watch" (r: scaas_sdk::account::AddWatch) => js(sdk(cx)?.account().add_watch(r).await?);
    "account signs" "Account::signs" {seed: String, id: String} => named("signs", sdk(cx)?.account().signs(seed, id).await?);
    "account msig-state" "Account::msig_state" {chain: String, ua: String} => js(sdk(cx)?.account().msig_state(chain, ua).await?);
    "account prepare-msig-register" "Account::prepare_msig_register" (r: MsigRegister) @op => sdk(cx)?.account().prepare_msig_register(r).await?;
    "account prepare-accept-membership" "Account::prepare_accept_membership" (r: AcceptMembership) @op => sdk(cx)?.account().prepare_accept_membership(r).await?.into_iter().collect::<Vec<_>>();
    "account prepare-update-msig" "Account::prepare_update_msig" (r: UpdateMsig) @op => {
        let plan = sdk(cx)?.account().prepare_update_msig(r).await?;
        if !plan.warnings.is_empty() { crate::print_warnings(cx, &plan.warnings)?; }
        vec![plan.write]
    };
    "account review-register" "Account::review_register" (r: Register) => { let v = sdk(cx)?.account().review_register(r).await?; let shown = unsigned(&v); handle(v, shown) };
    "account prepare-register" "Account::prepare_register" (r: Register) @op => {
        let acc = sdk(cx)?.account();
        let v = acc.review_register(r).await?;
        cx.confirm(unsigned(&v))?;
        let ws = acc.prepare_register(v.clone()).await?;
        (v, ws)
    };
    "account quote-registry-write" "Account::quote_registry_write" {write: H<Arc<RegistryWrite>>} => match crate::quote_write(cx, write.0).await? { Some(q) => { let v = serde_json::to_value(&q).unwrap_or(Value::Null); handle(q, v) } None => Out::Json(json!({"landed": true})) };
    "account submit-registry-write" "Account::submit_registry_write" {write: H<Arc<RegistryWrite>>, quote: H<SubmitQuote>} @sign => crate::submit_write(cx, write.0, quote.0).await?;
    "account registration-of" "Account::registration_of" {chain: String, ua: String} => js(sdk(cx)?.account().registration_of(chain, ua).await?);
    "account review-pqz-scoped-key" "Account::review_pqz_scoped_key" (r: RegisterPqzScopedKey) => js(sdk(cx)?.account().review_pqz_scoped_key(r).await?);
    // the review names who has to post the writes; what is given goes to that server, this program posts nothing (PQP-0143 point 7)
    "account sign-pqz-scoped-key" "Account::sign_pqz_scoped_key" (r: RegisterPqzScopedKey) @sign => {
        let acc = sdk(cx)?.account();
        let v = acc.review_pqz_scoped_key(r.clone()).await?;
        cx.confirm(json!({"review": review(&v.fields)}))?;
        js(acc.sign_pqz_scoped_key(r, v).await?)
    };
    "account pqz-scoped-key-registration" "Account::pqz_scoped_key_registration" {id: String} => js(sdk(cx)?.account().pqz_scoped_key_registration(id).await?);
    "account prepare-kem-repair" "Account::prepare_kem_repair" {key: KeyRef, chain: String, payer: KeyRef} @op => sdk(cx)?.account().prepare_kem_repair(key, chain, payer).await?.into_iter().collect::<Vec<_>>();
    "account prepare-set-kem-key" "Account::prepare_set_kem_key" {key: KeyRef, chain: String, version: u64, payer: KeyRef} @op => sdk(cx)?.account().prepare_set_kem_key(key, chain, version, payer).await?.into_iter().collect::<Vec<_>>();
    "account marks" "Account::marks" {seed: String, chain: String} => js(sdk(cx)?.account().marks(seed, chain).await?);
    "account restore" "Account::restore" (r: Restore) => js(sdk(cx)?.account().restore(r).await?);
    "account prepare-smart-add-key" "Account::prepare_smart_add_key" {op: SmartOp, key: SubjectKeyArgs} @op => sdk(cx)?.account().prepare_smart_add_key(op, key).await?;
    "account prepare-smart-remove-key" "Account::prepare_smart_remove_key" {op: SmartOp, index: String} @op => sdk(cx)?.account().prepare_smart_remove_key(op, index).await?;
    "account prepare-smart-rotate-key" "Account::prepare_smart_rotate_key" {op: SmartOp, index: String, key: SubjectKeyArgs} @op => sdk(cx)?.account().prepare_smart_rotate_key(op, index, key).await?;
    "account prepare-smart-set-guardian" "Account::prepare_smart_set_guardian" {op: SmartOp, guardian: String} @op => sdk(cx)?.account().prepare_smart_set_guardian(op, guardian).await?;
    "account prepare-smart-cancel-recovery" "Account::prepare_smart_cancel_recovery" {op: SmartOp} @op => sdk(cx)?.account().prepare_smart_cancel_recovery(op).await?;
    "account prepare-smart-cancel-nonce" "Account::prepare_smart_cancel_nonce" {op: SmartOp, lane: String} @op => sdk(cx)?.account().prepare_smart_cancel_nonce(op, lane).await?;
    "account prepare-smart-execute" "Account::prepare_smart_execute" {op: SmartOp, call: SmartCall} @op => sdk(cx)?.account().prepare_smart_execute(op, call).await?;
    "account prepare-initiate-recovery" "Account::prepare_initiate_recovery" {op: SmartOp, account: String, new_key: SubjectKeyArgs} @op => sdk(cx)?.account().prepare_initiate_recovery(op, account, new_key).await?;
    "account prepare-smart-deploy" "Account::prepare_smart_deploy" {key: KeyRef, chain: String, factory: String, first_key: SubjectKeyArgs, guardian: String} @op => sdk(cx)?.account().prepare_smart_deploy(key, chain, factory, first_key, guardian).await?;
    "account prepare-complete-recovery" "Account::prepare_complete_recovery" {key: KeyRef, chain: String, account: String, new_key: SubjectKeyArgs} @op => sdk(cx)?.account().prepare_complete_recovery(key, chain, account, new_key).await?;
    "account registration-blob" "Account::registration_blob" {key: KeyRef, attrs: RegisterAttrs} => js(sdk(cx)?.account().registration_blob(key, attrs).await?);
    "account prepare-submit-registration" "Account::prepare_submit_registration" {blob: RegistrationBlob, chain: String, expected_ua: String, payer: KeyRef} @op => sdk(cx)?.account().prepare_submit_registration(blob, chain, expected_ua, payer).await?;
    "account msig-structure" "msig::msig_structure" {members: Vec<MsigMemberArgs>, threshold: u16} => js(msig_structure(members, threshold)?);
    "account smart-account-address" "smart::smart_account_address" {factory: String, implementation: String, first_key: SubjectKeyArgs, guardian: String} => named("address", smart_account_address(&factory, &implementation, &first_key, &guardian)?);
    "msig-structure ua" "MsigStructureArgs::ua" (m: MsigStructureArgs) => named("ua", m.ua()?);
    "subject-key secp256k1" "SubjectKeyArgs::secp256k1" {address: String} => js(SubjectKeyArgs::secp256k1(&address)?);
    "registration-blob from-json" "RegistrationBlob::from_json" {text: String} => js(RegistrationBlob::from_json(&text)?);
    "registration-blob to-json" "RegistrationBlob::to_json" (b: RegistrationBlob) => named("json", b.to_json()?);
    "unsigned-registration chain" "UnsignedRegistration::chain" {registration: H<Arc<UnsignedRegistration>>} => named("chain", registration.0.chain());
    "unsigned-registration ua" "UnsignedRegistration::ua" {registration: H<Arc<UnsignedRegistration>>} => named("ua", registration.0.ua());
    "unsigned-registration writes" "UnsignedRegistration::writes" {registration: H<Arc<UnsignedRegistration>>} => named("writes", registration.0.writes());
    "unsigned-registration families-left-out" "UnsignedRegistration::families_left_out" {registration: H<Arc<UnsignedRegistration>>} => named("families_left_out", registration.0.families_left_out());
    "registry-write id" "RegistryWrite::id" {write: H<Arc<RegistryWrite>>} => named("id", write.0.id());
    // the registry line of ua-rs-sign (merged 6e7e71142): the bound registry's walk and its targets
    "account ua-line" "Account::ua_line" {chain: String, ua: String} => { let l = sdk(cx)?.account().ua_line(chain, ua).await?; let v = serde_json::json!({"holder": l.holder, "kind": l.kind, "pqz_home": l.pqz_home}); handle(l, v) };
    "ua-line key-target" "UaLine::key_target" {line: H<scaas_sdk::UaLine>} => named("key_target", line.0.key_target());
    "ua-line pqz-target" "UaLine::pqz_target" {line: H<scaas_sdk::UaLine>} => named("pqz_target", line.0.pqz_target()?);
    "account register-target" "Account::register_target" {chain: String, kind: u16} => named("register_target", sdk(cx)?.account().register_target(chain, kind).await?);
    "account pqz-decoy-candidates" "Account::pqz_decoy_candidates" {chain: String} => named("pqz_decoy_candidates", sdk(cx)?.account().pqz_decoy_candidates(chain).await?);
    "registry-write chain" "RegistryWrite::chain" {write: H<Arc<RegistryWrite>>} => named("chain", write.0.chain());
    "registry-write entry" "RegistryWrite::entry" {write: H<Arc<RegistryWrite>>} => named("entry", write.0.entry());
    "registry-write ua" "RegistryWrite::ua" {write: H<Arc<RegistryWrite>>} => named("ua", write.0.ua());
    "registry-write review" "RegistryWrite::review" {write: H<Arc<RegistryWrite>>} => named("review", review(&write.0.review()));
    "registry-write calldata" "RegistryWrite::calldata" {write: H<Arc<RegistryWrite>>} => named("calldata", write.0.calldata());
    "registry-write payer" "RegistryWrite::payer" {write: H<Arc<RegistryWrite>>} => named("payer", write.0.payer());
    "registry-write registration-gas" "RegistryWrite::registration_gas" {write: H<Arc<RegistryWrite>>} => named("registration_gas", write.0.registration_gas());

    // ---- op
    "op state" "Op::state" {op: String} => js(sdk(cx)?.op().state(op).await?);
    "op refusal" "Op::refusal" {op: String} => named("refusal", sdk(cx)?.op().refusal(op).await?);
    // a cost above the confirmed one on a chain whose fees follow the call: the new quote, for `op resend` to show and ask
    "op raised-quote" "Op::raised_quote" {op: String} => match sdk(cx)?.op().raised_quote(op).await? { Some(q) => { let v = serde_json::to_value(&q).unwrap_or(Value::Null); handle(q, v) }, None => named("quote", None::<()>) };
    "op deadline" "Op::deadline" {op: String} => named("deadline", sdk(cx)?.op().deadline(op).await?);
    "op quote" "Op::quote" {prepared: H<Arc<Prepared>>, path: SubmitPath} => { let q = sdk(cx)?.op().quote(prepared.0, path).await?; let v = serde_json::to_value(&q).unwrap_or(Value::Null); handle(q, v) };
    "op quote-with-gas" "Op::quote_with_gas" {prepared: H<Arc<Prepared>>, path: SubmitPath, gas: u64} => { let q = sdk(cx)?.op().quote_with_gas(prepared.0, path, gas).await?; let v = serde_json::to_value(&q).unwrap_or(Value::Null); handle(q, v) };
    "op submit" "Op::submit" {prepared: H<Arc<Prepared>>, quote: H<SubmitQuote>} @sign => { cx.confirm_op(&prepared.0, &quote.0).await?; { let op = sdk(cx)?.op().submit(prepared.0, quote.0).await?; cx.sent(op).await } };
    "op resume" "Op::resume" {} => named("resumed", sdk(cx)?.op().resume().await?);
    // plan W4: an imported operation followed on the user's word (CLI-UPR-0018)
    "op follow-imported" "Op::follow_imported" {op: String} => { sdk(cx)?.op().follow_imported(op).await?; ok() };
    // core-l0 audit G-1: a written-ahead OFFCHAIN debit whose verdict was never attached is dropped on the user's word; nothing
    // is sent then or later (the SDK refuses any other row)
    "op drop-unsent" "Op::drop_unsent" {op: String} => { sdk(cx)?.op().drop_unsent(op).await?; ok() };
    "op resend" "Op::resend" {op: String, quote: H<SubmitQuote>} @sign => { cx.sendable(&op, &quote.0).await?; cx.confirm(json!({"resend": op, "quote": quote.0}))?; sdk(cx)?.op().resend(op.clone(), quote.0).await?; cx.sent(op).await };
    // a pool entry sent by the user's own account (ZAP-0059): the account is shown beside it, and that address alone is passed
    "op submit-linked" "Op::submit_linked" {prepared: H<Arc<Prepared>>, quote: H<SubmitQuote>} @sign => {
        cx.confirm_op(&prepared.0, &quote.0).await?;
        let link = cx.confirm_link(quote.0.payer.as_ref(), &prepared.0.id())?.ok_or(SdkError::Argument)?;
        let op = sdk(cx)?.op().submit_linked(prepared.0, quote.0, link).await?;
        cx.sent(op).await
    };
    "op resend-linked" "Op::resend_linked" {op: String, quote: H<SubmitQuote>, contract: Option<String>} @sign => {
        cx.sendable(&op, &quote.0).await?;
        cx.confirm(json!({"resend": op, "quote": quote.0, "contract": contract, "earlier": crate::RESENT}))?;
        let link = cx.confirm_link(quote.0.payer.as_ref(), &op)?.ok_or(SdkError::Argument)?;
        let imported = contract.map(|contract| scaas_sdk::op::ConfirmImportedResign { contract });
        sdk(cx)?.op().resend_linked(op.clone(), quote.0, link, imported).await?;
        cx.sent(op).await
    };
    "op revise" "Op::revise" {op: String, change: Option<String>, payout: Option<String>, own_account: Option<String>} @op => {
        crate::revise(cx, op, change, payout, own_account).await?
    };
    // review B-2: a followed imported operation self-relayed by a payer signs the export author's call: the confirm names the
    // contract and that the calldata is the import's
    "op resend-imported" "Op::resend_imported" {op: String, quote: H<SubmitQuote>, contract: String} @sign => {
        cx.sendable(&op, &quote.0).await?;
        cx.confirm(json!({"resend": op, "quote": quote.0, "contract": contract, "calldata": "imported"}))?;
        sdk(cx)?.op().resend_imported(op.clone(), quote.0, scaas_sdk::op::ConfirmImportedResign { contract }).await?;
        cx.sent(op).await
    };
    // T41.evm (spec §27.5 (c)): the signer's hand-off signs once and sends nothing; the payee's import is an operation object,
    // quoted and submitted as any (`op quote`, `op submit`)
    "op hand-off" "Op::hand_off" {prepared: H<Arc<Prepared>>} @sign => {
        cx.confirm(json!({"review": crate::review_op(&prepared.0), "op": prepared.0.id(), "sign": "a hand-off: signed once, sent by its payee"}))?;
        js(sdk(cx)?.op().hand_off(prepared.0).await?)
    };
    "op import-signed" "Op::import_signed" {blob: SignedOpBlob, expect: ImportExpect} @op => sdk(cx)?.op().import_signed(blob, expect).await?;
    "signed-op-blob from-json" "SignedOpBlob::from_json" {text: String} => js(SignedOpBlob::from_json(&text)?);
    "signed-op-blob to-json" "SignedOpBlob::to_json" (b: SignedOpBlob) => named("json", b.to_json()?);
    "op member-sign" "Op::member_sign" {prepared: H<Arc<Prepared>>} @sign => {
        cx.confirm(json!({"review": crate::review_op(&prepared.0), "op": prepared.0.id(), "sign": "as an msig member"}))?;
        named("signature", sdk(cx)?.op().member_sign(prepared.0).await?)
    };
    "op bls-multi-part" "Op::bls_multi_part" {prepared: H<Arc<Prepared>>, member: KeyRef} @sign => {
        cx.confirm(json!({"review": crate::review_op(&prepared.0), "op": prepared.0.id(), "sign": "a BLS multi part"}))?;
        let p = sdk(cx)?.op().bls_multi_part(prepared.0, member).await?; let v = serde_json::to_value(&p).unwrap_or(Value::Null); handle(p, v)
    };
    "op bls-multi-part-ok" "Op::bls_multi_part_ok" {prepared: H<Arc<Prepared>>, part: BlsMultiPart} => named("ok", sdk(cx)?.op().bls_multi_part_ok(&prepared.0, &part));
    "op submit-bls-multi" "Op::submit_bls_multi" {prepared: H<Arc<Prepared>>, quote: H<SubmitQuote>, parts: Vec<BlsMultiPart>, surplus: bool} @sign => {
        cx.confirm_op(&prepared.0, &quote.0).await?;
        { let op = sdk(cx)?.op().submit_bls_multi(prepared.0, quote.0, parts, surplus).await?; cx.sent(op).await }
    };
    "op submit-bls-multi-linked" "Op::submit_bls_multi_linked" {prepared: H<Arc<Prepared>>, quote: H<SubmitQuote>, parts: Vec<BlsMultiPart>, surplus: bool} @sign => {
        cx.confirm_op(&prepared.0, &quote.0).await?;
        let link = cx.confirm_link(quote.0.payer.as_ref(), &prepared.0.id())?.ok_or(SdkError::Argument)?;
        { let op = sdk(cx)?.op().submit_bls_multi_linked(prepared.0, quote.0, parts, surplus, link).await?; cx.sent(op).await }
    };
    "op bls-multi-pop-part" "Op::bls_multi_pop_part" {member: KeyRef} @sign => {
        cx.confirm(json!({"sign": "a BLS proof-of-possession part", "member": member}))?;
        js(sdk(cx)?.op().bls_multi_pop_part(member)?)
    };
    "op bls-multi-pop-part-ok" "Op::bls_multi_pop_part_ok" {key_data: String, part: BlsMultiPart} => named("ok", sdk(cx)?.op().bls_multi_pop_part_ok(&key_data, &part));
    "op quote-register-bls-multi" "Op::quote_register_bls_multi" {chain: String, key_data: String, payer: KeyRef} => { let q = sdk(cx)?.op().quote_register_bls_multi(chain, key_data, payer).await?; let v = serde_json::to_value(&q).unwrap_or(Value::Null); handle(q, v) };
    "op register-bls-multi" "Op::register_bls_multi" {chain: String, key_data: String, parts: Vec<BlsMultiPart>, quote: H<SubmitQuote>} @sign => {
        cx.confirm(json!({"register": "a BLS multi key", "chain": chain, "key_data": key_data, "quote": quote.0}))?;
        { let op = sdk(cx)?.op().register_bls_multi(chain, key_data, parts, quote.0).await?; cx.sent(op).await }
    };
    "prepared id" "Prepared::id" {prepared: H<Arc<Prepared>>} => named("id", prepared.0.id());
    "prepared chain" "Prepared::chain" {prepared: H<Arc<Prepared>>} => named("chain", prepared.0.chain());
    "prepared entry" "Prepared::entry" {prepared: H<Arc<Prepared>>} => named("entry", prepared.0.entry());
    "prepared review" "Prepared::review" {prepared: H<Arc<Prepared>>} => named("review", crate::review(&prepared.0.review()));
    "prepared opaque" "Prepared::opaque" {prepared: H<Arc<Prepared>>} => named("opaque", prepared.0.opaque());
    "prepared signer" "Prepared::signer" {prepared: H<Arc<Prepared>>} => named("signer", prepared.0.signer());
    "prepared expires-at" "Prepared::expires_at" {prepared: H<Arc<Prepared>>} => named("expires_at", prepared.0.expires_at());

    // ---- wallet
    "wallet tokens" "Wallet::tokens" {chain: String, with_index: bool} => js(sdk(cx)?.wallet().tokens(chain, with_index).await?);
    // public wraps plan A8 (PWR-0015): the read, and the action that sends the payer's own transactions
    "wallet public-wraps" "Wallet::public_wraps" {chain: String, underlying: String} => js(sdk(cx)?.wallet().public_wraps(chain, underlying).await?);
    "wallet create-public-wraps" "Wallet::create_public_wraps" (r: CreatePublicWraps) @sign => { cx.confirm(json!({"create_public_wraps": r}))?; js(sdk(cx)?.wallet().create_public_wraps(r).await?) };
    "wallet pool-on" "Wallet::pool_on" {chain: String, token: String} => js(sdk(cx)?.wallet().pool_on(chain, token).await?);
    "wallet balances" "Wallet::balances" {id: String, chain: String} => js(sdk(cx)?.wallet().balances(id, chain).await?);
    "wallet history" "Wallet::history" {account: String, chain: String, before: Option<Cursor>, limit: u32} => js(sdk(cx)?.wallet().history(account, chain, before, limit).await?);
    "wallet native-address" "Wallet::native_address" {key: NativeKeyRef, ss58_prefix: Option<u16>} => js(sdk(cx)?.wallet().native_address(key, ss58_prefix).await?);
    "wallet prepare-native-send" "Wallet::prepare_native_send" (r: NativeSend) @op => sdk(cx)?.wallet().prepare_native_send(r).await?;
    "wallet submit-native-send" "Wallet::submit_native_send" (q: NativeQuote) @sign => { cx.confirm(json!({"quote": q}))?; { let tx = sdk(cx)?.wallet().submit_native_send(q).await?; cx.sent_tx(tx).await } };
    // SDK plan T41.soroban: a G… subject's ops through `/v1/ops` or by self-relay, the hand-off, the native XLM send
    "wallet soroban-prepare" "Wallet::soroban_prepare" (r: SorobanOpRequest) => js(sdk(cx)?.wallet().soroban_prepare(r).await?);
    "wallet soroban-quote" "Wallet::soroban_quote" {prepared: SorobanPrepared, path: SorobanPath} => js(sdk(cx)?.wallet().soroban_quote(prepared, path).await?);
    "wallet soroban-submit" "Wallet::soroban_submit" {prepared: SorobanPrepared, quote: SorobanQuote} @sign => { cx.confirm(json!({"prepared": prepared, "quote": quote}))?; named("op", sdk(cx)?.wallet().soroban_submit(prepared, quote).await?) };
    "wallet soroban-hand-off" "Wallet::soroban_hand_off" (p: SorobanPrepared) @sign => { cx.confirm(json!({"hand_off": p}))?; js(sdk(cx)?.wallet().soroban_hand_off(p).await?) };
    "wallet soroban-import" "Wallet::soroban_import" {blob: SignedOpBlob, expect: SorobanImportExpect} => js(sdk(cx)?.wallet().soroban_import(blob, expect).await?);
    "wallet soroban-resend" "Wallet::soroban_resend" {op: String} => js(sdk(cx)?.wallet().soroban_resend(op).await?);
    "wallet soroban-follow" "Wallet::soroban_follow" {op: String} => named("state", sdk(cx)?.wallet().soroban_follow(op).await?);
    "wallet soroban-prepare-native-send" "Wallet::soroban_prepare_native_send" (r: SorobanNativeSend) => js(sdk(cx)?.wallet().soroban_prepare_native_send(r).await?);
    "wallet soroban-submit-native-send" "Wallet::soroban_submit_native_send" (q: SorobanNativeQuote) @sign => { cx.confirm(json!({"quote": q}))?; named("op", sdk(cx)?.wallet().soroban_submit_native_send(q).await?) };
    "wallet prepare-transfer" "Wallet::prepare_transfer" (r: Transfer) @op => sdk(cx)?.wallet().prepare_transfer(r).await?;
    "wallet prepare-pay" "Wallet::prepare_pay" (r: Pay) @op => sdk(cx)?.wallet().prepare_pay(r).await?;
    "wallet prepare-pay-with-tax" "Wallet::prepare_pay_with_tax" (r: PayWithTax) @op => sdk(cx)?.wallet().prepare_pay_with_tax(r).await?;
    "wallet prepare-payee-fee" "Wallet::prepare_payee_fee" (r: PayeeFee) @op => sdk(cx)?.wallet().prepare_payee_fee(r).await?;
    "wallet prepare-pay-under-mandate" "Wallet::prepare_pay_under_mandate" (r: PayUnderMandate) @op => sdk(cx)?.wallet().prepare_pay_under_mandate(r).await?;
    "wallet prepare-relay-fee" "Wallet::prepare_relay_fee" (r: RelayFee) @op => sdk(cx)?.wallet().prepare_relay_fee(r).await?;
    "wallet prepare-execute" "Wallet::prepare_execute" (r: Execute) @op => sdk(cx)?.wallet().prepare_execute(r).await?;
    "wallet prepare-cancel-nonce" "Wallet::prepare_cancel_nonce" (r: CancelNonce) @op => sdk(cx)?.wallet().prepare_cancel_nonce(r).await?;
    "wallet prepare-burn" "Wallet::prepare_burn" (r: Burn) @op => sdk(cx)?.wallet().prepare_burn(r).await?;
    "wallet prepare-wrap" "Wallet::prepare_wrap" (r: Wrap) @op => sdk(cx)?.wallet().prepare_wrap(r).await?;
    "wallet prepare-wrap-leg" "Wallet::prepare_wrap_leg" (r: WrapLeg) @op => sdk(cx)?.wallet().prepare_wrap_leg(r).await?;
    "wallet prepare-unwrap" "Wallet::prepare_unwrap" (r: Unwrap) @op => sdk(cx)?.wallet().prepare_unwrap(r).await?;
    "wallet prepare-unwrap-leg" "Wallet::prepare_unwrap_leg" (r: UnwrapLeg) @op => sdk(cx)?.wallet().prepare_unwrap_leg(r).await?;
    "wallet prepare-add-reserve" "Wallet::prepare_add_reserve" (r: AddReserve) @op => sdk(cx)?.wallet().prepare_add_reserve(r).await?;
    "wallet prepare-wrap-to-ua" "Wallet::prepare_wrap_to_ua" (r: WrapToUa) @op => sdk(cx)?.wallet().prepare_wrap_to_ua(r).await?;
    "wallet prepare-unwrap-to-ua" "Wallet::prepare_unwrap_to_ua" (r: UnwrapToUa) @op => sdk(cx)?.wallet().prepare_unwrap_to_ua(r).await?;
    "wallet prepare-set-mandate" "Wallet::prepare_set_mandate" (r: SetMandate) @op => sdk(cx)?.wallet().prepare_set_mandate(r).await?;
    "wallet prepare-set-payee" "Wallet::prepare_set_payee" (r: SetPayee) @op => sdk(cx)?.wallet().prepare_set_payee(r).await?;
    "wallet prepare-revoke-mandate" "Wallet::prepare_revoke_mandate" (r: RevokeMandate) @op => sdk(cx)?.wallet().prepare_revoke_mandate(r).await?;
    "wallet prepare-delegate-revoke" "Wallet::prepare_delegate_revoke" (r: DelegateRevoke) @op => sdk(cx)?.wallet().prepare_delegate_revoke(r).await?;

    // ---- confidential
    "confidential zether-key" "Confidential::zether_key" {seed: String, account: u32} => js(sdk(cx)?.confidential().zether_key(seed, account).await?);
    "confidential zether-balance" "Confidential::zether_balance" (r: ZetherBalanceRequest) => js(sdk(cx)?.confidential().zether_balance(r).await?);
    "confidential zether-tax-review" "Confidential::zether_tax_review" {payment: ZetherTaxPayment, reported: Option<String>} => js(sdk(cx)?.confidential().zether_tax_review(payment, reported).await?);
    "confidential prepare-zether-tax-payment" "Confidential::prepare_zether_tax_payment" {payment: ZetherTaxPayment, confirm: String} @op => sdk(cx)?.confidential().prepare_zether_tax_payment(payment, confirm).await?;
    "confidential zether-tax-credits" "Confidential::zether_tax_credits" (r: ZetherTaxCreditsRequest) => js(sdk(cx)?.confidential().zether_tax_credits(r).await?);
    "confidential zether-received" "Confidential::zether_received" (r: ZetherTaxCreditsRequest) => js(sdk(cx)?.confidential().zether_received(r).await?);
    "confidential zether-tax-sent" "Confidential::zether_tax_sent" (r: ZetherTaxSentRequest) => js(sdk(cx)?.confidential().zether_tax_sent(r).await?);
    "confidential zether-tax-match" "Confidential::zether_tax_match" {credit: ZetherTaxReceived, meant: ZetherTaxMeant} => js(sdk(cx)?.confidential().zether_tax_match(credit, meant).await?);
    "confidential zether-tax-invoice" "Confidential::zether_tax_invoice" (r: ZetherTaxInvoiceRequest) @sign => {
        cx.confirm(json!({"invoice": r, "key": "`sign` true: signed with the account's Zether key, the key that also spends"}))?;
        js(sdk(cx)?.confidential().zether_tax_invoice(r).await?)
    };
    "confidential zether-tax-invoice-check" "Confidential::zether_tax_invoice_check" {chain: String, buyer: String, invoice: IssuedInvoice} => js(sdk(cx)?.confidential().zether_tax_invoice_check(chain, buyer, invoice).await?);
    "confidential zether-invoice-offer" "Confidential::zether_invoice_offer" {chain: String, buyer: String, invoice: IssuedInvoice} => js(sdk(cx)?.confidential().zether_invoice_offer(chain, buyer, invoice).await?);
    // ---- an invoice's carrier (CLI-SDK-0043 to CLI-SDK-0045; the QR spec's §8.6 names the commands)
    "qr import" "Confidential::tax_invoice_read" {chain: String, file: String} => {
        let text = cx.text_file(&file, QR_FILE_MAX)?;
        // what comes by stdin is a paste, where a readable URI is one of the forms (the QR spec's §8.2)
        let carrier = match file.as_str() {
            "-" => InvoiceCarrier::Text { text },
            _ => InvoiceCarrier::File { text },
        };
        js(sdk(cx)?.confidential().tax_invoice_read(chain, carrier)?)
    };
    "qr export" "Confidential::tax_invoice_carrier" {chain: String, invoice: IssuedInvoice, format: Option<String>} => {
        carried(sdk(cx)?.confidential().tax_invoice_carrier(chain, invoice)?, format)?
    };
    "qr pay-request" "Confidential::tax_invoice_request" {chain: String, invoice: TaxInvoice, format: Option<String>} => {
        carried(sdk(cx)?.confidential().tax_invoice_request(chain, invoice)?, format)?
    };
    "qr sign-request" "Confidential::tax_invoice_sign" {chain: String, signer: InvoiceSigner, invoice: TaxInvoice} @sign => {
        let shown = json!({"invoice": invoice, "signer": signer, "key": "signed with the payee's own key, the key that also spends"});
        cx.confirm(crate::without_salt(shown))?;
        js(sdk(cx)?.confidential().tax_invoice_sign(chain, signer, invoice).await?)
    };
    // ---- the Zether pool (ZAP-0077, ZAP-0082)
    "confidential zether-anon-publish-kem" "Confidential::zether_anon_publish_kem" (r: AnonReceiveRequest) @op => {
        let plan = sdk(cx)?.confidential().zether_anon_publish_kem(r.clone()).await?;
        Receive { pool: Pool::Zether, plan, req: r, owed: false }
    };
    "confidential zether-anon-request" "Confidential::zether_anon_request" (r: AnonReceiveRequest) @op => {
        let plan = sdk(cx)?.confidential().zether_anon_request(r.clone()).await?;
        Receive { pool: Pool::Zether, plan, req: r, owed: false }
    };
    "confidential zether-anon-publish-request" "Confidential::zether_anon_publish_request" (r: AnonReceiveRequest) @op => {
        let plan = sdk(cx)?.confidential().zether_anon_publish_request(r.clone()).await?;
        Receive { pool: Pool::Zether, plan, req: r, owed: false }
    };
    "confidential zether-anon-receive-quote" "Confidential::zether_anon_receive_quote" {plan: H<Arc<AnonReceive>>} => match sdk(cx)?.confidential().zether_anon_receive_quote(plan.0).await? { Some(q) => { let v = serde_json::to_value(&q).unwrap_or(Value::Null); handle(q, v) } None => named("quote", Value::Null) };
    // the terms are the plan's own, as this confirm shows them
    "confidential zether-anon-receive-submit" "Confidential::zether_anon_receive_submit" {plan: H<Arc<AnonReceive>>, quote: Option<H<SubmitQuote>>} @sign => {
        let (mut shown, quote) = (crate::plan_shown(&plan.0), quote.map(|q| q.0));
        crate::set(&mut shown, "quote", json!(quote));
        cx.confirm(shown)?;
        let terms = plan.0.terms();
        let did = sdk(cx)?.confidential().zether_anon_receive_submit(plan.0, quote, terms).await?;
        cx.received(did).await
    };
    "confidential zether-anon-receive-owed" "Confidential::zether_anon_receive_owed" (r: AnonReceiveRequest) => js(sdk(cx)?.confidential().zether_anon_receive_owed(r).await?);
    "confidential zether-anon-receive-next" "Confidential::zether_anon_receive_next" {req: AnonReceiveRequest, group: String} @op => {
        let next = sdk(cx)?.confidential().zether_anon_receive_next(req.clone(), group).await?;
        next.map(|plan| Receive { pool: Pool::Zether, plan, req, owed: true })
    };
    "confidential zether-anon-receive-resume" "Confidential::zether_anon_receive_resume" {req: AnonReceiveRequest, group: String} @sign => {
        let owed = sdk(cx)?.confidential().zether_anon_receive_owed(req.clone()).await?;
        cx.ask(json!({"owed": owed.iter().find(|o| o.group == group),
            "note": "the step is signed and sent on the confirmation this process holds of its call: `confidential zether-anon-receive-next` shows it with its terms and quote first"}), "this step was not signed or sent")?;
        let did = sdk(cx)?.confidential().zether_anon_receive_resume(req, group).await?;
        match did { Some(did) => cx.received(did).await, None => js(Value::Null) }
    };
    // the plan of either pool
    "anon-receive group" "AnonReceive::group" {plan: H<Arc<AnonReceive>>} => named("group", plan.0.group());
    "anon-receive call" "AnonReceive::call" {plan: H<Arc<AnonReceive>>} => named("call", plan.0.call());
    "anon-receive steps" "AnonReceive::steps" {plan: H<Arc<AnonReceive>>} => named("steps", plan.0.steps());
    "anon-receive terms" "AnonReceive::terms" {plan: H<Arc<AnonReceive>>} => named("terms", plan.0.terms());
    "anon-receive review" "AnonReceive::review" {plan: H<Arc<AnonReceive>>} => named("review", review(&plan.0.review()));
    // the view key (ZAP-0082, ZAP-0087): its bytes go to a new file of the owner's alone and come from a file or a descriptor
    "confidential zether-anon-view-key-terms" "Confidential::zether_anon_view_key_terms" {scope: ZetherAnonViewScope, from: Option<H<Arc<ZetherAnonViewKey>>>} =>
        js(sdk(cx)?.confidential().zether_anon_view_key_terms(scope, from.map(|f| f.0)).await?);
    "confidential zether-anon-view-key-export" "Confidential::zether_anon_view_key_export" {scope: ZetherAnonViewScope, from: Option<H<Arc<ZetherAnonViewKey>>>, out_file: String} @sign => {
        if crate::config::taken(&out_file) {
            return Err(Fail::cli("Argument", "--out-file: a new file is asked for"));
        }
        let (c, from) = (sdk(cx)?.confidential(), from.map(|f| f.0));
        let terms = c.zether_anon_view_key_terms(scope.clone(), from.clone()).await?;
        let mut shown = json!({"export": terms, "file": out_file});
        if terms.taxed_envelopes {
            crate::set(&mut shown, "warning", "until another version is published, this key also opens the envelopes of taxed payments to this UA on every other token".into());
        }
        cx.ask(shown, "no key was exported")?;
        let key = c.zether_anon_view_key_export(scope.clone(), from, terms.check.clone()).await?;
        key.with(|b| crate::config::write_new(&out_file, b))?;
        Out::Json(json!({"file": out_file, "tier": scope.tier, "check": terms.check}))
    };
    "confidential zether-anon-view-key-import-notice" "Confidential::zether_anon_view_key_import_notice" {scope: ZetherAnonViewScope} => named("notice", sdk(cx)?.confidential().zether_anon_view_key_import_notice(scope)?);
    "confidential zether-anon-view-key-import" "Confidential::zether_anon_view_key_import" {scope: ZetherAnonViewScope, file: Option<String>} ["view-key"] @sign => {
        let source = cx.key_source("view-key", file)?;
        let c = sdk(cx)?.confidential();
        let notice = c.zether_anon_view_key_import_notice(scope.clone())?;
        // `told` is this answer
        let told = cx.ask(json!({"import": scope, "notice": notice}), "nothing was read").map(|()| true)?;
        let key = source.read(scaas_ua::wallet::POOL_VIEW_KEY_MAX)?;
        let v = c.zether_anon_view_key_import(key, scope, told).await?;
        let shown = serde_json::to_value(v.shown()).unwrap_or(Value::Null);
        handle(v, shown)
    };
    "confidential zether-anon-view-key-check-confirm" "Confidential::zether_anon_view_key_check_confirm" {view: H<Arc<ZetherAnonViewKey>>, check: String} @sign => {
        cx.ask(json!({"view": view.0.scope(), "check": view.0.shown().check, "compare": "with the check the exporting device showed"}), "the check is not confirmed")?;
        sdk(cx)?.confidential().zether_anon_view_key_check_confirm(view.0, check)?;
        ok()
    };
    "confidential zether-anon-view-scan" "Confidential::zether_anon_view_scan" {view: H<Arc<ZetherAnonViewKey>>} => js(sdk(cx)?.confidential().zether_anon_view_scan(view.0).await?);
    "confidential zether-anon-view-notes" "Confidential::zether_anon_view_notes" {view: H<Arc<ZetherAnonViewKey>>} => js(sdk(cx)?.confidential().zether_anon_view_notes(view.0).await?);
    "confidential zether-anon-view-import-opening" "Confidential::zether_anon_view_import_opening" {view: H<Arc<ZetherAnonViewKey>>, opening: String} => js(sdk(cx)?.confidential().zether_anon_view_import_opening(view.0, opening).await?);
    "confidential zether-anon-view-request" "Confidential::zether_anon_view_request" {view: H<Arc<ZetherAnonViewKey>>, version: u64, k: Option<u32>} @sign => {
        let own = view.0.shown().own_seed;
        let whose = match own {
            true => "this wallet's own seed spends from the address",
            false => "the address is not one this wallet's own seed spends from: a payment to it is another holder's",
        };
        cx.ask(json!({"request": view.0.scope(), "version": version, "k": k, "address": whose}), "no request was issued")?;
        // `not_own_seed` is this answer, where it was the question
        named("request", sdk(cx)?.confidential().zether_anon_view_request(view.0, version, k, !own).await?)
    };
    "confidential zether-anon-view-dedications-confirm" "Confidential::zether_anon_view_dedications_confirm" {view: H<Arc<ZetherAnonViewKey>>, entries: Vec<AnonDedication>} @sign => {
        cx.ask(json!({"view": view.0.scope(), "dedications": entries.len(),
            "note": "held to the registry's versions; nothing is kept, no version's use changes"}), "nothing was confirmed")?;
        sdk(cx)?.confidential().zether_anon_view_dedications_confirm(view.0, entries).await?;
        ok()
    };
    "zether-anon-view-key scope" "ZetherAnonViewKey::scope" {view: H<Arc<ZetherAnonViewKey>>} => js(view.0.scope());
    "zether-anon-view-key shown" "ZetherAnonViewKey::shown" {view: H<Arc<ZetherAnonViewKey>>} => js(view.0.shown());
    // reading the pool: what the wallet holds, a payee's published request, the auditor's scan
    "confidential zether-anon-scan" "Confidential::zether_anon_scan" {req: ZetherAnonScanRequest, asp_file: Option<Vec<String>>} => {
        let (req, files) = AspFiles::read(req, asp_file)?;
        Out::Json(files.shown(&sdk(cx)?.confidential().zether_anon_scan(req).await?))
    };
    "confidential zether-anon-replay" "Confidential::zether_anon_replay" {req: ZetherAnonScanRequest, asp_file: Option<Vec<String>>} => {
        let (req, files) = AspFiles::read(req, asp_file)?;
        Out::Json(files.shown(&sdk(cx)?.confidential().zether_anon_replay(req).await?))
    };
    "confidential zether-anon-notes" "Confidential::zether_anon_notes" (r: ZetherAnonScanRequest) => Out::Json(AspFiles::default().shown(&sdk(cx)?.confidential().zether_anon_notes(r).await?));
    "confidential zether-anon-import-opening" "Confidential::zether_anon_import_opening" {req: ZetherAnonScanRequest, opening: String} => js(sdk(cx)?.confidential().zether_anon_import_opening(req, opening).await?);
    "confidential zether-anon-published-request" "Confidential::zether_anon_published_request" {chain: String, payee: String, token: String} => named("request", sdk(cx)?.confidential().zether_anon_published_request(chain, payee, token).await?);
    "confidential zether-anon-versions" "Confidential::zether_anon_versions" (r: AnonReceiveRequest) => js(sdk(cx)?.confidential().zether_anon_versions(r).await?);
    "confidential zether-anon-audit-scan" "Confidential::zether_anon_audit_scan" (r: ZetherAnonAuditRequest) => js(sdk(cx)?.confidential().zether_anon_audit_scan(r).await?);
    "confidential zether-payment-auditors" "Confidential::zether_payment_auditors" (r: ZetherPaymentAuditors) => js(sdk(cx)?.confidential().zether_payment_auditors(r).await?);
    "confidential zether-audit-read" "Confidential::zether_audit_read" (r: ZetherAuditReadRequest) => js(sdk(cx)?.confidential().zether_audit_read(r).await?);
    // a payment's second auditor (SAU-0070, SAU-0071): the review whose word the payment takes, and what the auditor itself reads
    "confidential zether-transfer-second-auditor-review" "Confidential::zether_transfer_second_auditor_review" {payment: ZetherTransferMulti, compact: bool} => js(sdk(cx)?.confidential().zether_transfer_second_auditor_review(payment, compact).await?);
    "confidential zether-second-auditor-list" "Confidential::zether_second_auditor_list" (r: ZetherSecondAuditorListRequest) => js(sdk(cx)?.confidential().zether_second_auditor_list(r).await?);
    "confidential zether-second-auditor-read" "Confidential::zether_second_auditor_read" (r: ZetherSecondAuditorReadRequest) => js(sdk(cx)?.confidential().zether_second_auditor_read(r).await?);
    "confidential zether-second-auditor-check" "Confidential::zether_second_auditor_check" (r: ZetherSecondAuditorCheckRequest) => js(sdk(cx)?.confidential().zether_second_auditor_check(r).await?);
    "confidential zether-second-auditor-disclose" "Confidential::zether_second_auditor_disclose" {entry: ZetherSecondAuditorReadRequest, index: u64} @sign => {
        cx.ask(json!({"disclose": entry.entry_ref, "leg": index, "chain": entry.chain, "token": entry.token,
            "payee": "of this leg: confidential zether-second-auditor-check names it, with no key",
            "note": "whoever holds the opening learns this amount, for good"}), "no opening was made")?;
        js(sdk(cx)?.confidential().zether_second_auditor_disclose(ZetherSecondAuditorDisclosureRequest { entry, index }).await?)
    };
    "confidential zether-anon-load-reference" "Confidential::zether_anon_load_reference" {chain: String} => { load_reference(cx, chain).await?; ok() };
    "confidential zether-anon-reference" "Confidential::zether_anon_reference" {chain: String} => js(sdk(cx)?.confidential().zether_anon_reference(chain)?);
    "confidential zether-anon-ready" "Confidential::zether_anon_ready" {} => named("ready", sdk(cx)?.confidential().zether_anon_ready());
    // the check approves nothing: `approve` alone keeps the attestation, and is asked
    "confidential zether-anon-custody-check" "Confidential::zether_anon_custody_check" {req: ZetherAnonCustodyCheck, from: Option<H<Arc<ZetherAnonViewKey>>>} @sign => {
        if req.approve {
            cx.ask(json!({"msig": req.msig, "member": req.attestation.member, "record": req.record,
                "approve": "kept if the check holds: a later published request of this payment KEM version is held to it"}), "nothing was approved")?;
        }
        js(sdk(cx)?.confidential().zether_anon_custody_check(req, from.map(|f| f.0)).await?)
    };
    "confidential zether-anon-payee-terms" "Confidential::zether_anon_payee_terms" {chain: String, token: String, payee: AnonPayee} => js(sdk(cx)?.confidential().zether_anon_payee_terms(chain, token, payee).await?);
    "confidential zether-anon-relayers" "Confidential::zether_anon_relayers" {chain: String, token: String} => js(sdk(cx)?.confidential().zether_anon_relayers(chain, token).await?);
    "confidential zether-anon-deposit-public" "Confidential::zether_anon_deposit_public" (r: ZetherAnonDepositPublic) @op => sdk(cx)?.confidential().zether_anon_deposit_public(r).await?;
    "confidential zether-anon-deposit-hidden" "Confidential::zether_anon_deposit_hidden" (mut r: ZetherAnonDepositHidden) @op => {
        r.own_link = cx.own_link(r.own_account.as_ref(), "a hidden deposit").await?;
        proves(cx, &r.chain).await?;
        sdk(cx)?.confidential().zether_anon_deposit_hidden(r).await?
    };
    // what the SDK holds back until the builder was told it
    "confidential zether-anon-deposit-propose" "Confidential::zether_anon_deposit_propose" {req: ZetherAnonDepositPublic, builder: Option<String>, from: Option<H<Arc<ZetherAnonViewKey>>>} @sign => {
        cx.ask(json!({"propose": {"chain": req.chain, "token": req.token, "denomination": req.denomination, "payee": req.confirmed,
            "valid_until_block": req.valid_until_block, "builder": builder},
            "told": "this wallet's seed alone will hold and recover the note, and alone withdraws a deposit for the group itself"}), "nothing was built")?;
        js(sdk(cx)?.confidential().zether_anon_deposit_propose(req, builder, true, from.map(|f| f.0)).await?)
    };
    "confidential zether-anon-withdraw-relayers" "Confidential::zether_anon_withdraw_relayers" {chain: String, token: String, hidden: bool} => js(sdk(cx)?.confidential().zether_anon_withdraw_relayers(chain, token, hidden).await?);
    "confidential zether-anon-withdraw" "Confidential::zether_anon_withdraw" (mut r: ZetherAnonWithdraw) @op => {
        r.own_link = cx.own_link(r.own_account.as_ref(), "a withdrawal").await?;
        proves(cx, &r.scan.chain).await?;
        Withdraw { p: sdk(cx)?.confidential().zether_anon_withdraw(r).await?, of: None }
    };
    "confidential zether-anon-withdraw-hidden-second-auditor-review" "Confidential::zether_anon_withdraw_hidden_second_auditor_review" (r: ZetherAnonWithdrawHidden) => {
        proves(cx, &r.scan.chain).await?;
        js(sdk(cx)?.confidential().zether_anon_withdraw_hidden_second_auditor_review(r).await?)
    };
    "confidential zether-anon-withdraw-hidden" "Confidential::zether_anon_withdraw_hidden" (mut r: ZetherAnonWithdrawHidden) @op => {
        r.own_link = cx.own_link(r.own_account.as_ref(), "a withdrawal of a hidden amount").await?;
        proves(cx, &r.scan.chain).await?;
        Withdraw { p: sdk(cx)?.confidential().zether_anon_withdraw_hidden(r).await?, of: None }
    };
    // in the session that opened the wallet's pool and loaded the reference string: its own flags name neither
    "confidential zether-anon-withdraw-next" "Confidential::zether_anon_withdraw_next" {op: String, own_account: Option<String>} @op => {
        let link = cx.own_link(own_account.as_ref(), &op).await?;
        Withdraw { p: sdk(cx)?.confidential().zether_anon_withdraw_next(op.clone(), own_account, link).await?, of: Some(op) }
    };
    // the taxed payment from the pool (ZPX-0012): the build takes the review's word from `--confirm` alone
    "confidential zether-anon-tax-review" "Confidential::zether_anon_tax_review" {req: ZetherAnonTaxPay, reported: Option<String>, asp_file: Option<Vec<String>>} => {
        proves(cx, &req.scan.chain).await?;
        let (req, files) = AspFiles::of(req, asp_file)?;
        files.beside(js(sdk(cx)?.confidential().zether_anon_tax_review(req, reported).await?))
    };
    "confidential zether-anon-tax-pay" "Confidential::zether_anon_tax_pay" {req: ZetherAnonTaxPay, confirm: String, asp_file: Option<Vec<String>>} @op => {
        let (mut req, files) = AspFiles::of(req, asp_file)?;
        files.told(cx)?;
        req.own_link = cx.own_link(req.own_account.as_ref(), "a payment with tax").await?;
        proves(cx, &req.scan.chain).await?;
        Withdraw { p: sdk(cx)?.confidential().zether_anon_tax_pay(req, confirm).await?, of: None }
    };
    "confidential zether-anon-withdraw-state" "Confidential::zether_anon_withdraw_state" {op: String} => js(sdk(cx)?.confidential().zether_anon_withdraw_state(op).await?);
    "confidential zether-anon-ragequit" "Confidential::zether_anon_ragequit" (mut r: ZetherAnonRagequit) @op => {
        r.own_account = cx.path_account().await?;
        proves(cx, &r.scan.chain).await?;
        sdk(cx)?.confidential().zether_anon_ragequit(r).await?
    };
    "confidential zether-anon-ragequit-prove" "Confidential::zether_anon_ragequit_prove" (r: ZetherAnonRagequitProve) @sign => {
        cx.ask(json!({"ragequit": r.note, "chain": r.scan.chain, "token": r.scan.token, "depositor": r.confirmed.depositor,
            "value": r.confirmed.value, "valid_until_block": r.valid_until_block}), "nothing was proved")?;
        proves(cx, &r.scan.chain).await?;
        js(sdk(cx)?.confidential().zether_anon_ragequit_prove(r).await?)
    };
    "confidential zether-anon-ragequit-sign" "Confidential::zether_anon_ragequit_sign" (mut r: ZetherAnonRagequitSign) @op => {
        r.own_account = cx.path_account().await?;
        proves(cx, &r.scan.chain).await?;
        sdk(cx)?.confidential().zether_anon_ragequit_sign(r).await?
    };
    "confidential zether-anon-resend-opening" "Confidential::zether_anon_resend_opening" {req: ZetherAnonScanRequest, position: u64} @sign => {
        cx.ask(json!({"resend_opening": position, "chain": req.chain, "token": req.token}), "no opening was made")?;
        named("opening", sdk(cx)?.confidential().zether_anon_resend_opening(req, position).await?)
    };
    // the record as this seed rebuilt it, then the member's answer; the SDK holds the answer to the text shown
    "confidential zether-anon-custody-attest" "Confidential::zether_anon_custody_attest" {req: ZetherAnonCustodyAttest, from: Option<H<Arc<ZetherAnonViewKey>>>} @sign => {
        let (mut req, from) = (req, from.map(|f| f.0));
        let given = req.confirmed.take();
        let shown = sdk(cx)?.confidential().zether_anon_custody_attest(req.clone(), from.clone()).await?.shown;
        cx.ask(json!({"attest": serde_json::from_str::<Value>(&shown).unwrap_or_default()}), "nothing was signed")?;
        req.confirmed = given.or(Some(shown));
        js(sdk(cx)?.confidential().zether_anon_custody_attest(req, from).await?.attestation)
    };
    "confidential zether-anon-dedications-confirm" "Confidential::zether_anon_dedications_confirm" {req: AnonReceiveRequest, entries: Vec<AnonDedication>} @sign => {
        cx.confirm(json!({"chain": req.chain, "key": req.key, "dedications": entries.len(),
            "note": "each names a payment KEM version that one token alone receives under; every other version the registries list is confirmed as shared"}))?;
        js(sdk(cx)?.confidential().zether_anon_dedications_confirm(req, entries).await?)
    };
    // ---- the PQZ pool (PQP-0116, PQP-0122): the receive (its plan's own rows are `anon-receive`'s)
    "confidential pqz-anon-publish-kem" "Confidential::pqz_anon_publish_kem" (r: AnonReceiveRequest) @op => {
        let plan = sdk(cx)?.confidential().pqz_anon_publish_kem(r.clone()).await?;
        Receive { pool: Pool::Pqz, plan, req: r, owed: false }
    };
    "confidential pqz-anon-request" "Confidential::pqz_anon_request" (r: AnonReceiveRequest) @op => {
        let plan = sdk(cx)?.confidential().pqz_anon_request(r.clone()).await?;
        Receive { pool: Pool::Pqz, plan, req: r, owed: false }
    };
    "confidential pqz-anon-publish-request" "Confidential::pqz_anon_publish_request" (r: AnonReceiveRequest) @op => {
        let plan = sdk(cx)?.confidential().pqz_anon_publish_request(r.clone()).await?;
        Receive { pool: Pool::Pqz, plan, req: r, owed: false }
    };
    "confidential pqz-anon-receive-quote" "Confidential::pqz_anon_receive_quote" {plan: H<Arc<AnonReceive>>} => match sdk(cx)?.confidential().pqz_anon_receive_quote(plan.0).await? { Some(q) => { let v = serde_json::to_value(&q).unwrap_or(Value::Null); handle(q, v) } None => named("quote", Value::Null) };
    "confidential pqz-anon-receive-submit" "Confidential::pqz_anon_receive_submit" {plan: H<Arc<AnonReceive>>, quote: Option<H<SubmitQuote>>} @sign => {
        let (mut shown, quote) = (crate::plan_shown(&plan.0), quote.map(|q| q.0));
        crate::set(&mut shown, "quote", json!(quote));
        cx.confirm(shown)?;
        let terms = plan.0.terms();
        let did = sdk(cx)?.confidential().pqz_anon_receive_submit(plan.0, quote, terms).await?;
        cx.received(did).await
    };
    "confidential pqz-anon-receive-owed" "Confidential::pqz_anon_receive_owed" (r: AnonReceiveRequest) => js(sdk(cx)?.confidential().pqz_anon_receive_owed(r).await?);
    "confidential pqz-anon-receive-next" "Confidential::pqz_anon_receive_next" {req: AnonReceiveRequest, group: String} @op => {
        let next = sdk(cx)?.confidential().pqz_anon_receive_next(req.clone(), group).await?;
        next.map(|plan| Receive { pool: Pool::Pqz, plan, req, owed: true })
    };
    "confidential pqz-anon-receive-resume" "Confidential::pqz_anon_receive_resume" {req: AnonReceiveRequest, group: String} @sign => {
        let owed = sdk(cx)?.confidential().pqz_anon_receive_owed(req.clone()).await?;
        cx.ask(json!({"owed": owed.iter().find(|o| o.group == group),
            "note": "the step is signed and sent on the confirmation this process holds of its call: `confidential pqz-anon-receive-next` shows it with its terms and quote first"}), "this step was not signed or sent")?;
        let did = sdk(cx)?.confidential().pqz_anon_receive_resume(req, group).await?;
        match did { Some(did) => cx.received(did).await, None => js(Value::Null) }
    };
    "confidential pqz-anon-dedications-confirm" "Confidential::pqz_anon_dedications_confirm" {req: AnonReceiveRequest, entries: Vec<AnonDedication>} @sign => {
        cx.confirm(json!({"chain": req.chain, "key": req.key, "dedications": entries,
            "note": "each names a payment KEM version that one token alone receives under; every other version the registries list is confirmed as shared"}))?;
        js(sdk(cx)?.confidential().pqz_anon_dedications_confirm(req, entries).await?)
    };
    // the PQZ pool's view key (PQP-0114, PQP-0122, PQP-0126)
    "confidential pqz-anon-view-key-terms" "Confidential::pqz_anon_view_key_terms" {scope: PqzAnonViewScope, from: Option<H<Arc<PqzAnonViewKey>>>} => {
        let terms = sdk(cx)?.confidential().pqz_anon_view_key_terms(scope.clone(), from.map(|f| f.0)).await?;
        Out::Json(pqz_view_export(&scope, &terms))
    };
    "confidential pqz-anon-view-key-export" "Confidential::pqz_anon_view_key_export" {scope: PqzAnonViewScope, from: Option<H<Arc<PqzAnonViewKey>>>, out_file: String} @sign => {
        if crate::config::taken(&out_file) {
            return Err(Fail::cli("Argument", "--out-file: a new file is asked for"));
        }
        let (c, from) = (sdk(cx)?.confidential(), from.map(|f| f.0));
        let terms = c.pqz_anon_view_key_terms(scope.clone(), from.clone()).await?;
        cx.ask(json!({"export": pqz_view_export(&scope, &terms), "file": out_file}), "no key was exported")?;
        // the `check` just shown: another key than that is refused
        let key = c.pqz_anon_view_key_export(scope.clone(), from, terms.check.clone()).await?;
        key.with(|b| crate::config::write_new(&out_file, b))?;
        Out::Json(json!({"file": out_file, "scope": scope, "check": terms.check}))
    };
    "confidential pqz-anon-view-key-import-notice" "Confidential::pqz_anon_view_key_import_notice" {scope: PqzAnonViewScope} => named("notice", sdk(cx)?.confidential().pqz_anon_view_key_import_notice(scope)?);
    "confidential pqz-anon-view-key-import" "Confidential::pqz_anon_view_key_import" {scope: PqzAnonViewScope, file: Option<String>} ["view-key"] @sign => {
        let source = cx.key_source("view-key", file)?;
        let c = sdk(cx)?.confidential();
        let notice = c.pqz_anon_view_key_import_notice(scope.clone())?;
        // `told` is this answer
        let told = cx.ask(json!({"import": scope, "notice": notice}), "nothing was read").map(|()| true)?;
        let key = source.read(scaas_ua::facade::pqz_pool::POOL_VIEW_KEY_MAX)?;
        let v = c.pqz_anon_view_key_import(key, scope, told).await?;
        let shown = json!(v.shown());
        handle(v, shown)
    };
    "confidential pqz-anon-view-key-check-confirm" "Confidential::pqz_anon_view_key_check_confirm" {view: H<Arc<PqzAnonViewKey>>, check: String} @sign => {
        cx.ask(json!({"view": view.0.scope(), "check": view.0.shown().check, "compare": "with the check the exporting device showed"}), "the check is not confirmed")?;
        sdk(cx)?.confidential().pqz_anon_view_key_check_confirm(view.0, check).await?;
        ok()
    };
    "confidential pqz-anon-view-scan" "Confidential::pqz_anon_view_scan" {view: H<Arc<PqzAnonViewKey>>, token: String, asp: Option<PqzAnonAspLists>, asp_file: Option<Vec<String>>} => {
        let (asp, files) = AspFiles::pqz(asp, asp_file)?;
        Out::Json(files.shown_pqz(&sdk(cx)?.confidential().pqz_anon_view_scan(view.0, token, asp).await?))
    };
    "confidential pqz-anon-view-notes" "Confidential::pqz_anon_view_notes" {view: H<Arc<PqzAnonViewKey>>, token: String} => Out::Json(AspFiles::default().shown_pqz(&sdk(cx)?.confidential().pqz_anon_view_notes(view.0, token).await?));
    "confidential pqz-anon-view-import-opening" "Confidential::pqz_anon_view_import_opening" {view: H<Arc<PqzAnonViewKey>>, token: String, opening: String} => js(sdk(cx)?.confidential().pqz_anon_view_import_opening(view.0, token, opening).await?);
    "confidential pqz-anon-view-request" "Confidential::pqz_anon_view_request" {view: H<Arc<PqzAnonViewKey>>, token: String, version: u64, k: Option<u32>, hidden_payout: Option<bool>} @sign => {
        let hidden = hidden_payout.unwrap_or(false);
        cx.ask(json!({"request": view.0.scope(), "token": token, "version": version, "k": k, "hidden_payout": hidden,
            "address": "the seed the key was exported from spends what is paid to it; a device that issues for the same UA does not see this `k`"}), "no request was issued")?;
        named("request", sdk(cx)?.confidential().pqz_anon_view_request(view.0, token, version, k, hidden).await?)
    };
    "confidential pqz-anon-view-dedications-confirm" "Confidential::pqz_anon_view_dedications_confirm" {view: H<Arc<PqzAnonViewKey>>, entries: Vec<AnonDedication>} @sign => {
        cx.ask(json!({"view": view.0.scope(), "dedications": entries,
            "note": "held to the registry's versions; nothing is kept, no version's use changes"}), "nothing was confirmed")?;
        sdk(cx)?.confidential().pqz_anon_view_dedications_confirm(view.0, entries).await?;
        ok()
    };
    "pqz-anon-view-key scope" "PqzAnonViewKey::scope" {view: H<Arc<PqzAnonViewKey>>} => js(view.0.scope());
    "pqz-anon-view-key shown" "PqzAnonViewKey::shown" {view: H<Arc<PqzAnonViewKey>>} => js(view.0.shown());
    // reading the PQZ pool: what a deposit meets, what the wallet holds, a payee's published request (PQP-0116, PQP-0117)
    "confidential pqz-anon-availability" "Confidential::pqz_anon_availability" {chain: String, token: String} => js(sdk(cx)?.confidential().pqz_anon_availability(chain, token).await?);
    "confidential pqz-anon-scan" "Confidential::pqz_anon_scan" {req: PqzAnonScanRequest, asp_file: Option<Vec<String>>} => {
        let (asp, files) = AspFiles::pqz(req.asp, asp_file)?;
        let req = PqzAnonScanRequest { asp, ..req };
        Out::Json(files.shown_pqz(&sdk(cx)?.confidential().pqz_anon_scan(req).await?))
    };
    "confidential pqz-anon-notes" "Confidential::pqz_anon_notes" (r: PqzAnonScanRequest) => Out::Json(AspFiles::default().shown_pqz(&sdk(cx)?.confidential().pqz_anon_notes(r).await?));
    "confidential pqz-anon-import-opening" "Confidential::pqz_anon_import_opening" {req: PqzAnonScanRequest, opening: String} => js(sdk(cx)?.confidential().pqz_anon_import_opening(req, opening).await?);
    "confidential pqz-anon-published-request" "Confidential::pqz_anon_published_request" {chain: String, payee: String, token: String} => named("request", sdk(cx)?.confidential().pqz_anon_published_request(chain, payee, token).await?);
    "confidential pqz-anon-versions" "Confidential::pqz_anon_versions" (r: AnonReceiveRequest) => js(sdk(cx)?.confidential().pqz_anon_versions(r).await?);
    // the PQZ pool's deposits (PQP-0024, PQP-0091): step 2 is a transaction of its own, run again until its answer is `Landed`
    "confidential pqz-anon-payee-terms" "Confidential::pqz_anon_payee_terms" {chain: String, token: String, payee: AnonPayee} => js(sdk(cx)?.confidential().pqz_anon_payee_terms(chain, token, payee).await?);
    "confidential pqz-anon-deposit-public" "Confidential::pqz_anon_deposit_public" (r: PqzAnonDepositPublic) @op => sdk(cx)?.confidential().pqz_anon_deposit_public(r).await?;
    "confidential pqz-anon-deposit-hidden" "Confidential::pqz_anon_deposit_hidden" (mut r: PqzAnonDepositHidden) @op => {
        r.own_link = cx.own_steps(r.payer.as_ref(), r.own_steps).await?;
        sdk(cx)?.confidential().pqz_anon_deposit_hidden(r).await?
    };
    "confidential pqz-anon-deposit-complete" "Confidential::pqz_anon_deposit_complete" {req: PqzAnonScanRequest, deposit_no: u64, valid_until_block: u64, own_account: Option<String>} @op => {
        let link = cx.own_link(own_account.as_ref(), "step 2 of a hidden deposit").await?;
        sdk(cx)?.confidential().pqz_anon_deposit_complete(req, deposit_no, valid_until_block, own_account, link).await?
    };
    // a group's deposit: what the SDK holds back until its builder was told it
    "confidential pqz-anon-deposit-public-propose" "Confidential::pqz_anon_deposit_public_propose" {req: PqzAnonDepositPublic, from: Option<H<Arc<PqzAnonViewKey>>>} @sign => {
        cx.ask(json!({"propose": {"chain": req.chain, "token": req.token, "denomination": req.denomination, "payee": req.confirmed,
            "valid_until_block": req.valid_until_block}, "told": crate::BUILDER_TOLD}), "nothing was built")?;
        js(sdk(cx)?.confidential().pqz_anon_deposit_public_propose(req, true, from.map(|f| f.0)).await?)
    };
    "confidential pqz-anon-deposit-hidden-propose" "Confidential::pqz_anon_deposit_hidden_propose" {req: PqzAnonDepositHidden, from: Option<H<Arc<PqzAnonViewKey>>>} @sign => {
        let mut req = req;
        cx.ask(json!({"propose": {"chain": req.chain, "token": req.token, "amount": req.amount, "payee": req.confirmed,
            "valid_until_block": req.valid_until_block}, "told": crate::BUILDER_TOLD}), "nothing was built")?;
        req.own_link = cx.own_steps(req.payer.as_ref(), req.own_steps).await?;
        js(sdk(cx)?.confidential().pqz_anon_deposit_hidden_propose(req, true, from.map(|f| f.0)).await?)
    };
    // the record as this seed rebuilt it, then the member's answer; the SDK holds the answer to the text shown
    "confidential pqz-anon-custody-attest" "Confidential::pqz_anon_custody_attest" {req: PqzAnonCustodyAttest, from: Option<H<Arc<PqzAnonViewKey>>>} @sign => {
        let (mut req, from) = (req, from.map(|f| f.0));
        let given = req.confirmed.take();
        let shown = sdk(cx)?.confidential().pqz_anon_custody_attest(req.clone(), from.clone()).await?.shown;
        cx.ask(json!({"attest": serde_json::from_str::<Value>(&shown).unwrap_or_default()}), "nothing was signed")?;
        req.confirmed = given.or(Some(shown));
        js(sdk(cx)?.confidential().pqz_anon_custody_attest(req, from).await?.attestation)
    };
    // the check approves nothing: `approve` alone keeps the attestation, and is asked
    "confidential pqz-anon-custody-check" "Confidential::pqz_anon_custody_check" {req: PqzAnonCustodyCheck, from: Option<H<Arc<PqzAnonViewKey>>>} @sign => {
        if req.approve {
            cx.ask(json!({"msig": req.msig, "member": req.attestation.member, "record": req.record,
                "approve": "kept if the check holds: a later published request of this payment KEM version is held to it"}), "nothing was approved")?;
        }
        js(sdk(cx)?.confidential().pqz_anon_custody_check(req, from.map(|f| f.0)).await?)
    };
    // the bytes are for a channel of the payer's own: nothing is sent
    "confidential pqz-anon-resend-opening" "Confidential::pqz_anon_resend_opening" {req: PqzAnonScanRequest, at: PqzAnonNoteId} @sign => {
        cx.ask(json!({"resend_opening": at, "chain": req.chain, "token": req.token}), "no opening was made")?;
        named("opening", sdk(cx)?.confidential().pqz_anon_resend_opening(req, at).await?)
    };
    // the PQZ pool's withdraws (PQP-0092, PQP-0093): one attempt a command, and what the first spend owes, one transaction a command
    "confidential pqz-anon-withdraw-relayers" "Confidential::pqz_anon_withdraw_relayers" {req: PqzAnonScanRequest, hidden: bool} => js(sdk(cx)?.confidential().pqz_anon_withdraw_relayers(req, hidden).await?);
    "confidential pqz-anon-withdraw" "Confidential::pqz_anon_withdraw" (mut r: PqzAnonWithdraw) @op => {
        cx.pqz_carrier(Some(&mut r.by), "a withdrawal").await?;
        Withdraw { p: sdk(cx)?.confidential().pqz_anon_withdraw(r).await?, of: None }
    };
    // in the session that opened the wallet's pool
    "confidential pqz-anon-withdraw-next" "Confidential::pqz_anon_withdraw_next" {op: String, by: Option<PqzAnonCarrier>} @op => {
        let mut by = by;
        cx.pqz_carrier(by.as_mut(), &op).await?;
        Withdraw { p: sdk(cx)?.confidential().pqz_anon_withdraw_next(op.clone(), by).await?, of: Some(op) }
    };
    "confidential pqz-anon-withdraw-owed" "Confidential::pqz_anon_withdraw_owed" {req: PqzAnonScanRequest, nullifier: String, by: PqzAnonOwedBy, valid_blocks: u64} @op => {
        let mut by = by;
        cx.pqz_owed_by(&mut by, &nullifier).await?;
        sdk(cx)?.confidential().pqz_anon_withdraw_owed(req, nullifier, by, valid_blocks).await?
    };
    // a verifier request that is signed here for an operation another party holds (PQP-0143 point 4, PQP-0172): the depositor's of its step 2,
    // the recipient's of its payout, each over what is printed and answered first; and the spender's side of the second
    "confidential pqz-anon-request-auth" "Confidential::pqz_anon_request_auth" {req: PqzAnonScanRequest, handoff: PqzAnonHandoff} @sign => {
        let c = sdk(cx)?.confidential();
        let shown = c.pqz_anon_request_review(req.clone(), handoff.clone()).await?;
        cx.ask(crate::request_shown(&shown)?, "nothing was signed")?;
        js(c.pqz_anon_request_auth(req, handoff, shown).await?)
    };
    "confidential pqz-anon-payout-handoff" "Confidential::pqz_anon_payout_handoff" {op: String} => js(sdk(cx)?.confidential().pqz_anon_payout_handoff(op).await?);
    "confidential pqz-anon-payout-auth" "Confidential::pqz_anon_payout_auth" {req: PqzAnonScanRequest, handoff: PqzAnonPayoutHandoff} @sign => {
        let c = sdk(cx)?.confidential();
        let shown = c.pqz_anon_payout_review(req.clone(), handoff.clone()).await?;
        cx.ask(crate::request_shown(&shown)?, "nothing was signed")?;
        js(c.pqz_anon_payout_auth(req, handoff, shown).await?)
    };
    "confidential pqz-anon-payout-attach" "Confidential::pqz_anon_payout_attach" {op: String, auth: PqzAnonRequestAuth} @sign => {
        cx.ask(json!({"attach": &auth, "op": &op}), "nothing was asked or sent")?;
        sdk(cx)?.confidential().pqz_anon_payout_attach(op.clone(), auth).await?;
        cx.sent(op).await
    };
    // a landed link proved again for its auditor (PFS-0030): the review is asked before the proof, and the item goes where the caller
    // named and nowhere else
    "confidential pqz-anon-link-proof" "Confidential::pqz_anon_link_proof" {req: PqzAnonScanRequest, nullifier: String} @sign => {
        match sdk(cx)?.confidential().pqz_anon_link_proof(req, nullifier).await? {
            PqzAnonLinkAgain::Waits => Out::State(json!({"link": "Waits"})),
            PqzAnonLinkAgain::Ready { review: link } => {
                cx.ask(json!({"link_proof": review(&link.fields())}), "nothing was proved")?;
                let item = link.prove().await?;
                js(serde_json::from_slice::<Value>(&item)?)
            }
        }
    };
    // the PQZ pool's taxed payment (PPX-0060): its review is an object of this process, and the build takes no other word of it. Every
    // field is asked before a proof is made, the one that shows which deposit paid by itself
    "confidential pqz-anon-tax-review" "Confidential::pqz_anon_tax_review" {req: PqzAnonTaxPay} => {
        let mut req = req;
        cx.pqz_carrier(Some(&mut req.by), "a payment with tax").await?;
        crate::tax_review(sdk(cx)?.confidential().pqz_anon_tax_review(req).await?)
    };
    "confidential pqz-anon-tax-pay" "Confidential::pqz_anon_tax_pay" {review: H<Arc<PqzAnonTaxReview>>} @op => {
        let (r, no) = (review.0, "nothing was proved or sent");
        let one = r.one_deposit();
        cx.ask(crate::without_salt(crate::tax_shown(&r)), no)?;
        if one {
            cx.ask(json!({"one_deposit": "this payment shows, or may show, which deposit paid"}), no)?;
        }
        sdk(cx)?.confidential().pqz_anon_tax_pay(r, one).await?
    };
    "confidential pqz-anon-tax-continue" "Confidential::pqz_anon_tax_continue" {req: PqzAnonTaxContinue} @op => {
        let mut req = req;
        if let Some(by) = &mut req.by {
            cx.pqz_owed_by(by, &req.nullifier).await?;
        }
        sdk(cx)?.confidential().pqz_anon_tax_continue(req).await?
    };
    "confidential pqz-anon-tax-reread" "Confidential::pqz_anon_tax_reread" {scan: PqzAnonScanRequest, payment: String, payee: String, fee_payee: Option<String>} => js(sdk(cx)?.confidential().pqz_anon_tax_reread(scan, payment, payee, fee_payee).await?);
    "confidential pqz-anon-tax-confirm" "Confidential::pqz_anon_tax_confirm" {scan: PqzAnonScanRequest, payment: String, payee: String, confirm: String} => js(sdk(cx)?.confidential().pqz_anon_tax_confirm(scan, payment, payee, confirm).await?);
    "pqz-anon-tax-review fields" "PqzAnonTaxReview::fields" {review: H<Arc<PqzAnonTaxReview>>} => named("fields", crate::review(&review.0.fields()));
    "pqz-anon-tax-review one-deposit" "PqzAnonTaxReview::one_deposit" {review: H<Arc<PqzAnonTaxReview>>} => named("one_deposit", review.0.one_deposit());
    "confidential pqz-anon-withdraw-state" "Confidential::pqz_anon_withdraw_state" {op: String} => js(sdk(cx)?.confidential().pqz_anon_withdraw_state(op).await?);
    // the PQZ pool's exits: a refused one ends here, the public one is the user's own run
    "confidential pqz-anon-ragequit" "Confidential::pqz_anon_ragequit" (mut r: PqzAnonRagequit) @op => {
        r.own_link = cx.own_link(r.own_account.as_ref(), "an exit").await?;
        sdk(cx)?.confidential().pqz_anon_ragequit(r).await?
    };
    "confidential pqz-anon-ragequit-prove" "Confidential::pqz_anon_ragequit_prove" (r: PqzAnonRagequitProve) @sign => {
        cx.ask(json!({"cooperative_exit": r.note, "chain": r.scan.chain, "token": r.scan.token, "depositor": r.confirmed.depositor, "value": r.confirmed.value, "valid_blocks": r.valid_blocks}), "nothing was proved")?;
        js(sdk(cx)?.confidential().pqz_anon_ragequit_prove(r).await?)
    };
    "confidential pqz-anon-ragequit-sign" "Confidential::pqz_anon_ragequit_sign" (mut r: PqzAnonRagequitSign) @op => {
        r.own_link = cx.own_link(r.own_account.as_ref(), "an exit").await?;
        sdk(cx)?.confidential().pqz_anon_ragequit_sign(r).await?
    };
    // the auditor's reads of the PQZ pool, by its own UA key
    // left out, the exposure of a token's own key is not accepted: the SDK's refusal by name; given, it is asked in words (ABS-0017)
    "confidential pqz-anon-audit-scan" "Confidential::pqz_anon_audit_scan"
        {signer: KeyRef, chain: String, token: String, from_block: u64, accept_token_key_exposure: Option<bool>} => {
        let accept_token_key_exposure = cx.exposure(accept_token_key_exposure, &token)?;
        let r = PqzAnonAuditRequest { signer, chain, token, from_block, accept_token_key_exposure };
        js(sdk(cx)?.confidential().pqz_anon_audit_scan(r).await?)
    };
    // an item of `pqz-anon-link-proof`, or an export, as its file holds it: the SDK checks each link before it keeps one
    "confidential pqz-anon-audit-import" "Confidential::pqz_anon_audit_import"
        {signer: KeyRef, chain: String, token: String, from_block: u64, accept_token_key_exposure: Option<bool>, item: Value} => {
        let accept_token_key_exposure = cx.exposure(accept_token_key_exposure, &token)?;
        let r = PqzAnonAuditRequest { signer, chain, token, from_block, accept_token_key_exposure };
        js(sdk(cx)?.confidential().pqz_anon_audit_import(r, serde_json::to_vec(&item)?).await?)
    };
    // the SDK's bytes are JSON; public data
    // it uses no key of the token: the scan alone takes the acceptance
    "confidential pqz-anon-audit-export" "Confidential::pqz_anon_audit_export" {signer: KeyRef, chain: String, token: String, from_block: u64} => {
        let r = PqzAnonAuditRequest { signer, chain, token, from_block, accept_token_key_exposure: false };
        js(serde_json::from_slice::<Value>(&sdk(cx)?.confidential().pqz_anon_audit_export(r).await?)?)
    };
    // no pool call: one balance entry by its place (ABS-0017); its kind and its legs are the answer's
    "confidential pqz-audit-read" "Confidential::pqz_audit_read"
        {auditor: KeyRef, chain: String, token: String, from_ua: String, send_counter: u64, accept_token_key_exposure: Option<bool>} => {
        let accept_token_key_exposure = cx.exposure(accept_token_key_exposure, &token)?;
        let r = PqzAuditReadRequest { auditor, chain, token, from_ua, send_counter, accept_token_key_exposure };
        js(sdk(cx)?.confidential().pqz_audit_read(r).await?)
    };
    // a payment's second auditor (SAU-0070): the review whose word the payment takes, and what the auditor itself reads
    "confidential pqz-transfer-second-auditor-review" "Confidential::pqz_transfer_second_auditor_review" {payment: PqzTransferMulti, compact: bool} => js(sdk(cx)?.confidential().pqz_transfer_second_auditor_review(payment, compact).await?);
    "confidential pqz-pool-withdraw-second-auditor-review" "Confidential::pqz_pool_withdraw_second_auditor_review" (mut r: PqzAnonWithdraw) => {
        cx.pqz_carrier(Some(&mut r.by), "a withdrawal").await?;
        js(sdk(cx)?.confidential().pqz_pool_withdraw_second_auditor_review(r).await?)
    };
    "confidential pqz-second-auditor-list" "Confidential::pqz_second_auditor_list" (r: PqzSecondAuditorListRequest) => js(sdk(cx)?.confidential().pqz_second_auditor_list(r).await?);
    "confidential pqz-second-auditor-read" "Confidential::pqz_second_auditor_read" (r: PqzSecondAuditorReadRequest) => js(sdk(cx)?.confidential().pqz_second_auditor_read(r).await?);
    "confidential pqz-second-auditor-disclose" "Confidential::pqz_second_auditor_disclose" {entry: PqzSecondAuditorReadRequest, index: u32} @sign => {
        cx.ask(json!({"disclose": entry.entry_ref, "leg": index, "chain": entry.chain, "token": entry.token,
            "note": "whoever holds the opening learns this amount, for good"}), "no opening was made")?;
        js(sdk(cx)?.confidential().pqz_second_auditor_disclose(PqzSecondAuditorDisclosureRequest { entry, index }).await?)
    };
    "confidential pqz-balance" "Confidential::pqz_balance" (r: PqzBalanceRequest) => {
        cx.exposed(r.accept_token_key_exposure.as_ref())?;
        js(sdk(cx)?.confidential().pqz_balance(r).await?)
    };
    "confidential pqz-balance-all" "Confidential::pqz_balance_all" (r: PqzBalanceRequest) => {
        cx.exposed(r.accept_token_key_exposure.as_ref())?;
        js(sdk(cx)?.confidential().pqz_balance_all(r).await?)
    };
    "confidential prepare-pqz-tax-payment" "Confidential::prepare_pqz_tax_payment" (r: PqzTaxPayment) @op => sdk(cx)?.confidential().prepare_pqz_tax_payment(r).await?;
    "confidential pqz-tax-fit" "Confidential::pqz_tax_fit" (r: PqzTaxPayment) => {
        cx.exposed(r.accept_token_key_exposure.as_ref())?;
        js(sdk(cx)?.confidential().pqz_tax_fit(r).await?)
    };
    "confidential pqz-tax-invoice" "Confidential::pqz_tax_invoice" (r: PqzTaxInvoiceRequest) @sign => {
        cx.confirm(json!({"invoice": r, "key": "`sign` true: signed with the seller's own UA key, the key that also spends"}))?;
        js(sdk(cx)?.confidential().pqz_tax_invoice(r).await?)
    };
    "confidential pqz-tax-invoice-check" "Confidential::pqz_tax_invoice_check" {chain: String, buyer: String, invoice: IssuedInvoice} => js(sdk(cx)?.confidential().pqz_tax_invoice_check(chain, buyer, invoice).await?);
    "confidential pqz-invoice-offer" "Confidential::pqz_invoice_offer" {chain: String, buyer: String, invoice: IssuedInvoice} => js(sdk(cx)?.confidential().pqz_invoice_offer(chain, buyer, invoice).await?);
    "confidential pqz-tax-reread" "Confidential::pqz_tax_reread" {signer: KeyRef, payment: String, payee: String, fee_payee: Option<String>} => js(sdk(cx)?.confidential().pqz_tax_reread(signer, payment, payee, fee_payee).await?);
    "confidential pqz-tax-confirm" "Confidential::pqz_tax_confirm" {signer: KeyRef, payment: String, payee: String, confirm: String} => js(sdk(cx)?.confidential().pqz_tax_confirm(signer, payment, payee, confirm).await?);
    "confidential pqz-tax-sent" "Confidential::pqz_tax_sent" (r: PqzTaxSentRequest) => js(sdk(cx)?.confidential().pqz_tax_sent(r).await?);
    "confidential pqz-tax-received" "Confidential::pqz_tax_received" (r: PqzReceivedRequest) => js(sdk(cx)?.confidential().pqz_tax_received(r).await?);
    "confidential pqz-received" "Confidential::pqz_received" (r: PqzReceivedRequest) => {
        cx.exposed(r.accept_token_key_exposure.as_ref())?;
        js(sdk(cx)?.confidential().pqz_received(r).await?)
    };
    "confidential pqz-tax-seller-match" "Confidential::pqz_tax_seller_match" {received: TaxReceived, invoice: TaxInvoice, opened: Option<TaxOpened>} => js(sdk(cx)?.confidential().pqz_tax_seller_match(received, invoice, opened).await?);
    "confidential request-verdict" "Confidential::request_verdict" (r: PqzVerdictRequest) => js(sdk(cx)?.confidential().request_verdict(r).await?);
    "confidential prepare-pqz-shield" "Confidential::prepare_pqz_shield" (r: PqzShield) @op => sdk(cx)?.confidential().prepare_pqz_shield(r).await?;
    "confidential prepare-pqz-wrap-shield" "Confidential::prepare_pqz_wrap_shield" (r: PqzWrapShield) @op => sdk(cx)?.confidential().prepare_pqz_wrap_shield(r).await?;
    "confidential prepare-pqz-prepare-acc" "Confidential::prepare_pqz_prepare_acc" (r: PqzAccountOp) @op => sdk(cx)?.confidential().prepare_pqz_prepare_acc(r).await?;
    "confidential prepare-pqz-roll-over" "Confidential::prepare_pqz_roll_over" (r: PqzAccountOp) @op => sdk(cx)?.confidential().prepare_pqz_roll_over(r).await?;
    "confidential prepare-pqz-owner-roll-over" "Confidential::prepare_pqz_owner_roll_over" (r: PqzOwnerRollOver) @op => sdk(cx)?.confidential().prepare_pqz_owner_roll_over(r).await?;
    "confidential prepare-pqz-transfer" "Confidential::prepare_pqz_transfer" (r: PqzTransfer) @op => sdk(cx)?.confidential().prepare_pqz_transfer(r).await?;
    "confidential prepare-pqz-transfer-compact" "Confidential::prepare_pqz_transfer_compact" (r: PqzTransfer) @op => sdk(cx)?.confidential().prepare_pqz_transfer_compact(r).await?;
    "confidential prepare-pqz-transfer-multi" "Confidential::prepare_pqz_transfer_multi" (r: PqzTransferMulti) @op => sdk(cx)?.confidential().prepare_pqz_transfer_multi(r).await?;
    "confidential prepare-pqz-transfer-multi-compact" "Confidential::prepare_pqz_transfer_multi_compact" (r: PqzTransferMulti) @op => sdk(cx)?.confidential().prepare_pqz_transfer_multi_compact(r).await?;
    "confidential prepare-pqz-unshield" "Confidential::prepare_pqz_unshield" (r: PqzUnshield) @op => sdk(cx)?.confidential().prepare_pqz_unshield(r).await?;
    "confidential prepare-pqz-unshield-unwrap" "Confidential::prepare_pqz_unshield_unwrap" (r: PqzUnshieldUnwrap) @op => sdk(cx)?.confidential().prepare_pqz_unshield_unwrap(r).await?;
    "confidential prepare-zether-shield" "Confidential::prepare_zether_shield" (r: ZetherShield) @op => sdk(cx)?.confidential().prepare_zether_shield(r).await?;
    "confidential prepare-zether-wrap-shield" "Confidential::prepare_zether_wrap_shield" (r: ZetherWrapShield) @op => sdk(cx)?.confidential().prepare_zether_wrap_shield(r).await?;
    "confidential prepare-zether-roll-over" "Confidential::prepare_zether_roll_over" (r: ZetherRollOver) @op => sdk(cx)?.confidential().prepare_zether_roll_over(r).await?;
    "confidential prepare-zether-roll-over-batch" "Confidential::prepare_zether_roll_over_batch" (r: ZetherRollOverBatch) @op => sdk(cx)?.confidential().prepare_zether_roll_over_batch(r).await?;
    "confidential prepare-zether-transfer" "Confidential::prepare_zether_transfer" (r: ZetherTransfer) @op => sdk(cx)?.confidential().prepare_zether_transfer(r).await?;
    "confidential prepare-zether-unshield" "Confidential::prepare_zether_unshield" (r: ZetherUnshield) @op => sdk(cx)?.confidential().prepare_zether_unshield(r).await?;
    "confidential prepare-zether-unshield-unwrap" "Confidential::prepare_zether_unshield_unwrap" (r: ZetherUnshieldUnwrap) @op => sdk(cx)?.confidential().prepare_zether_unshield_unwrap(r).await?;
    "confidential prepare-zether-transfer-multi" "Confidential::prepare_zether_transfer_multi" (r: ZetherTransferMulti) @op => sdk(cx)?.confidential().prepare_zether_transfer_multi(r).await?;
    "confidential prepare-zether-transfer-compact" "Confidential::prepare_zether_transfer_compact" (r: ZetherTransferMulti) @op => sdk(cx)?.confidential().prepare_zether_transfer_compact(r).await?;
    "confidential prepare-zether-owner-roll-over" "Confidential::prepare_zether_owner_roll_over" (r: ZetherOwnerRollOver) @op => sdk(cx)?.confidential().prepare_zether_owner_roll_over(r).await?;
    "confidential prepare-zether-roll-over-signed" "Confidential::prepare_zether_roll_over_signed" {r: ZetherOwnerRollOver, relay: OwnerRelay} @op => sdk(cx)?.confidential().prepare_zether_roll_over_signed(r, relay).await?;
    "confidential prepare-zether-owner-set-mode" "Confidential::prepare_zether_owner_set_mode" (r: ZetherOwnerSetMode) @op => sdk(cx)?.confidential().prepare_zether_owner_set_mode(r).await?;
    "confidential prepare-zether-set-roll-over-mode" "Confidential::prepare_zether_set_roll_over_mode" {r: ZetherOwnerSetMode, relay: OwnerRelay} @op => sdk(cx)?.confidential().prepare_zether_set_roll_over_mode(r, relay).await?;

    // ---- dex
    "dex markets" "Dex::markets" {chain: String} => named("markets", raw_json(sdk(cx)?.dex().markets(chain).await?));
    "dex depth" "Dex::depth" {chain: String, market: i64, levels: Option<u32>} => named("depth", raw_json(sdk(cx)?.dex().depth(chain, market, levels).await?));
    "dex trades" "Dex::trades" {chain: String, market: i64} => named("trades", raw_json(sdk(cx)?.dex().trades(chain, market).await?));
    "dex ticker" "Dex::ticker" {chain: String, market: i64} => named("ticker", raw_json(sdk(cx)?.dex().ticker(chain, market).await?));
    "dex orders" "Dex::orders" {chain: String, maker: String} => named("orders", raw_json(sdk(cx)?.dex().orders(chain, maker).await?));
    "dex prepare-trade-order" "Dex::prepare_trade_order" (r: TradeOrder) @op => sdk(cx)?.dex().prepare_trade_order(r).await?;
    "dex prepare-liquidity-order" "Dex::prepare_liquidity_order" (r: LiquidityOrder) @op => sdk(cx)?.dex().prepare_liquidity_order(r).await?;
    "dex sign-order" "Dex::sign_order" {order: H<Arc<PreparedOrder>>} @sign => {
        cx.confirm(json!({"review": review(&order.0.review()), "order": order.0.id(), "chain": order.0.chain()}))?;
        js(sdk(cx)?.dex().sign_order(order.0).await?)
    };
    "dex member-sign-order" "Dex::member_sign_order" {order: H<Arc<PreparedOrder>>} @sign => {
        cx.confirm(json!({"review": review(&order.0.review()), "order": order.0.id(), "chain": order.0.chain(),
            "sign": "as an msig member: the order's nonce is the one the submitting device names"}))?;
        named("signature", sdk(cx)?.dex().member_sign_order(order.0).await?)
    };
    "dex place" "Dex::place" {order: H<Arc<PreparedOrder>>} @sign => {
        cx.confirm(json!({"review": review(&order.0.review()), "order": order.0.id(), "chain": order.0.chain()}))?;
        named("placed", raw_json(sdk(cx)?.dex().place(order.0).await?))
    };
    "dex cancel-all" "Dex::cancel_all" (r: CancelAll) @sign => { cx.confirm(json!({"cancel_all": r}))?; named("cancelled", raw_json(sdk(cx)?.dex().cancel_all(r).await?)) };
    "dex member-sign-cancel-all" "Dex::member_sign_cancel_all" (r: CancelAll) @sign => {
        cx.confirm(json!({"cancel_all": r, "sign": "as an msig member"}))?;
        named("signature", sdk(cx)?.dex().member_sign_cancel_all(r).await?)
    };
    "dex prepare-cancel-order" "Dex::prepare_cancel_order" (r: CancelOrder) @op => sdk(cx)?.dex().prepare_cancel_order(r).await?;
    "dex prepare-cancel-wrap-order" "Dex::prepare_cancel_wrap_order" (r: CancelWrapOrder) @op => sdk(cx)?.dex().prepare_cancel_wrap_order(r).await?;
    "dex prepare-wrap-order" "Dex::prepare_wrap_order" (r: WrapOrder) @op => sdk(cx)?.dex().prepare_wrap_order(r).await?;
    "prepared-order id" "PreparedOrder::id" {order: H<Arc<PreparedOrder>>} => named("id", order.0.id());
    "prepared-order chain" "PreparedOrder::chain" {order: H<Arc<PreparedOrder>>} => named("chain", order.0.chain());
    "prepared-order review" "PreparedOrder::review" {order: H<Arc<PreparedOrder>>} => named("review", review(&order.0.review()));
    "prepared-order signer" "PreparedOrder::signer" {order: H<Arc<PreparedOrder>>} => named("signer", order.0.signer());

    // ---- admin
    "admin create3-address" "Admin::create3_address" {factory: String, creator_id: String, contract_class: u16, kind: u16, salt: String} => js(sdk(cx)?.admin().create3_address(factory, creator_id, contract_class, kind, salt)?);
    // the exclusion: its path of siblings is the SDK's at every run, so one gone stale is reviewed and asked again
    "admin zether-anon-exclude" "Admin::zether_anon_exclude" (r: ZetherAnonExclude) @op => sdk(cx)?.admin().zether_anon_exclude(r).await?;
    "admin zether-anon-set-asp-root" "Admin::zether_anon_set_asp_root" (mut r: ZetherAnonSetAspRoot) @op => {
        r.own_account = cx.path_account().await?;
        sdk(cx)?.admin().zether_anon_set_asp_root(r).await?
    };
    "admin sign-rescue-vault" "Admin::sign_rescue_vault" (r: RescueVault) @sign => { cx.confirm(json!({"sign": r}))?; js(sdk(cx)?.admin().sign_rescue_vault(r).await?) };
    "admin pqz-anon-exclude" "Admin::pqz_anon_exclude" (r: PqzAnonExclude) @op => sdk(cx)?.admin().pqz_anon_exclude(r).await?;
    "admin pqz-anon-post-asp-root" "Admin::pqz_anon_post_asp_root" (r: PqzAnonPostAspRoot) @op => sdk(cx)?.admin().pqz_anon_post_asp_root(r).await?;
    "admin sign-pqz-auditor-consent" "Admin::sign_pqz_auditor_consent" (r: AuditorConsent) @sign => { cx.confirm(json!({"sign": r}))?; named("signature", sdk(cx)?.admin().sign_pqz_auditor_consent(r).await?) };
    "admin sign-zether-auditor-consent" "Admin::sign_zether_auditor_consent" (r: AuditorConsent) @sign => { cx.confirm(json!({"sign": r}))?; named("signature", sdk(cx)?.admin().sign_zether_auditor_consent(r).await?) };
    "admin sign-zether-auditor-list-consent" "Admin::sign_zether_auditor_list_consent" (r: AuditorListConsent) @sign => { cx.confirm(json!({"sign": r}))?; named("signature", sdk(cx)?.admin().sign_zether_auditor_list_consent(r).await?) };
    "admin governance-delay" "Admin::governance_delay" {chain: String, token: String, bit: u16, holder: Option<HolderKind>} => js(sdk(cx)?.admin().governance_delay(chain, token, bit, holder).await?);
    "admin order-record" "Admin::order_record" {chain: String, token: String, record_id: String} => js(sdk(cx)?.admin().order_record(chain, token, record_id).await?);
    "admin freeze-record" "Admin::freeze_record" {chain: String, token: String, account: String} => js(sdk(cx)?.admin().freeze_record(chain, token, account).await?);
    "admin pause-record" "Admin::pause_record" {chain: String, token: String} => js(sdk(cx)?.admin().pause_record(chain, token).await?);
    "admin operator-ref" "Admin::operator_ref" {chain: String, token: String, account: String} => js(sdk(cx)?.admin().operator_ref(chain, token, account).await?);
    "admin wrap-leg" "Admin::wrap_leg" {chain: String, token: String, underlying: String} => js(sdk(cx)?.admin().wrap_leg(chain, token, underlying).await?);
    "admin ua-grant-role" "Admin::admin_ua_grant_role" (r: UaGrantRole) @op => sdk(cx)?.admin().admin_ua_grant_role(r).await?;
    "admin ua-revoke-role" "Admin::admin_ua_revoke_role" (r: UaRevokeRole) @op => sdk(cx)?.admin().admin_ua_revoke_role(r).await?;
    "admin ua-set-grant" "Admin::admin_ua_set_grant" (r: UaSetGrant) @op => sdk(cx)?.admin().admin_ua_set_grant(r).await?;
    "admin ua-cancel-grant" "Admin::admin_ua_cancel_grant" (r: UaCancelGrant) @op => sdk(cx)?.admin().admin_ua_cancel_grant(r).await?;
    "admin ua-disable-feature" "Admin::admin_ua_disable_feature" (r: UaDisableFeature) @op => sdk(cx)?.admin().admin_ua_disable_feature(r).await?;
    "admin ua-transfer-admin" "Admin::admin_ua_transfer_admin" (r: UaTransferAdmin) @op => sdk(cx)?.admin().admin_ua_transfer_admin(r).await?;
    "admin ua-accept-admin" "Admin::admin_ua_accept_admin" (r: UaAcceptAdmin) @op => sdk(cx)?.admin().admin_ua_accept_admin(r).await?;
    "admin ua-renounce-admin" "Admin::admin_ua_renounce_admin" (r: UaRenounceAdmin) @op => sdk(cx)?.admin().admin_ua_renounce_admin(r).await?;
    "admin ua-renounce-role" "Admin::admin_ua_renounce_role" (r: UaRenounceRole) @op => sdk(cx)?.admin().admin_ua_renounce_role(r).await?;
    "admin ua-mint" "Admin::admin_ua_mint" (r: UaMint) @op => sdk(cx)?.admin().admin_ua_mint(r).await?;
    "admin ua-mint-to-ua" "Admin::admin_ua_mint_to_ua" (r: UaMintToUA) @op => sdk(cx)?.admin().admin_ua_mint_to_ua(r).await?;
    "admin ua-disable-wrap" "Admin::admin_ua_disable_wrap" (r: UaDisableWrap) @op => sdk(cx)?.admin().admin_ua_disable_wrap(r).await?;
    "admin ua-propose-rate" "Admin::admin_ua_propose_rate" (r: UaProposeRate) @op => sdk(cx)?.admin().admin_ua_propose_rate(r).await?;
    "admin ua-cancel-rate" "Admin::admin_ua_cancel_rate" (r: UaCancelRate) @op => sdk(cx)?.admin().admin_ua_cancel_rate(r).await?;
    "admin ua-execute-rate" "Admin::admin_ua_execute_rate" (r: UaExecuteRate) @op => sdk(cx)?.admin().admin_ua_execute_rate(r).await?;
    "admin ua-set-market" "Admin::admin_ua_set_market" (r: UaSetMarket) @op => sdk(cx)?.admin().admin_ua_set_market(r).await?;
    "admin ua-set-exchange-target" "Admin::admin_ua_set_exchange_target" (r: UaSetExchangeTarget) @op => sdk(cx)?.admin().admin_ua_set_exchange_target(r).await?;
    "admin ua-set-listed-only" "Admin::admin_ua_set_listed_only" (r: UaSetListedOnly) @op => sdk(cx)?.admin().admin_ua_set_listed_only(r).await?;
    "admin ua-set-fee-split" "Admin::admin_ua_set_fee_split" (r: UaSetFeeSplit) @op => sdk(cx)?.admin().admin_ua_set_fee_split(r).await?;
    "admin ua-freeze" "Admin::admin_ua_freeze" (r: UaFreeze) @op => sdk(cx)?.admin().admin_ua_freeze(r).await?;
    "admin ua-unfreeze" "Admin::admin_ua_unfreeze" (r: UaUnfreeze) @op => sdk(cx)?.admin().admin_ua_unfreeze(r).await?;
    "admin ua-force-transfer" "Admin::admin_ua_force_transfer" (r: UaForceTransfer) @op => sdk(cx)?.admin().admin_ua_force_transfer(r).await?;
    "admin ua-pause" "Admin::admin_ua_pause" (r: UaPause) @op => sdk(cx)?.admin().admin_ua_pause(r).await?;
    "admin ua-unpause" "Admin::admin_ua_unpause" (r: UaUnpause) @op => sdk(cx)?.admin().admin_ua_unpause(r).await?;
    "admin ua-record-order" "Admin::admin_ua_record_order" (r: UaRecordOrder) @op => sdk(cx)?.admin().admin_ua_record_order(r).await?;
    "admin ua-revoke-order" "Admin::admin_ua_revoke_order" (r: UaRevokeOrder) @op => sdk(cx)?.admin().admin_ua_revoke_order(r).await?;
    "admin ua-operator-transfer" "Admin::admin_ua_operator_transfer" (r: UaOperatorTransfer) @op => sdk(cx)?.admin().admin_ua_operator_transfer(r).await?;
    "admin ua-set-tax-rate" "Admin::admin_ua_set_tax_rate" (r: UaSetTaxRate) @op => sdk(cx)?.admin().admin_ua_set_tax_rate(r).await?;
    "admin ua-set-tax-recipient" "Admin::admin_ua_set_tax_recipient" (r: UaSetTaxRecipient) @op => sdk(cx)?.admin().admin_ua_set_tax_recipient(r).await?;
    "admin ua-pqz-set-verifier" "Admin::admin_ua_pqz_set_verifier" (r: UaPqzSetVerifier) @op => sdk(cx)?.admin().admin_ua_pqz_set_verifier(r).await?;
    "admin ua-pqz-cancel-verifier" "Admin::admin_ua_pqz_cancel_verifier" (r: UaPqzCancelVerifier) @op => sdk(cx)?.admin().admin_ua_pqz_cancel_verifier(r).await?;
    "admin ua-pqz-revoke-verifier" "Admin::admin_ua_pqz_revoke_verifier" (r: UaPqzRevokeVerifier) @op => sdk(cx)?.admin().admin_ua_pqz_revoke_verifier(r).await?;
    "admin ua-set-proof-store" "Admin::admin_ua_set_proof_store" (r: UaSetProofStore) @op => sdk(cx)?.admin().admin_ua_set_proof_store(r).await?;
    "admin ua-set-auditor-key" "Admin::admin_ua_set_auditor_key" (r: UaSetAuditorKey) @op => sdk(cx)?.admin().admin_ua_set_auditor_key(r).await?;
    "admin ua-set-auditor-ua" "Admin::admin_ua_set_auditor_ua" (r: UaSetAuditorUA) @op => sdk(cx)?.admin().admin_ua_set_auditor_ua(r).await?;
    "admin ua-enrol-auditor-key" "Admin::admin_ua_enrol_auditor_key" (r: UaEnrolAuditorKey) @op => sdk(cx)?.admin().admin_ua_enrol_auditor_key(r).await?;
    "admin ua-enable-auditor" "Admin::admin_ua_enable_auditor" (r: UaEnableAuditor) @op => sdk(cx)?.admin().admin_ua_enable_auditor(r).await?;
    "admin ua-disable-auditor" "Admin::admin_ua_disable_auditor" (r: UaDisableAuditor) @op => sdk(cx)?.admin().admin_ua_disable_auditor(r).await?;
    "admin ua-set-ua-auditor" "Admin::admin_ua_set_ua_auditor" (r: UaSetUaAuditor) @op => sdk(cx)?.admin().admin_ua_set_ua_auditor(r).await?;
    "admin ua-set-ua-auditor-group" "Admin::admin_ua_set_ua_auditor_group" (r: UaSetUaAuditorGroup) @op => sdk(cx)?.admin().admin_ua_set_ua_auditor_group(r).await?;
    "admin ua-set-group-auditor" "Admin::admin_ua_set_group_auditor" (r: UaSetGroupAuditor) @op => sdk(cx)?.admin().admin_ua_set_group_auditor(r).await?;
    "admin ua-set-verifier-fee" "Admin::admin_ua_set_verifier_fee" (r: UaSetVerifierFee) @op => sdk(cx)?.admin().admin_ua_set_verifier_fee(r).await?;
    "admin ua-set-wrap-limits" "Admin::admin_ua_set_wrap_limits" (r: UaSetWrapLimits) @op => sdk(cx)?.admin().admin_ua_set_wrap_limits(r).await?;
    "admin ua-set-wrap-member" "Admin::admin_ua_set_wrap_member" (r: UaSetWrapMember) @op => sdk(cx)?.admin().admin_ua_set_wrap_member(r).await?;
    "admin ua-set-max-supply" "Admin::admin_ua_set_max_supply" (r: UaSetMaxSupply) @op => sdk(cx)?.admin().admin_ua_set_max_supply(r).await?;
    "admin ua-set-max-wrap-supply" "Admin::admin_ua_set_max_wrap_supply" (r: UaSetMaxWrapSupply) @op => sdk(cx)?.admin().admin_ua_set_max_wrap_supply(r).await?;
    "admin ua-set-allowed" "Admin::admin_ua_set_allowed" (r: UaSetAllowed) @op => sdk(cx)?.admin().admin_ua_set_allowed(r).await?;
    "admin ua-set-denied" "Admin::admin_ua_set_denied" (r: UaSetDenied) @op => sdk(cx)?.admin().admin_ua_set_denied(r).await?;
    "admin ua-enable-feature" "Admin::admin_ua_enable_feature" (r: UaEnableFeature) @op => sdk(cx)?.admin().admin_ua_enable_feature(r).await?;
    "admin ua-publish-token-env" "Admin::admin_ua_publish_token_env" (r: UaPublishTokenEnv) @op => sdk(cx)?.admin().admin_ua_publish_token_env(r).await?;
    "admin ua-publish-dex-env" "Admin::admin_ua_publish_dex_env" (r: UaPublishDexEnv) @op => sdk(cx)?.admin().admin_ua_publish_dex_env(r).await?;
    "admin ua-publish-class-env" "Admin::admin_ua_publish_class_env" (r: UaPublishClassEnv) @op => sdk(cx)?.admin().admin_ua_publish_class_env(r).await?;
    "admin ua-deprecate-token" "Admin::admin_ua_deprecate_token" (r: UaDeprecateToken) @op => sdk(cx)?.admin().admin_ua_deprecate_token(r).await?;
    "admin ua-deprecate-dex" "Admin::admin_ua_deprecate_dex" (r: UaDeprecateDex) @op => sdk(cx)?.admin().admin_ua_deprecate_dex(r).await?;
    "admin ua-deprecate-release" "Admin::admin_ua_deprecate_release" (r: UaDeprecateRelease) @op => sdk(cx)?.admin().admin_ua_deprecate_release(r).await?;
    "admin ua-set-token-kind-enabled" "Admin::admin_ua_set_token_kind_enabled" (r: UaSetTokenKindEnabled) @op => sdk(cx)?.admin().admin_ua_set_token_kind_enabled(r).await?;
    "admin ua-set-class-kind-enabled" "Admin::admin_ua_set_class_kind_enabled" (r: UaSetClassKindEnabled) @op => sdk(cx)?.admin().admin_ua_set_class_kind_enabled(r).await?;
    "admin ua-set-kyc-provider" "Admin::admin_ua_set_kyc_provider" (r: UaSetKycProvider) @op => sdk(cx)?.admin().admin_ua_set_kyc_provider(r).await?;
    "admin ua-set-compliance" "Admin::admin_ua_set_compliance" (r: UaSetCompliance) @op => sdk(cx)?.admin().admin_ua_set_compliance(r).await?;
    "admin ua-create-token" "Admin::admin_ua_create_token" (r: UaCreateToken) @op => sdk(cx)?.admin().admin_ua_create_token(r).await?;
    "admin ua-create-dex" "Admin::admin_ua_create_dex" (r: UaCreateDex) @op => sdk(cx)?.admin().admin_ua_create_dex(r).await?;
    "admin ua-create-instance" "Admin::admin_ua_create_instance" (r: UaCreateInstance) @op => sdk(cx)?.admin().admin_ua_create_instance(r).await?;
    "admin ua-set-chain-entries" "Admin::admin_ua_set_chain_entries" (r: UaSetChainEntries) @op => sdk(cx)?.admin().admin_ua_set_chain_entries(r).await?;
    "admin ua-approve-token-release" "Admin::admin_ua_approve_token_release" (r: UaApproveTokenRelease) @op => sdk(cx)?.admin().admin_ua_approve_token_release(r).await?;
    "admin ua-approve-dex-release" "Admin::admin_ua_approve_dex_release" (r: UaApproveDexRelease) @op => sdk(cx)?.admin().admin_ua_approve_dex_release(r).await?;
    "admin ua-approve-release" "Admin::admin_ua_approve_release" (r: UaApproveRelease) @op => sdk(cx)?.admin().admin_ua_approve_release(r).await?;
    "admin ua-revoke-approval" "Admin::admin_ua_revoke_approval" (r: UaRevokeApproval) @op => sdk(cx)?.admin().admin_ua_revoke_approval(r).await?;
    "admin ua-set-conf-tax-class" "Admin::admin_ua_set_conf_tax_class" (r: UaSetConfTaxClass) @op => sdk(cx)?.admin().admin_ua_set_conf_tax_class(r).await?;
    "admin ua-retire-conf-tax-class" "Admin::admin_ua_retire_conf_tax_class" (r: UaRetireConfTaxClass) @op => sdk(cx)?.admin().admin_ua_retire_conf_tax_class(r).await?;
    "admin ua-set-conf-min-amt" "Admin::admin_ua_set_conf_min_amt" (r: UaSetConfMinAmt) @op => sdk(cx)?.admin().admin_ua_set_conf_min_amt(r).await?;
    "admin ua-set-conf-fee-floors" "Admin::admin_ua_set_conf_fee_floors" (r: UaSetConfFeeFloors) @op => sdk(cx)?.admin().admin_ua_set_conf_fee_floors(r).await?;
    "admin ua-set-conf-tax-account" "Admin::admin_ua_set_conf_tax_account" (r: UaSetConfTaxAccount) @op => sdk(cx)?.admin().admin_ua_set_conf_tax_account(r).await?;
    "admin ua-set-tax-account-of" "Admin::admin_ua_set_tax_account_of" (r: UaSetTaxAccountOf) @op => sdk(cx)?.admin().admin_ua_set_tax_account_of(r).await?;
    "admin power-sentences" "Admin::power_sentences" {bit: u16} => js(sdk(cx)?.admin().power_sentences(bit).await?);
    "admin ua-cancel-nonce" "Admin::admin_ua_cancel_nonce" (r: UaCancelNonce) @op => sdk(cx)?.admin().admin_ua_cancel_nonce(r).await?;
    "admin ua-cancel-nonce-for" "Admin::admin_ua_cancel_nonce_for" (r: UaCancelNonceFor) @op => sdk(cx)?.admin().admin_ua_cancel_nonce_for(r).await?;

    // ---- app-core (spec §12): key handles live in this process, named by `--as` in a session
    "app-core random-bytes" "AppCore::random_bytes" {seed: String, n: u32} => hexed("bytes", &cx.app()?.random_bytes(&seed, n)?);
    "app-core generate-passphrase" "AppCore::generate_passphrase" {seed: String} => {
        // the words shown on the user's own terminal after the typed confirmation, as a seed backup's reveal
        if !cx.typed_reveal() {
            return Err(Fail::cli("NotConfirmed", "the words stay hidden"));
        }
        let p = cx.app()?.generate_passphrase(&seed)?;
        let text = p.with(|w| String::from_utf8_lossy(w).into_owned());
        named("passphrase", zeroize::Zeroizing::new(text).as_str())
    };
    "app-core random-key" "AppCore::random_key" {seed: String, usage: AppKeyUsage} => handle(cx.app()?.random_key(&seed, usage)?, key_shown());
    "app-core derive" "AppCore::derive" {keys: Vec<H<Arc<AppKey>>>, salt: Vec<u8>, label: Vec<u8>, context: Vec<u8>, usage: AppKeyUsage, nonce: bool} =>
        handle(cx.app()?.derive(keys.into_iter().map(|k| k.0).collect(), salt, label, context, usage, nonce)?, key_shown());
    "app-core mac-derive" "AppCore::mac_derive" {key: H<Arc<AppKey>>, data: Vec<u8>, usage: AppKeyUsage} => handle(cx.app()?.mac_derive(key.0, data, usage)?, key_shown());
    "app-core mac-public" "AppCore::mac_public" {key: H<Arc<AppKey>>, label_and_data: Vec<u8>, len: u32} => hexed("mac", &cx.app()?.mac_public(key.0, label_and_data, len)?);
    "app-core seal" "AppCore::seal" {key: H<Arc<AppKey>>, nonce: Nonce, aad: Vec<u8>, pt: Vec<u8>} => hexed("sealed", &cx.app()?.seal(key.0, nonce.sdk(), aad, pt)?);
    "app-core open" "AppCore::open" {key: H<Arc<AppKey>>, nonce: Nonce, aad: Vec<u8>, ct: Vec<u8>} => {
        // the plaintext of the caller's own sealed record (`Plaintext` only): to stdout, as the app would show it
        let p = cx.app()?.open(key.0, nonce.sdk(), aad, ct)?;
        p.with(|b| hexed("plaintext", b))
    };
    "app-core seal-file" "AppCore::seal_file" {seed: String, file: Vec<u8>} => {
        let s = cx.app()?.seal_file(&seed, file)?;
        let h = |b: &[u8]| format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>());
        handle(s.key, json!({"key": "an app key handle (never readable)", "object": h(&s.object), "ct_sha256": h(&s.ct_sha256),
            "sha256": h(&s.sha256), "size": s.size}))
    };
    "app-core open-file" "AppCore::open_file" {key: H<Arc<AppKey>>, object: Vec<u8>, size: u64, sha256: Vec<u8>, ct_sha256: Vec<u8>} => {
        // the plaintext of a file whose key the caller holds (`Plaintext` only), after every check (ctSha256 first)
        let p = cx.app()?.open_file(key.0, object, size, sha256, ct_sha256)?;
        p.with(|b| hexed("plaintext", b))
    };
    "app-core seal-key" "AppCore::seal_key" {under: H<Arc<AppKey>>, key: H<Arc<AppKey>>, aad: Vec<u8>} => hexed("wire", &cx.app()?.seal_key(under.0, key.0, aad)?);
    "app-core open-key" "AppCore::open_key" {under: H<Arc<AppKey>>, wire: Vec<u8>, usage: AppKeyUsage, aad: Vec<u8>} => handle(cx.app()?.open_key(under.0, wire, usage, aad)?, key_shown());
    "app-core same-key" "AppCore::same_key" {a: H<Arc<AppKey>>, b: H<Arc<AppKey>>} => named("same", cx.app()?.same_key(a.0, b.0)?);
    "app-core argon2id" "AppCore::argon2id" {seed: String, salt: Vec<u8>, m_kib: u32, t: u32, p: u32} ["password"] => {
        let pw = cx.secret("password")?; handle(cx.app()?.argon2id(seed, pw, salt, m_kib, t, p).await?, key_shown())
    };
    "app-core argon2id-passphrase" "AppCore::argon2id_passphrase" {seed: String, salt: Vec<u8>, m_kib: u32, t: u32, p: u32} ["passphrase"] => {
        let pw = cx.secret("passphrase")?; handle(cx.app()?.argon2id_passphrase(seed, pw, salt, m_kib, t, p).await?, key_shown())
    };
    "app-core kem-wrap-to-key" "AppCore::kem_wrap_to_key" {kem_pk: Vec<u8>, key: H<Arc<AppKey>>, label: Vec<u8>, aad: Vec<u8>} => js(cx.app()?.kem_wrap_to_key(kem_pk, key.0, label, aad)?);
    "app-core kem-unwrap" "AppCore::kem_unwrap" {account: KeyRef, key_version: u64, wrap: AppWrap, label: Vec<u8>, aad: Vec<u8>, usage: AppKeyUsage} => handle(cx.app()?.kem_unwrap(account, key_version, wrap, label, aad, usage)?, key_shown());
    "app-core app-root-key" "AppCore::app_root_key" {account: KeyRef} => handle(cx.app()?.app_root_key(account)?, key_shown());
    "app-core account-ua" "AppCore::account_ua" {account: KeyRef} => hexed("ua", &cx.app()?.account_ua(&account)?);
    "app-core destroy" "AppCore::destroy" {key: H<Arc<AppKey>>} => { cx.app()?.destroy(key.0)?; ok() };
    "app-core prepare-app-record" "AppCore::prepare_app_record" {account: KeyRef, path: AppPath, typed_json: String} @sign => {
        let p = cx.app()?.prepare_app_record(account.clone(), path, typed_json).await?;
        cx.confirm(json!({"sign": "an app record", "account": account, "review": review(&p.review), "digest": p.digest}))?;
        js(p.sign().await?)
    };
    "app-core kem-wrap" "AppCore::kem_wrap" {chain: String, recipient: String, kem_version: u64, key: H<Arc<AppKey>>, label: Vec<u8>, aad: Vec<u8>} => js(cx.app()?.kem_wrap(chain, recipient, kem_version, key.0, label, aad).await?);
    "app-core verify-app-record" "AppCore::verify_app_record" {chain: String, ua: String, path: AppPath, typed_json: String, sig: AppUaSig} => named("valid", cx.app()?.verify_app_record(chain, ua, path, typed_json, sig).await?);
    "app-core prepare-pqvault-record" "AppCore::prepare_pqvault_record" {account: KeyRef, path: AppPath, records: Option<String>, typed_json: String} @sign => {
        let p = cx.app()?.prepare_pqvault_record(account.clone(), path, records.clone(), typed_json).await?;
        cx.confirm(json!({"sign": "a PqVault record", "account": account, "records": records, "review": review(&p.review), "digest": p.digest}))?;
        js(p.sign().await?)
    };
    "app-core verify-pqvault-record" "AppCore::verify_pqvault_record" {chain: String, ua: String, path: AppPath, typed_json: String, sig: AppUaSig} => named("valid", cx.app()?.verify_pqvault_record(chain, ua, path, typed_json, sig).await?);
    "app-core verify-pqvault-record-versions" "AppCore::verify_pqvault_record_versions" {chain: String, ua: String, path: AppPath, typed_json: String, sig: AppUaSig} => named("versions", cx.app()?.verify_pqvault_record_versions(chain, ua, path, typed_json, sig).await?);
    "app-core verify-app-record-key" "AppCore::verify_app_record_key" {kind: u16, key_data: Vec<u8>, path: AppPath, purpose: Option<String>, typed_json: String, signature: Vec<u8>} => named("valid", cx.app()?.verify_app_record_key(kind, key_data, path, purpose, typed_json, signature)?);
    "app-core prepare-app-call" "AppCore::prepare_app_call" {chain: String, contract: String, entry: String, args: String, payer: KeyRef, signer: Option<KeyRef>} @sign => {
        let call = cx.app()?.prepare_app_call(chain, contract, entry, args, payer, signer).await?;
        cx.confirm(json!({"review": review(&call.review), "quote": call.quote}))?;
        { let tx = sdk(cx)?.wallet().submit_native_send(call.quote).await?; cx.sent_tx(tx).await }
    };
    "app-core prepare-app-call-measured" "AppCore::prepare_app_call_measured" {chain: String, contract: String, entry: String, args: String, payer: KeyRef, regular: u64, state: u64} @sign => {
        let call = cx.app()?.prepare_app_call_measured(chain, contract, entry, args, payer, regular, state).await?;
        cx.confirm(json!({"review": review(&call.review), "quote": call.quote}))?;
        { let tx = sdk(cx)?.wallet().submit_native_send(call.quote).await?; cx.sent_tx(tx).await }
    };
    "app-core quote-app-call" "AppCore::quote_app_call" {chain: String, contract: String, entry: String, args: String, payer: KeyRef, signer: KeyRef} => js(cx.app()?.quote_app_call(chain, contract, entry, args, payer, signer).await?);
    "app-core quote-app-class-calls" "AppCore::quote_app_class_calls" {chain: String, entry: String, args: Vec<String>, payer: KeyRef} => {
        // one line per `args`, in their order: its quote, or the code it was refused with
        let q = cx.app()?.quote_app_class_calls(chain, entry, args, payer).await?;
        js(q.into_iter().map(|q| q.map_or_else(|e| json!({"error": e.code()}), |q| json!({"quote": q}))).collect::<Vec<_>>())
    };
    "app-core app-class-call-measured" "AppCore::app_class_call_measured" {chain: String, entry: String, args: String} => named("measured", cx.app()?.app_class_call_measured(&chain, &entry, &args));
    "app-core review-app-call" "AppCore::review_app_call" {chain: String, contract: String, entry: String, args: String, payer: KeyRef} => js(cx.app()?.review_app_call(chain, contract, entry, args, payer).await?);
    "app-core relay-app-call" "AppCore::relay_app_call" {chain: String, kind: String, contract: String, entry: String, args: String} => js(cx.app()?.relay_app_call(chain, kind, contract, entry, args).await?);
    "app-core read-app-latest" "AppCore::read_app_latest" {chain: String, contract: String, entry: String, args: String} => named("result", raw_json(cx.app()?.read_app_latest(chain, contract, entry, args).await?));
    "app-core read-app-agreed-named" "AppCore::read_app_agreed_named" {chain: String, contract: String, entry: String, args: String} => named("result", raw_json(cx.app()?.read_app_agreed_named(chain, contract, entry, args).await?));
    "app-core named-endpoints" "AppCore::named_endpoints" {chain: String} => named("named", cx.app()?.named_endpoints(&chain)?);
    "app-core pqchat-tree-limits" "AppCore::pqchat_tree_limits" {chain: String} => {
        let l = cx.app()?.pqchat_tree_limits(&chain).await?;
        js(json!({"block": l.block, "txRegular": l.tx_regular}))
    };
    "app-core prepare-pqchat-tree-session" "AppCore::prepare_pqchat_tree_session" {account: KeyRef, record: Value} @sign => {
        let p = cx.app()?.prepare_pqchat_tree_session(account.clone(), record).await?;
        cx.confirm(json!({"sign": p.record, "account": account, "review": review(&p.review), "typed": p.typed}))?;
        js(p.sign().await?)
    };
    "app-core prepare-pqchat-tree-leave" "AppCore::prepare_pqchat_tree_leave" {account: KeyRef, session_id: String, tree_id: String, epoch_id: String, nonce: u64} @sign => {
        let p = cx.app()?.prepare_pqchat_tree_leave(account.clone(), scaas_sdk::pqchat_tree::PqTreeLeave { session_id, tree_id, epoch_id, nonce })?;
        cx.confirm(json!({"sign": "PqChatTreeLeave", "account": account, "record": p.record, "review": p.review, "digest": p.digest}))?;
        js(json!({"record": p.record, "sig": p.sign()?}))
    };
    "app-core prepare-pqchat-tree-remove" "AppCore::prepare_pqchat_tree_remove" {account: KeyRef, session_id: String, tree_id: String, epoch_id: String, next_epoch: u64, members: Vec<String>, nonce: u64} @sign => {
        let p = cx.app()?.prepare_pqchat_tree_remove(account.clone(), scaas_sdk::pqchat_tree::PqTreeRemove { session_id, tree_id, epoch_id, next_epoch, members, nonce })?;
        cx.confirm(json!({"sign": "PqChatTreeRemove", "account": account, "record": p.record, "review": p.review, "digest": p.digest}))?;
        js(json!({"record": p.record, "sig": p.sign()?}))
    };
    "app-core read-app" "AppCore::read_app" {chain: String, contract: String, entry: String, args: String} => named("result", raw_json(cx.app()?.read_app(chain, contract, entry, args).await?));
    "app-core read-app-plain" "AppCore::read_app_plain" {chain: String, contract: String, entry: String, args: String} => named("result", raw_json(cx.app()?.read_app_plain(chain, contract, entry, args).await?));
    "app-core read-app-agreed" "AppCore::read_app_agreed" {chain: String, contract: String, entry: String, args: String} => named("result", raw_json(cx.app()?.read_app_agreed(chain, contract, entry, args).await?));
    "app-core code-hash-app" "AppCore::code_hash_app" {chain: String, contract: String, agreed: bool} => named("codeHash", cx.app()?.code_hash_app(chain, contract, agreed).await?);
    "app-core chain-pair" "AppCore::chain_pair" {chain: String} => {
        let (id, uid) = cx.app()?.chain_pair(&chain)?;
        js(json!({"chainId": id.to_string(), "chainUid": uid}))
    };
    "app-core pqchat-epoch-key" "AppCore::pqchat_epoch_key" {seed: String} => handle(cx.app()?.pqchat_epoch_key(&seed)?, key_shown());
    "app-core pqchat-wrap" "AppCore::pqchat_wrap" {chain: String, k: H<Arc<AppKey>>, session_id: String, epoch_id: String, member: String, key_id: u64} => js(cx.app()?.pqchat_wrap(chain, k.0, session_id, epoch_id, member, key_id).await?);
    "app-core pqchat-unwrap" "AppCore::pqchat_unwrap" {account: KeyRef, session_id: String, epoch_id: String, wrap: PqWrap} => handle(cx.app()?.pqchat_unwrap(account, session_id, epoch_id, wrap)?, key_shown());
    "app-core pqchat-chain" "AppCore::pqchat_chain" {k: H<Arc<AppKey>>, session_id: String, epoch_id: String, sender: String, device: String} => handle(cx.app()?.pqchat_chain(k.0, session_id, epoch_id, sender, device)?, key_shown());
    "app-core pqchat-advance" "AppCore::pqchat_advance" {pos: H<Arc<AppKey>>, n: u64} => handle(cx.app()?.pqchat_advance(pos.0, n)?, key_shown());
    "app-core pqchat-hint" "AppCore::pqchat_hint" {k: H<Arc<AppKey>>} => hexed("hint", &cx.app()?.pqchat_hint(k.0)?);
    "app-core pqchat-open-info" "AppCore::pqchat_open_info" {k: H<Arc<AppKey>>, session_id: String, epoch_id: String, sealed: Vec<u8>} => {
        let p = cx.app()?.pqchat_open_info(k.0, session_id, epoch_id, sealed)?; p.with(|b| hexed("info", b))
    };
    "app-core pqchat-envelope-len" "pqchat_keys::pqchat_envelope_len" {kind: u16, padded: usize, parents: usize} => named("len", pqchat_envelope_len(kind, padded, parents));
    "app-core pqchat-open-envelope" "AppCore::pqchat_open_envelope" {k: H<Arc<AppKey>>, session_id: String, epoch_id: String, env: Vec<u8>} => js(cx.app()?.pqchat_open_envelope(k.0, session_id, epoch_id, env)?);
    "app-core pqchat-open-message" "AppCore::pqchat_open_message" {pos: H<Arc<AppKey>>, record: PqChatMessage} => {
        let p = cx.app()?.pqchat_open_message(pos.0, record)?; p.with(|b| hexed("content", b))
    };
    "app-core pqchat-seal-message" "AppCore::pqchat_seal_message" {account: KeyRef, k: H<Arc<AppKey>>, pos: H<Arc<AppKey>>, header: PqMessageHeader, content_json: String} @sign => {
        cx.confirm(json!({"sign": "a PqChat message", "account": account, "header": header}))?;
        js(cx.app()?.pqchat_seal_message(account, k.0, pos.0, header, content_json).await?)
    };
    "app-core pqchat-seal-file-message" "AppCore::pqchat_seal_file_message" {account: KeyRef, k: H<Arc<AppKey>>, pos: H<Arc<AppKey>>, header: PqMessageHeader, fields_json: String, file_key: H<Arc<AppKey>>} @sign => {
        cx.confirm(json!({"sign": "a PqChat file message", "account": account, "header": header, "file": fields_json}))?;
        js(cx.app()?.pqchat_seal_file_message(account, k.0, pos.0, header, fields_json, file_key.0).await?)
    };
    "app-core pqchat-open-file" "AppCore::pqchat_open_file" {content: Vec<u8>, object: Vec<u8>} => {
        // the file named by an opened content (`pqchat-open-message`'s), after the length and ctSha256 checks
        let c = Arc::new(SecretBytes::from_zeroizing(zeroize::Zeroizing::new(content)).map_err(SdkError::Ua)?);
        let p = cx.app()?.pqchat_open_file(c, object)?; p.with(|b| hexed("file", b))
    };
    "app-core pqchat-prepare-session" "AppCore::pqchat_prepare_session" {account: KeyRef, k: H<Arc<AppKey>>, r: PqSessionNew} @sign => {
        let p = cx.app()?.pqchat_prepare_session(account.clone(), k.0, r).await?;
        cx.confirm(json!({"sign": "a PqChat session", "account": account, "review": review(&p.review), "typed": p.typed}))?;
        js(p.sign().await?)
    };
    "app-core pqchat-prepare-epoch" "AppCore::pqchat_prepare_epoch" {account: KeyRef, k: H<Arc<AppKey>>, r: PqEpochNew} @sign => {
        let p = cx.app()?.pqchat_prepare_epoch(account.clone(), k.0, r).await?;
        cx.confirm(json!({"sign": "a PqChat epoch", "account": account, "review": review(&p.review), "typed": p.typed}))?;
        js(p.sign().await?)
    };
    "app-core verify-pqchat-record" "AppCore::verify_pqchat_record" {chain: String, ua: String, name: String, record_json: String, sig: AppUaSig} => named("valid", cx.app()?.verify_pqchat_record(chain, ua, name, record_json, sig).await?);
    "app-core verify-pqchat-record-versions" "AppCore::verify_pqchat_record_versions" {chain: String, ua: String, name: String, record_json: String, sig: AppUaSig} => named("versions", cx.app()?.verify_pqchat_record_versions(chain, ua, name, record_json, sig).await?);
    "app-core prepare-pqchat-card" "AppCore::prepare_pqchat_card" {account: KeyRef, kem_version: u64, matrix_id: String} @sign => {
        let p = cx.app()?.prepare_pqchat_card(account.clone(), kem_version, matrix_id).await?;
        cx.confirm(json!({"sign": "a PqChat contact card", "account": account, "review": review(&p.review), "typed": p.typed}))?;
        js(p.sign().await?)
    };
    "app-core verify-pqchat-card" "AppCore::verify_pqchat_card" {chain: String, ua: String, card: PqChatCard, sig: AppUaSig} => named("valid", cx.app()?.verify_pqchat_card(chain, ua, card, sig).await?);
    "app-core pqchat-decode-payload" "AppCore::pqchat_decode_payload" {payload: Vec<u8>} => js(cx.app()?.pqchat_decode_payload(payload)?);
    "app-core pqchat-wrap-hash" "AppCore::pqchat_wrap_hash" {wrap: PqWrap} => named("hash", cx.app()?.pqchat_wrap_hash(wrap)?);
    "app-core pqchat-message-id" "AppCore::pqchat_message_id" {r: PqChatMessage} => named("messageId", cx.app()?.pqchat_message_id(r)?);
    "app-core pqchat-entry-hash" "AppCore::pqchat_entry_hash" {r: PqTopicEntry} => named("contentHash", cx.app()?.pqchat_entry_hash(r)?);
    "app-core pqchat-edit-hash" "AppCore::pqchat_edit_hash" {r: PqTopicEdit} => named("contentHash", cx.app()?.pqchat_edit_hash(r)?);
    "app-core pqchat-session-id" "AppCore::pqchat_session_id" {creator: String, nonce: u64} => named("sessionId", cx.app()?.pqchat_session_id(creator, nonce)?);
    "app-core pqchat-epoch-id" "AppCore::pqchat_epoch_id" {session_id: String, author: String, nonce: u64} => named("epochId", cx.app()?.pqchat_epoch_id(session_id, author, nonce)?);
    "app-core prepare-pqchat-session" "AppCore::prepare_pqchat_session" {account: KeyRef, r: PqChatSession} @sign => {
        let p = cx.app()?.prepare_pqchat_session(account.clone(), r).await?;
        cx.confirm(json!({"sign": p.record, "account": account, "review": review(&p.review), "typed": p.typed}))?;
        js(p.sign().await?)
    };
    "app-core prepare-pqchat-epoch" "AppCore::prepare_pqchat_epoch" {account: KeyRef, r: PqChatEpoch} @sign => {
        let p = cx.app()?.prepare_pqchat_epoch(account.clone(), r).await?;
        cx.confirm(json!({"sign": p.record, "account": account, "review": review(&p.review), "typed": p.typed}))?;
        js(p.sign().await?)
    };
    "app-core prepare-pqchat-leave" "AppCore::prepare_pqchat_leave" {account: KeyRef, r: PqChatLeave} @sign => {
        let p = cx.app()?.prepare_pqchat_leave(account.clone(), r).await?;
        cx.confirm(json!({"sign": p.record, "account": account, "review": review(&p.review), "typed": p.typed}))?;
        js(p.sign().await?)
    };
    "app-core prepare-pqchat-remove" "AppCore::prepare_pqchat_remove" {account: KeyRef, r: PqChatRemove} @sign => {
        let p = cx.app()?.prepare_pqchat_remove(account.clone(), r).await?;
        cx.confirm(json!({"sign": p.record, "account": account, "review": review(&p.review), "typed": p.typed}))?;
        js(p.sign().await?)
    };
    "app-core prepare-pqchat-message" "AppCore::prepare_pqchat_message" {account: KeyRef, r: PqChatMessage} @sign => {
        let p = cx.app()?.prepare_pqchat_message(account.clone(), r).await?;
        cx.confirm(json!({"sign": p.record, "account": account, "review": review(&p.review), "typed": p.typed}))?;
        js(p.sign().await?)
    };
    "app-core prepare-pqchat-topic" "AppCore::prepare_pqchat_topic" {account: KeyRef, r: PqTopic} @sign => {
        let p = cx.app()?.prepare_pqchat_topic(account.clone(), r).await?;
        cx.confirm(json!({"sign": p.record, "account": account, "review": review(&p.review), "typed": p.typed}))?;
        js(p.sign().await?)
    };
    "app-core prepare-pqchat-topic-update" "AppCore::prepare_pqchat_topic_update" {account: KeyRef, r: PqTopicUpdate} @sign => {
        let p = cx.app()?.prepare_pqchat_topic_update(account.clone(), r).await?;
        cx.confirm(json!({"sign": p.record, "account": account, "review": review(&p.review), "typed": p.typed}))?;
        js(p.sign().await?)
    };
    "app-core prepare-pqchat-topic-writer" "AppCore::prepare_pqchat_topic_writer" {account: KeyRef, r: PqTopicWriter} @sign => {
        let p = cx.app()?.prepare_pqchat_topic_writer(account.clone(), r).await?;
        cx.confirm(json!({"sign": p.record, "account": account, "review": review(&p.review), "typed": p.typed}))?;
        js(p.sign().await?)
    };
    "app-core prepare-pqchat-topic-entry" "AppCore::prepare_pqchat_topic_entry" {account: KeyRef, r: PqTopicEntry} @sign => {
        let p = cx.app()?.prepare_pqchat_topic_entry(account.clone(), r).await?;
        cx.confirm(json!({"sign": p.record, "account": account, "review": review(&p.review), "typed": p.typed}))?;
        js(p.sign().await?)
    };
    "app-core prepare-pqchat-topic-edit" "AppCore::prepare_pqchat_topic_edit" {account: KeyRef, r: PqTopicEdit} @sign => {
        let p = cx.app()?.prepare_pqchat_topic_edit(account.clone(), r).await?;
        cx.confirm(json!({"sign": p.record, "account": account, "review": review(&p.review), "typed": p.typed}))?;
        js(p.sign().await?)
    };
    "app-core prepare-pqchat-topic-vote" "AppCore::prepare_pqchat_topic_vote" {account: KeyRef, r: PqTopicVote} @sign => {
        let p = cx.app()?.prepare_pqchat_topic_vote(account.clone(), r).await?;
        cx.confirm(json!({"sign": p.record, "account": account, "review": review(&p.review), "typed": p.typed}))?;
        js(p.sign().await?)
    };

    // ---- profile (CLI-UPR-0016; plan W6; spec §13): one command per `UserProfiles` / `UserProfile` call. The commands of
    // [`NO_PROFILE`] open none; every other command runs inside the profile the options open (`--profile`, `--profile-name-fd`,
    // `--profile-hidden`, else "default"), whose passphrase (`--profile-passphrase-fd`) is read once and serves each call here
    // that takes it
    "profile list" "UserProfiles::list" {} => {
        let l: Vec<Value> = cx.profiles.list().await?.iter().map(|i| json!({"name": i.name, "protected": i.protected})).collect();
        named("profiles", l)
    };
    "profile create" "UserProfiles::create" {name: String} => info(&cx.profiles.create(name).await?);
    "profile create-hidden" "UserProfiles::create_hidden" {kdf: Option<Kdf>} ["profile-name", "new-profile-passphrase"] => {
        let (n, p) = (cx.secret("profile-name")?, cx.secret("new-profile-passphrase")?);
        cx.profiles.create_hidden(n, p, kdf_of(kdf)).await?.lock().await;
        named("created", "hidden")
    };
    "profile hidden-matches" "UserProfiles::hidden_matches" {} ["profile-name", "profile-passphrase"] => {
        // the passphrase given for this search, never the open profile's (review E-6)
        let (n, p) = (cx.read_secret("profile-name")?, cx.read_secret("profile-passphrase")?);
        let m: Vec<Value> = cx.profiles.hidden_matches(n, p).await?.iter().map(|m| json!({"index": m.index, "created_ms": m.created_ms})).collect();
        named("matches", m)
    };
    "profile delete-locked" "UserProfiles::delete_locked" {unreadable: bool} ["confirm-name"] => {
        // the user's word that the profile's data cannot be opened and is lost
        if !unreadable {
            return Err(SdkError::ConfirmationMissing.into());
        }
        let id = crate::visible(cx).await?.id;
        let name = cx.secret("confirm-name")?;
        cx.profiles.delete_locked(id, ConfirmDeleteProfile { name }, ConfirmDeleteUnreadable {}).await?;
        ok()
    };
    // review E-9: the user's word before either (`--yes` in a script)
    "profile rebuild-index" "UserProfiles::rebuild_index" {} @sign => {
        cx.confirm(json!({"rebuild_index": "the profile index written again from the profile directories"}))?;
        cx.profiles.rebuild_index(ConfirmRebuildIndex {}).await?; ok()
    };
    "profile purge-tombstones" "UserProfiles::purge_tombstones" {} @sign => {
        cx.confirm(json!({"purge_tombstones": "every deleted user profile's marker removed: a kept copy of its directory opens again"}))?;
        cx.profiles.purge_tombstones(ConfirmPurgeTombstones {}).await?; ok()
    };
    "profile import-preview" "UserProfiles::import_preview" {path: String} ["export-passphrase"] => {
        let x = cx.secret("export-passphrase")?;
        let r = cx.profiles.import_preview(ImportSource::Path(path), x).await?;
        let shown = json!({"name": (!r.hidden()).then(|| r.name().to_string()), "hidden": r.hidden(), "seeds": r.seeds(),
            "accounts": r.accounts(), "settings": items(&r)});
        handle(r, shown)
    };
    "profile import" "UserProfiles::import" {review: H<Arc<ImportReview>>, confirm: Option<Vec<u32>>, kdf: Option<Kdf>, name: Option<String>} ["new-profile-passphrase", "new-name"] => {
        // review E-5: a hidden profile's name is a secret: by `--new-name-fd`, never `--name`
        let name = match (review.0.hidden(), name) {
            (true, Some(_)) => return Err(Fail::cli("Argument", "a hidden profile's name: --new-name-fd, not --name")),
            (_, None) if cx.has_fd("new-name") => Some(cx.secret("new-name")?.with(|b| std::str::from_utf8(b).map(str::to_string))
                .map_err(|_| Fail::cli("Argument", "--new-name-fd: not UTF-8"))?),
            (_, n) => n,
        };
        let p = cx.secret("new-profile-passphrase")?;
        let choices = ImportChoices { confirm: confirm.unwrap_or_default(), kdf: kdf_of(kdf) };
        info(&cx.profiles.import(review.0, choices, p, name).await?)
    };
    "import-review name" "ImportReview::name" {review: H<Arc<ImportReview>>} => named("name", (!review.0.hidden()).then(|| review.0.name().to_string()));
    "import-review hidden" "ImportReview::hidden" {review: H<Arc<ImportReview>>} => named("hidden", review.0.hidden());
    "import-review warnings" "ImportReview::warnings" {review: H<Arc<ImportReview>>} => named("warnings", review.0.warnings());
    "import-review settings" "ImportReview::settings" {review: H<Arc<ImportReview>>} => named("settings", items(&review.0));
    "import-review seeds" "ImportReview::seeds" {review: H<Arc<ImportReview>>} => named("seeds", review.0.seeds());
    "import-review accounts" "ImportReview::accounts" {review: H<Arc<ImportReview>>} => named("accounts", review.0.accounts());
    "profile migrated-seeds" "UserProfile::migrated_seeds" {} => {
        named("migrated", prof(cx)?.migrated_seeds().await?.map(|m| json!({"seeds": m.seeds, "labels": m.labels})))
    };
    "profile set-passphrase" "UserProfile::set_passphrase" {kdf: Option<Kdf>, keep_settings: Option<bool>, migrated: Option<u32>} ["new-profile-passphrase"] => {
        let p = cx.secret("new-profile-passphrase")?;
        let up = prof(cx)?;
        // the settings shown by `profile settings` sealed with it, or dropped (spec §7.1); a migrated "default" keeps its
        // migrated overlay unless told (review E-3), and a drop of stored settings is said on stderr
        let stored = up.settings().await;
        let (keep, dropped) = match keep_settings.unwrap_or(migrated.is_some()) {
            true => (Some(stored?.json().map_err(SdkError::from)?.to_vec()), false),
            false => (None, stored.map_or(true, |s| s.rev > 0)),
        };
        up.set_passphrase(p.clone(), kdf_of(kdf), keep, migrated.map(|seeds| ConfirmMigratedSeeds { seeds })).await?;
        if dropped {
            eprintln!("profile: its stored settings were dropped (`--keep-settings true` keeps them)");
        }
        // the session's remembered passphrase is the new one (review E-6)
        cx.profile_pass = Some(p);
        ok()
    };
    "profile change-passphrase" "UserProfile::change_passphrase" {kdf: Option<Kdf>} ["profile-passphrase", "new-profile-passphrase"] => {
        let (old, new) = (cx.secret("profile-passphrase")?, cx.secret("new-profile-passphrase")?);
        prof(cx)?.change_passphrase(old, new.clone(), kdf_of(kdf)).await?;
        cx.profile_pass = Some(new);
        ok()
    };
    "profile hide" "UserProfile::hide" {} ["profile-passphrase"] => {
        let p = cx.secret("profile-passphrase")?; prof(cx)?.hide(p).await?; cx.g.profile_hidden = true; ok()
    };
    "profile show" "UserProfile::show" {} => { prof(cx)?.show().await?; cx.g.profile_hidden = false; ok() };
    "profile rename" "UserProfile::rename" {} ["new-name", "profile-passphrase"] => {
        let n = cx.secret("new-name")?;
        // a hidden profile's duplicate search needs its passphrase; a visible one's rename none
        let p = match cx.g.profile_hidden { true => Some(cx.secret("profile-passphrase")?), false => None };
        prof(cx)?.rename(n, p).await?;
        ok()
    };
    "profile enable-platform-unlock" "UserProfile::enable_platform_unlock" {policy: scaas_sdk::platform::KeyPolicy} ["profile-passphrase"] => {
        let p = cx.secret("profile-passphrase")?; prof(cx)?.enable_platform_unlock(p, policy).await?; ok()
    };
    "profile disable-platform-unlock" "UserProfile::disable_platform_unlock" {} => { prof(cx)?.disable_platform_unlock().await?; ok() };
    "profile delete-preview" "UserProfile::delete_preview" {} => { let d = prof(cx)?.delete_preview().await?; js(json!({"seeds": d.seeds, "unbacked": d.unbacked})) };
    "profile delete" "UserProfile::delete" {unbacked: bool} ["confirm-name"] => {
        let name = cx.secret("confirm-name")?;
        // given up only once deleted (review E-7): a refused delete leaves it open, locked at the command's end
        prof(cx)?.delete(ConfirmDeleteProfile { name }, unbacked.then_some(ConfirmDeleteUnbacked {})).await?;
        cx.profile = None;
        ok()
    };
    "profile settings" "UserProfile::settings" {} => js(prof(cx)?.settings().await?);
    "profile set-settings" "UserProfile::set_settings" {file: String} ["profile-passphrase"] => {
        // the file replaces the withdrawn `--overlay` (spec §13); a change that could weaken the profile takes the passphrase
        // its open read (spec §7.7)
        let text = crate::config::read_bounded(&file)?;
        // review E-12: the file's own mistake named (serde's message), before the SDK's checks
        serde_json::from_str::<ProfileSettings>(&text).map_err(|e| Fail::cli("Argument", format!("settings: {e}")))?;
        let s = ProfileSettings::parse(text.as_bytes()).map_err(SdkError::from)?;
        let p = cx.profile_pass.clone();
        prof(cx)?.set_settings(s, p).await?;
        ok()
    };
    "profile export" "UserProfile::export" {path: String, kdf: Option<Kdf>} ["confirm-name", "profile-passphrase", "export-passphrase"] => {
        let name = cx.secret("confirm-name")?;
        let (p, x) = (cx.secret("profile-passphrase")?, cx.secret("export-passphrase")?);
        prof(cx)?.export(ConfirmExportProfile { name }, p, x, kdf_of(kdf), ExportTarget::Path(path)).await?;
        ok()
    };
    "profile accept-rollback" "UserProfile::accept_rollback" {part: String, name: String} => {
        prof(cx)?.accept_rollback(part_by(&part)?, name).await?; ok()
    };
}

/// The commands that open no profile (spec §13: so they never meet `ProfileInUse` for the profile another instance holds).
pub const NO_PROFILE: &[&str] = &[
    "profile list",
    "profile create",
    "profile create-hidden",
    "profile hidden-matches",
    "profile delete-locked",
    "profile rebuild-index",
    "profile purge-tombstones",
    "profile import-preview",
    "profile import",
    "import-review name",
    "import-review hidden",
    "import-review warnings",
    "import-review settings",
    "import-review seeds",
    "import-review accounts",
];

/// A JSON text the SDK returned (a node's or a contract's answer), as JSON; text that is not JSON stays a string.
fn raw_json(s: String) -> Value {
    serde_json::from_str(&s).unwrap_or(Value::String(s))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A note's amounts and a payment's detail are printed under the SDK's words, an absent one as absent, none as a number.
    #[test]
    fn what_is_not_known_is_printed_as_no_number() {
        let note = |a: Value, l: Value, s: &str| {
            json!({"root": 1, "position": 1, "label": "0x01", "depositor": null, "value": a,
            "live_value": l, "state": s, "exit": null, "kem_version": 1})
        };
        let paid = |detail: Value| json!({"root": 1, "nf": "0x02", "total": {"Value": {"amount": "9"}}, "fee": "0", "detail": detail});
        let memo = json!({"Unverified": {"amount": "5"}});
        let detail = json!({"nf": "0x02", "payee": "0x03", "tax_account": "0x04", "fee_payee": null, "tax_class": 1, "pay_id": "0x05",
            "net": memo, "tax": memo, "hidden_fee": memo, "payee_reference": "NoEnvelope", "tax_reference": "NoEnvelope",
            "second_auditor": null});
        let v = json!({"block": 1, "paused_until": null, "credits": [], "taxed": [], "asp_refused": [1],
            "notes": [note(json!("Unknown"), json!("Unknown"), "Waiting"), note(json!("AboveBound"), memo.clone(), "SpendableOlderRoot")],
            "paid": [paid(Value::Null), paid(detail.clone())]});
        let notes: ZetherAnonNotes = serde_json::from_value(v.clone()).unwrap();
        let files = AspFiles {
            handed: vec!["a".into(), "b".into()],
            refused: vec![json!({"file": "c", "code": "FileTooLarge"})],
        };
        let mut shown = files.shown(&notes);
        let o = shown.as_object_mut().unwrap();
        let refused =
            json!([{"file": "c", "code": "FileTooLarge"}, {"file": "b", "code": "AspListRefused"}]);
        assert_eq!(o.remove("asp_files_refused"), Some(refused));
        assert!(o.remove("older_root").is_some());
        assert_eq!(shown, v, "all else as the SDK gives it");
    }
}
