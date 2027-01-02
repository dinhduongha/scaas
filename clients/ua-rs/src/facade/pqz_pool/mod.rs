// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ anonymity pool facade (feature `pqz`; plan 2026-12-09-pqz-anonymity-l3, spec 2026-11-30-pqz-anonymity-ua-rs):
//! `ua-rs` holds the keys and gives the ABI; the pool hash, the statements and the proofs stay in `pqz-core`
//! (`pqz_ffi::pool`). Task 1: the seed derivations and the key chain ([`derive`], PQP-0090); Task 2: the three key tiers
//! as handles in the key worker ([`keys`], PQP-0126); Task 3: the view keys' export and import ([`viewkey`], PQP-0126); Task 5: the wire forms of the payment request, its
//! bundle and the resend ([`wire`], PQP-0115); Task 6: the issuance check and the payer's checks ([`request`], PQP-0090,
//! PQP-0092); Task 7: the published-request check ([`request`], PQP-0115); Task 8: the delivery's seal and open and the
//! creator memo ([`delivery`], PQP-0081); Task 10: the public tree calls ([`tree`], PQP-0115); Task 11: the three signed
//! structs and their checked calls ([`typed`], PQP-0112, PQP-0114); Task 9: a group's custody attestation ([`custody`],
//! PQP-0090, PQP-0112); Task 12: the salt rule and the hidden payout's randomness ([`prove`], PQP-0112, PQP-0064); Task 13:
//! the deposits ([`deposit`], PQP-0020, PQP-0021, PQP-0024); Task 14: the withdraws ([`withdraw`], PQP-0026 to PQP-0028) and
//! a kept entry's open ([`kept`], PQP-0112); Task 15: the ragequit and the link ([`exit`], PQP-0030, PQP-0036); Task 16:
//! `poolScan`, the kept entries' seal and recheck, the SDK's own records ([`read`], PQP-0112); Task 17: `poolRecover` ([`recover`], PQP-0112, PQP-0091); Task 18: `poolImport` ([`read`], PQP-0092), and its other side, the payer's `poolResend` ([`resend`], PQP-0039);
//! Task 15b, its reads: the payee's sink check on a token with openings ([`sink`], PQP-0020);
//! Task 19: `poolLinkRead` ([`link`], PQP-0036, PQP-0112) and the pool verifier with its self-test ([`verify`], PQP-0051);
//! Task 20: step 1's relayed envelope and the exclusion ([`relayed`], PQP-0114); Task 21: the verifier request and the verdict's
//! assembly ([`verdict`], PQP-0113, PQP-0099); Task 22: the command door over all of them ([`cmd`], PQP-0115).
//! PQZ ≠ Zether. UNAUDITED.

mod cmd;
mod custody;
mod delivery;
mod deposit;
mod derive;
mod exit;
mod kept;
mod keys;
mod link;
mod prove;
mod read;
mod recover;
mod relayed;
mod request;
mod resend;
mod second_proven;
mod sink;
mod slot;
mod tax;
mod tax_read;
pub mod tree;
mod typed;
mod verdict;
mod verify;
mod viewkey;
mod wire;
mod withdraw;

pub use cmd::{
    pqz_pool_call, pqz_pool_commands_json, pqz_pool_link_statement, pqz_pool_token_link_read,
    pqz_pool_token_link_statement, pqz_pool_view_import, pqz_pool_view_import_within,
    PqzPoolCommand, PqzPoolHandles, PQZ_POOL_COMMANDS,
};
#[cfg(feature = "vectors")]
pub use cmd::{vectors_pqz_pool_call, vectors_pqz_pool_dispatched};
#[cfg(feature = "vectors")]
pub use custody::vectors_pqz_pool_fold_memo_hash;
pub use custody::{
    custody_check, custody_deposit_typed_data, custody_typed_data, PqzPoolCustodyAsked,
    PqzPoolCustodyRecord, PqzPoolCustodyShown, PqzPoolCustodyVerdict, PqzPoolCustodyVerified,
    PqzPoolDepositRecord, PqzPoolVerifiedRecord,
};
#[cfg(feature = "vectors")]
pub use delivery::{vectors_pqz_pool_kem_uses, PqzPoolNote};
pub use delivery::{
    PqzPoolDelivery, PqzPoolDeliveryAt, PqzPoolOpened, POOL_CREATOR_MEMO, POOL_KEM_CT,
    POOL_NO_DEPOSIT, POOL_SEALED_NOTE,
};
pub use deposit::{
    cosign_hidden_deposit, cosign_public_deposit, deposit_lines, hidden_deposit_amount,
    PqzPoolAmount, PqzPoolCompleteArgs, PqzPoolDepositComplete, PqzPoolHiddenDeposit, PqzPoolLine,
    PqzPoolModes, PqzPoolPublicArgs, PqzPoolPublicDepositBuilt, PqzPoolStep1Args,
    PqzPoolStep1Shown, PqzPoolStep1Terms,
};
#[cfg(feature = "vectors")]
pub use deposit::{vectors_pqz_pool_note_in, vectors_pqz_pool_sink_key};
#[cfg(feature = "vectors")]
pub use derive::vectors::{
    vectors_pqz_pool_at, vectors_pqz_pool_branch, vectors_pqz_pool_chain,
    vectors_pqz_pool_commitments, vectors_pqz_pool_derivations, vectors_pqz_pool_derive,
    vectors_pqz_pool_raw, vectors_pqz_pool_seed, vectors_pqz_pool_w_blocks, Out,
};
pub use derive::{Branch, Elem, Line, MemoId, Spent, StepBKeys};
pub use exit::{
    check_ragequit_handoff, sign_ragequit_handoff, PqzPoolHandoffArgs, PqzPoolLinkArgs,
    PqzPoolLinkBuilt, PqzPoolLinkFor, PqzPoolLinkRecord, PqzPoolRagequitArgs, PqzPoolRagequitTo,
};
#[cfg(feature = "vectors")]
pub use exit::{
    vectors_pqz_pool_link_hash, vectors_pqz_pool_link_statement,
    vectors_pqz_pool_ragequit_statement,
};
#[cfg(feature = "vectors")]
pub use kept::PqzPoolEntry;
pub use kept::{
    POOL_ENTRY_HEAD, POOL_ENTRY_HEAD_UNKNOWN, POOL_ENTRY_IMPORTED, POOL_ENTRY_LEN,
    POOL_ENTRY_REOPENABLE,
};
pub(crate) use keys::spend;
#[cfg(feature = "vectors")]
pub use keys::vectors_pqz_pool_proves;
pub use keys::{PqzPoolFull, PqzPoolIncoming, PqzPoolSpend};
pub use link::{PqzPoolLinkAuditor, PqzPoolLinkWords};
#[cfg(all(feature = "vectors", not(feature = "pqz-set-n2816-kmax65536")))]
pub use prove::vectors::vectors_pqz_pool_prove;
pub use prove::PqzPoolPayoutKeys;
#[cfg(feature = "vectors")]
pub use prove::{
    vectors::PqzPoolPayoutOp,
    vectors::{vectors_pqz_pool_proved, vectors_pqz_pool_rng, PqzPoolRng},
    vectors_pqz_pool_payouts, Payout as PqzPoolPayoutBuilt,
};
pub use read::{
    PqzPoolDeliveryWords, PqzPoolDepositWords, PqzPoolIdentity, PqzPoolKept, PqzPoolPages,
    PqzPoolRecordScope, PqzPoolScanNote, PqzPoolScanned, POOL_INDEX_RECORD, POOL_RECORD_MAX,
    POOL_SCAN_MAX,
};
pub use recover::{
    PqzPoolCarry, PqzPoolLineEnd, PqzPoolLineNote, PqzPoolOwnDeposit, PqzPoolPaidWords,
    PqzPoolRecoverRead, PqzPoolRecovered, PqzPoolRecoveredLine, PqzPoolSpendWords,
    PqzPoolSpentNote, PqzPoolWaits, POOL_RECOVER_BLOBS_MAX,
};
pub use relayed::{check_exclude, sign_envelope, sign_exclude, PqzPoolStep1Ref};
#[cfg(feature = "vectors")]
pub use request::vectors_pqz_pool_published_pieces;
pub use request::{
    pqz_key_hash, published_kem_pieces_max, PqzPoolIssueRead, PqzPoolKeyRecord, PqzPoolPayout,
    PqzPoolPublishRead, PqzPoolPublishedStep, PqzPoolToken, PublishedCarry,
};
pub use resend::PqzPoolPaid;
pub use second_proven::{SecondPayout, SecondPoolProof, SecondPoolProven};
pub use sink::{PqzPoolLineWords, PqzPoolSinkWords};
#[cfg(feature = "vectors")]
pub use slot::{vectors_pqz_pool_pause_at, PqzPoolUse};
pub(crate) use slot::{Held, Leased};
pub use tax::{
    PqzPoolTaxBuilt, PqzPoolTaxConfirmed, PqzPoolTaxDeposits, PqzPoolTaxFeasible, PqzPoolTaxLanded,
    PqzPoolTaxLink, PqzPoolTaxPay, PqzPoolTaxPrepared, PqzPoolTaxReaders, PqzPoolTaxShown,
    PqzPoolTaxWarning,
};
pub use tax_read::{PqzPoolTaxAt, PqzPoolTaxKey, PqzPoolTaxPaid, PqzPoolTaxSecondAt};
pub use typed::{sign_asp_root, sign_ragequit, PqzPoolDomain, PqzPoolSignature, PqzPoolSigner};
#[cfg(feature = "vectors")]
pub use verdict::vectors_pqz_request_fields;
pub use verdict::{
    assemble_verdict, pqz_direct_calldata, pqz_request_abi, pqz_request_entries, pqz_request_id,
    pqz_request_op, pqz_request_row_abi, pqz_statement_calldata, pqz_verdict_op,
    sign_verify_request, verify_request_typed_data, PqzPoolOwnNote, PqzPoolPayoutWords,
    PqzPoolRecordWords, PqzPoolSecondPayoutWords, PqzPoolVerifiedProof, PqzPoolVerifier,
    PqzPoolVerifyClass, PqzPoolVerifyOf, PqzPoolVerifyShown,
};
#[cfg(feature = "vectors")]
pub use verify::{vectors_pqz_pool_verifier, PqzPoolVerifierFault};
#[cfg(feature = "vectors")]
pub use viewkey::{vectors_pqz_pool_view_parses, vectors_pqz_pool_views};
pub(crate) use viewkey::{view_import, Parsed};
pub use viewkey::{
    Dedication, PqzPoolKemRead, PqzPoolKemRecord, PqzPoolViewExport, PqzPoolViewHandle,
    PqzPoolViewImported, PqzPoolViewTerms, ViewKeyAsk, POOL_VIEW_DEDICATIONS_MAX,
    POOL_VIEW_KEY_MAX, POOL_VIEW_KNOWN_VERSIONS_MAX,
};
#[cfg(feature = "vectors")]
pub use wire::vectors_pqz_pool_wire_decodes;
pub use wire::{PqzPoolBundle, PqzPoolRequest, PqzPoolRequestOrigin, PqzPoolResend};
pub(crate) use withdraw::opening_fields;
pub use withdraw::{
    pass_lines, PqzPoolNoteSpent, PqzPoolOpening, PqzPoolOutput, PqzPoolPass, PqzPoolPassLine,
    PqzPoolPassShown, PqzPoolPayTo, PqzPoolReaderKey, PqzPoolRules, PqzPoolSecondAuditor,
    PqzPoolSender, PqzPoolSpendArgs, PqzPoolStepARecord, PqzPoolStepASecond, PqzPoolStepBArgs,
    PqzPoolStepBTo, PqzPoolWithdrawBuilt,
};
#[cfg(feature = "vectors")]
pub use withdraw::{
    vectors_pqz_pool_spend_statement, vectors_pqz_pool_step_b_statement, PqzPoolDrawn,
    PqzPoolDrawnCt, PqzPoolDrawnPay,
};
