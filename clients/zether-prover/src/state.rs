//! Zether on raw storage words (ARCH-POS-0013 "never a decryption oracle", owner 2026-11-06; ua-rs-sign T14b, spec
//! no-decryption-oracle §4.3, §4.7). Every command here that uses the key takes a named location and the **raw** storage
//! words a reading layer read at one block, never a ciphertext, an entry, a memo or a parsed state field: [`prepare`] checks the
//! location (`family`, `psid`, the reader's own `ua`), parses the words by the pinned layout ([`LAYOUT`], `ua-mtx-merge`
//! T19c `scaas.zether`), checks them (public data only), binds the selected leg and the role to the reader's key, and
//! rebuilds `acc`, `pending` and the entry record `R` exactly as `ZetherLib` stores them; only then does [`run`] use the
//! key. A refusal of [`prepare`] comes before any key use. Whether the words are real chain state of a catalogued token is
//! the reading layer's duty (R1–R7), not this crate's (spec §4.12): consistent fabricated words are rebuilt like real ones.
//!
//! The words, at one block (`R` the namespace root, `acct = keccak256(ua ‖ R + 8)`, a `bytes` at slot `S` long-form: the
//! length word `2·len + 1` at `S`, its data at `keccak256(S) + i`):
//! - `account`: the six slots of `acct[ua]` in slot order (`accC`, `accD`, `pendC`, `pendD` length words; the counters
//!   `accSeq ‖ pendingSeq ‖ lastRolledPendingSeq ‖ sendCounter`; `modeNonce ‖ mode`); `accountData`: `[{slot, word}]`, the
//!   data slots of every non-empty point among the four, in that order;
//! - an entry (`entryRef` recomputed from `fromUA` + `sendCounter`, as `ZetherLib.entryRefOf`): `entryWords` `[{slot, word}]`,
//!   the length slot of `entries[entryRef]` then its data slots; `entryPtr` the word of `entryPtrs[entryRef]`; when that is
//!   non-zero (commit-reveal), `blob` `{address, code}` (`eth_getCode` of the pointer: `0x00 ‖ R`) and `memoWords` (the
//!   length slot of `memos[entryRef]`, then its data slots);
//! - the token: `psid` (slot 6), `modes` (slot 0: `verifier(160) ‖ disclosureMode(8) ‖ auditorMode(8) ‖ auditorEpoch(32) ‖
//!   auditorList(8)`, the last one the token's creation with bit 32), and for an entry's auditor (CTR-ZTH-0095, ABS-0008) the
//!   entry's two words, `entryAuditorMeta` (`entryAuditorMeta[entryRef]`, slot 17: `epoch(32) ‖ auditorCheck(8) ‖ shared(8)`)
//!   and `entryAuditorUA` (`entryAuditorUA[entryRef]`, slot 24), each required, zero when absent on chain; and
//!   `auditorKeyWords`, the words of that auditor's key: a listed auditor's `listedAuditors[UA].key` (slot 20), else the
//!   shared one's at the length slot 5 (the current key, an entry of the current epoch) or of `auditorKeys[epoch]`
//!   (slot 16, an earlier epoch); the length slot, then its data slots.
//!
//! - a hidden withdraw's credit (zether-pool, `scaas.zether.pool`, ZAP-0013 / ZAP-0065; [`POOL_LAYOUT`]): `nf`, and
//!   `creditWords` `[{slot, word}]`: the word of `poolCredits[nf]` (`pointer ‖ keyEpoch`), then the `record` `bytes` at the
//!   next slot (its length slot, then its data slots); when the pointer is non-zero (commit-reveal) `record` is empty and
//!   `blob` `{address, code}` is the pointer's code (`0x00 ‖ R_w`). `R_w = Y_rcpt ‖ C_w ‖ D_w ‖ C_wa ‖ D_wa`.
//!
//! - an auditor's read of a spend (zether-pool `zetherPoolLinkRead`, ZAP-0074; ZAP-0013, ZAP-0040, ZAP-0065; L3 Task 23):
//!   `index` the spend's position in `poolSpends`, `spendWords` the one word of `spends[index]` (its nullifier `nf`),
//!   `linkWords` the one word of `auditorLinks[nf]` (`pointer ‖ keyEpoch`, all zero when none) and, when its pointer is
//!   non-zero, `linkBlob` `{address, code}` (`0x00 ‖ C_a ‖ D_a ‖ C_cp`); the credit's words as above (all zero when none);
//!   `modes` and `auditorKeyWords` the key of the present records' epoch (as an entry's auditor). Each record's presence
//!   is read first (an all-zero link; a credit whose copy is `(O, O)`); every present one's `keyEpoch` must name this
//!   reader's key, before any key use.
//!
//! - an auditor's read of a hidden deposit (zether-pool `zetherPoolDepositRead`, ZAP-0074; ZAP-0010, ZAP-0015, ZAP-0024):
//!   `index` its position in `poolDeposits`, `labelWords` the one word of `depositLabels[index]`, `depositWords` the three
//!   words of `deposits[label]` in slot order, then the entry `R` at the record's reference with its auditor words as
//!   above. The label and the reference are recomputed from the record's `depositor` and `sendCounter`, and `R` pays
//!   exactly one leg to the pool's sink key; the copy is that leg's.
//!
//! - a transfer's record (PFS-0002, ZTX-0023; [`TAX_LAYOUT`]): `taxWords` the three words of `entryRecords[entryRef]` in slot
//!   order: the sender and its counter for every transfer that credits an account, the class, the flags, the envelopes' pointer
//!   and `payId` for a taxed payment alone (`envelopeBlob` `{address, code}` when it has an envelope), beside the entry `R`.
//!   The sender's taxed payment (`taxedSent`, read by [`taxed_sent`]) is named by its `sendCounter`, as `recoverTransfer`.
//! - a receiver's credit (`receivedCredit`, PFS-0001, PFS-0007, PFS-0008; [`Prepared::credited`], [`credit_amount`],
//!   [`taxed_credit`]), named by its own `pendingSeq`: `indexWords` is the one word of `creditRefs[ua][pendingSeq]`.
//!   0: a shield, and `shieldWords` the two words of `shieldRecords[ua][pendingSeq]`, public. Else `taxWords` and
//!   `nullifierWords`, the records the token (`entryRecords`) and the pool (`nullifiers`, one word) hold under that word, are both
//!   given, zero where there is none: the one that exists says what the word is, and both or neither is reported and never
//!   guessed. A transfer has its entry's words as above; a spend has `spend`, the words its kind leads to: none for a public
//!   amount, a ragequit's `labelWords` and `depositWords` at its recorded deposit index, a hidden amount's as `poolCredit`, a
//!   taxed payment's as `poolTaxed`.
//! - an auditor's read of an entry (`auditorRead`; ABS-0016, ZTX-0032), ordinary or taxed: the entry with its two auditor words
//!   and the key they name as above, and `taxWords` as above: three zeros for a hidden pool deposit alone, whose one leg pays
//!   the pool's sink. The record is held to the entry (its reference, `fromUA`, `sendCounter`, its form), and the key
//!   the entry records to this reader's, before any key use. The answer is every leg's amount or that it is above the
//!   caller's bound, the recorded auditor and the tax record's public parts; no opening and no proof is made.
//! - a taxed payment from the pool (ZPX-0012; [`POOL_TAX_LAYOUT`]), named by its `nf`: `creditWords` the word of
//!   `poolTaxCredits[nf]`, `blob` its code (one `R_w` per leg), `taxWords` the six words of `poolTaxRecords[nf]`, `envelopeBlob`
//!   when it has an envelope. `poolTaxed`: the reader's own leg, or none ([`Prepared::pool_taxed`] holds the public record alone);
//!   `poolTaxedCopies`: the auditor's copy of every leg, `modes` and `auditorKeyWords` as above.
//!
//! - every entry (SAU-0038): `entrySecondAuditor` and `entrySecondAuditorMeta`, the two second-auditor words of its reference
//!   ([`crate::aud2_state`]), are required inputs of every reader above, zero when absent on chain. With the UA word non-zero the
//!   entry's words are those of the mappings its `form` names: `entryWords`, `entryPtr` and `memoWords` of
//!   `secondAuditorRecords`, `secondAuditorPtrs` and `secondAuditorMemos`, `creditWords` of `poolCreditsSecondAuditor` or
//!   `poolTaxCreditsSecondAuditor`, the six `taxWords` of `poolTaxRecordsSecondAuditor`; a taxed payment from the balance keeps its
//!   sender in `taxWords` and its tax record in `secondTaxWords`; a received transfer or hidden payout has `payIdWords`.
//!
//! UNAUDITED.

use rand_core::{CryptoRng, RngCore};
use serde_json::{json, Map, Value};

use crate::api::{
    bsgs_bits, bsgs_params, ct_json, hx, open_memo_with, opt_fixed, prove_burn_with,
    prove_transfer_multi_with, prove_transfer_with, recover_transfer_with,
};
use crate::aud2_state::{
    self, second, Form, Second, SecondRead, POOL_SECOND_LAYOUT, SECOND, SECOND_LAYOUT, SECOND_READ,
};
use crate::bulletproofs::Gens;
use crate::curve::{
    decode_point, decode_scalar, generator, keccak256, point_len, proof_system_id, secret_mul,
    ua_of, Bls12381, G,
};
use crate::elgamal::{cached_table, check_balance, BsgsParams, BsgsTable, Ciphertext};
use crate::keys::ZetherKey;
use crate::schnorr::{self, OpeningKind};
use crate::tax::MAX_TAX_CLASS;
use crate::tax_build::{PayRef, Role, ENVELOPE_LEN};
use crate::tax_state::{self, TaxedCredit, TaxedEntry, TokenAt};

pub(crate) type R<T> = Result<T, String>;
pub(crate) type B = Bls12381;
pub(crate) type W = [u8; 32];

/// The namespace root of `scaas.zether` (`keccak256(abi.encode(uint256(keccak256("scaas.zether")) - 1)) & ~0xff`).
pub const ROOT: W = [
    0xd1, 0xee, 0xf6, 0xcb, 0xeb, 0x7b, 0x38, 0x3e, 0x0a, 0x92, 0xb3, 0xcb, 0x72, 0x30, 0x53, 0xd5,
    0xc3, 0x9c, 0x76, 0x70, 0x7d, 0x89, 0xda, 0x6b, 0x14, 0xff, 0x91, 0xb8, 0x31, 0x98, 0xce, 0x00,
];

/// The fields the words parse (`ZetherLib.ZetherStorage` / `Account`, pinned by T19c in `test/v2/layout/namespaces.json`;
/// `tests/state.rs` and ua-rs's `facade_zether_state.rs` compare this table with the pin the forge rows carry): `(label, slot,
/// inner, byte, width)`, `slot` in the namespace, `inner` the slot inside `acct[ua]`, `byte` counted from the low end of the
/// word (solc's packing).
pub const LAYOUT: &[(&str, u64, u64, usize, usize)] = &[
    ("disclosureMode", 0, 0, 20, 1),
    ("auditorMode", 0, 0, 21, 1),
    ("auditorEpoch", 0, 0, 22, 4),
    ("auditorList", 0, 0, 26, 1),
    ("confidentialFee", 3, 0, 0, 32),
    ("auditorKey", 5, 0, 0, 32),
    ("psid", 6, 0, 0, 32),
    ("acct[U].accC", 8, 0, 0, 32),
    ("acct[U].accD", 8, 1, 0, 32),
    ("acct[U].pendC", 8, 2, 0, 32),
    ("acct[U].pendD", 8, 3, 0, 32),
    ("acct[U].accSeq", 8, 4, 0, 8),
    ("acct[U].pendingSeq", 8, 4, 8, 8),
    ("acct[U].lastRolledPendingSeq", 8, 4, 16, 8),
    ("acct[U].sendCounter", 8, 4, 24, 8),
    ("entries[V]", 9, 0, 0, 32),
    ("entryPtrs[V]", 10, 0, 0, 20),
    ("memos[V]", 11, 0, 0, 32),
    ("auditorKeys[E]", 16, 0, 0, 32),
    ("entryAuditorEpoch[V]", 17, 0, 0, 4),
    ("entryAuditorMeta[V].auditorCheck", 17, 0, 4, 1),
    ("entryAuditorMeta[V].shared", 17, 0, 5, 1),
    ("listedAuditors[V].enabled", 20, 0, 0, 1),
    ("listedAuditors[V].eta", 20, 0, 1, 8),
    ("listedAuditors[V].key", 20, 1, 0, 32),
    ("uaAuditors[U]", 21, 0, 0, 32),
    ("uaGroups[U]", 22, 0, 0, 4),
    ("groupAuditors[G]", 23, 0, 0, 32),
    ("entryAuditorUA[V]", 24, 0, 0, 32),
];

/// The record of a transfer (`ZetherLib.EntryRecord`), the credit index and a shield's record, as [`LAYOUT`]'s rows;
/// `tests/state_tax.rs` compares them with the pin of `test/v2/layout/namespaces.json`. `flags`: 1 the fee leg, 2 the auditor's
/// copies, 4 and 8 the payee's and the tax account's envelope, 16 a public fee. `entryPtrs`' versions are a taxed payment's
/// (PFS-0011).
pub const TAX_LAYOUT: &[(&str, u64, u64, usize, usize)] = &[
    ("entryPtrs[V].termsVersion", 10, 0, 20, 2),
    ("entryPtrs[V].minAmtVersion", 10, 0, 22, 2),
    ("entryPtrs[V].feeFloorsVersion", 10, 0, 24, 2),
    ("entryRecords[V].envelopes", 18, 0, 0, 20),
    ("entryRecords[V].taxClass", 18, 0, 20, 1),
    ("entryRecords[V].flags", 18, 0, 21, 1),
    ("entryRecords[V].sendCounter", 18, 0, 22, 8),
    ("entryRecords[V].fromUA", 18, 1, 0, 32),
    ("entryRecords[V].payId", 18, 2, 0, 32),
    ("creditRefs[U][3]", 19, 0, 0, 32),
    ("shieldRecords[U][5].payer", 25, 0, 0, 20),
    ("shieldRecords[U][5].amount", 25, 0, 20, 7),
    ("shieldRecords[U][5].blockNumber", 25, 0, 27, 5),
    ("shieldRecords[U][5].payerUA", 25, 1, 0, 32),
];

/// The namespace root of `scaas.zether.pool` (`keccak256(abi.encode(uint256(keccak256("scaas.zether.pool")) - 1)) & ~0xff`).
pub const POOL_ROOT: W = [
    0x23, 0x59, 0xbe, 0xa7, 0x03, 0xa3, 0xca, 0xd9, 0x3d, 0xca, 0x39, 0x0e, 0xf1, 0xce, 0xa2, 0xb3,
    0x40, 0x24, 0x9b, 0xc1, 0x1d, 0x21, 0x3b, 0xec, 0x74, 0x17, 0x9f, 0x02, 0xd9, 0x6d, 0xfd, 0x00,
];

/// The pool fields the words parse (`ZetherPoolStore.Layout.poolCredits`, pinned in `test/v2/layout/namespaces.json`
/// `zetherPool`; `tests/state_pool.rs` compares them), as [`LAYOUT`]'s rows; and the fields the SDK's pool reading layer
/// reads its whole pages and root rings at (zether-pool L4 Task 4, its controller call 3: the SDK writes no slot of its
/// own beside this table).
pub const POOL_LAYOUT: &[(&str, u64, u64, usize, usize)] = &[
    ("ragequitMode", 0, 0, 1, 1),
    ("auditorLink", 0, 0, 2, 1),
    ("associationMode", 0, 0, 3, 1),
    ("depositProofSystem", 0, 0, 4, 1),
    ("nextIndex", 5, 0, 0, 8),
    ("rootCount", 5, 0, 8, 8),
    ("deliveryCount", 5, 0, 24, 8),
    ("roots[0]", 38, 0, 0, 32),
    ("roots[29]", 67, 0, 0, 32),
    ("leaves[U]", 68, 0, 0, 32),
    ("deposits[V].excluded", 72, 2, 9, 1),
    ("depositLabels.length", 73, 0, 0, 32),
    ("deliveries[U].leafIndex", 75, 0, 0, 4),
    ("deliveries[U].pointer", 75, 0, 4, 20),
    ("assocRoots[0]", 108, 0, 0, 32),
    ("assocRoots[29]", 137, 0, 0, 32),
    ("assocEpoch", 138, 0, 0, 4),
    ("assocWindow", 138, 0, 4, 4),
    ("aspSeq", 138, 0, 8, 8),
    ("aspRoots[0]", 139, 0, 0, 32),
    ("aspRoots[29]", 168, 0, 0, 32),
    ("poolCredits[V].pointer", 170, 0, 0, 20),
    ("poolCredits[V].keyEpoch", 170, 0, 20, 4),
    ("poolCredits[V].record", 170, 1, 0, 32),
    ("spends[U]", 71, 0, 0, 32),
    ("spendCount", 5, 0, 16, 8),
    ("nullifiers[V]", 69, 0, 0, 32),
    ("withdrawMemos[V]", 70, 0, 0, 32),
    ("deposits[V].depositor", 72, 0, 0, 32),
    ("deposits[V].ref", 72, 1, 0, 32),
    ("deposits[V].leafIndex", 72, 2, 0, 4),
    ("deposits[V].source", 72, 2, 8, 1),
    ("deposits[V].sendCounter", 72, 2, 10, 8),
    ("deposits[V].excludeRef", 72, 3, 0, 32),
    ("poolNonce[U]", 74, 0, 0, 8),
    ("auditorLinks[V].pointer", 169, 0, 0, 20),
    ("auditorLinks[V].keyEpoch", 169, 0, 20, 4),
];

/// The fields of a taxed payment from the pool (`ZetherPoolStore.TaxCredit`, `TaxRecord`), as [`LAYOUT`]'s rows, pinned as
/// [`TAX_LAYOUT`]. `flags` are the balance payment's but for its public fee.
pub const POOL_TAX_LAYOUT: &[(&str, u64, u64, usize, usize)] = &[
    ("poolTaxCredits[V].pointer", 171, 0, 0, 20),
    ("poolTaxCredits[V].keyEpoch", 171, 0, 20, 4),
    ("poolTaxRecords[V].taxClass", 172, 0, 0, 1),
    ("poolTaxRecords[V].flags", 172, 0, 1, 1),
    ("poolTaxRecords[V].envelopes", 172, 0, 2, 20),
    ("poolTaxRecords[V].termsVersion", 172, 0, 22, 2),
    ("poolTaxRecords[V].minAmtVersion", 172, 0, 24, 2),
    ("poolTaxRecords[V].feeFloorsVersion", 172, 0, 26, 2),
    ("poolTaxRecords[V].payee", 172, 1, 0, 32),
    ("poolTaxRecords[V].taxAccount", 172, 2, 0, 32),
    ("poolTaxRecords[V].feePayee", 172, 3, 0, 32),
    ("poolTaxRecords[V].payId", 172, 4, 0, 32),
    ("poolTaxRecords[V].splitMemo", 172, 5, 0, 24),
];

/// The families whose layout parser exists (EVM first; another family's words are refused until its parser exists).
pub const FAMILIES: &[&str] = &["evm"];

/// The commands on words, each with its allow-list ([`allowed`]).
pub const COMMANDS: &[&str] = &[
    "balance",
    "pendingBalance",
    "checkBalance",
    "proveTransfer",
    "proveTransferMulti",
    "proveBurn",
    "openMemo",
    "recoverTransfer",
    "openDisclosure",
    "poolCredit",
    "poolLink",
    "poolDeposit",
    "receivedCredit",
    "taxedSent",
    "poolTaxed",
    "poolTaxedCopies",
    "auditorRead",
    "secondAuditorRead",
    "secondAuditorDisclose",
];

const LOC: &[&str] = &[
    "curve", "family", "chainId", "chainUid", "token", "block", "psid", "ua",
];
const ACCT: &[&str] = &["account", "accountData"];
const BSGS: &[&str] = &["tableBits", "boundBits", "allowLargeTable"];
/// A debit's caller fields (encryption to public keys, the fee, the binding and the policy hints the chain checks again);
/// `sendCounter` and `accSeq` come from the words. `cacheBox`: the holder's own sealed balance-cache box `{iv, ct}` (clientkeys
/// `sealBalanceCache`, zether-limits D5; T15l, Fable P3-1: never a plain number), opened under the key, its entry
/// `<UA>:<token>` used only at the words' `accSeq` and checked against the rebuilt `acc` before proving (`[b]G == C − [x]D`);
/// without it, or with a stale entry, the balance is BSGS of the rebuilt `acc`.
const DEBIT: &[&str] = &[
    "envelopeBinding",
    "fee",
    "beneficiary",
    "validUntilBlock",
    "disclosureMode",
    "auditorMode",
    "cacheBox",
];
const ENTRY: &[&str] = &[
    "fromUA",
    "sendCounter",
    "entryWords",
    "entryPtr",
    "blob",
    "memoWords",
];
/// The fields that hold words (everything else is a caller field passed on to the prover).
const WORDS: &[&str] = &[
    "family",
    "block",
    "psid",
    "ua",
    "account",
    "accountData",
    "fromUA",
    "entryWords",
    "entryPtr",
    "blob",
    "memoWords",
    "modes",
    "entryAuditorMeta",
    "entryAuditorUA",
    "auditorKeyWords",
    "nf",
    "creditWords",
    "spendWords",
    "linkWords",
    "linkBlob",
    "labels",
    "labelWords",
    "depositWords",
    "pendingSeq",
    "indexWords",
    "shieldWords",
    "nullifierWords",
    "spend",
    "taxWords",
    "envelopeBlob",
    "kemPkPayee",
    "kemPkTax",
    "entrySecondAuditor",
    "entrySecondAuditorMeta",
    "secondTaxWords",
    "payIdWords",
    "listWords",
    "entryRef",
];
/// The words of an entry's auditor key (CTR-ZTH-0095, ABS-0008): the token's epoch and list bit, the entry's two words, the
/// key they name.
const AUDITOR: &[&str] = &[
    "modes",
    "entryAuditorMeta",
    "entryAuditorUA",
    "auditorKeyWords",
];
/// A payment's auditor (ABS-0001): its key, its UA and the check flag.
const NAMED: &[&str] = &["yAud", "auditorUA", "auditorCheck"];

/// `cmd` reads an entry of the chain, so it requires the entry's two second-auditor words (SAU-0038).
fn reads_an_entry(cmd: &str) -> bool {
    let debit = cmd.starts_with("prove") || cmd.ends_with("alance");
    COMMANDS.contains(&cmd) && !debit
}

/// The allow-list of `cmd`'s fields: never `key`, a ciphertext (`acc`, `ct`, `pending`), an entry, a memo, a payload or a
/// state field the words give (`accSeq`, a leg's points).
pub fn allowed(cmd: &str, field: &str) -> bool {
    let has = |l: &[&str]| l.contains(&field);
    let debit = |l: &[&str]| has(LOC) || has(ACCT) || has(DEBIT) || has(BSGS) || has(l);
    if SECOND.contains(&field) {
        return reads_an_entry(cmd);
    }
    match cmd {
        "balance" | "pendingBalance" => has(LOC) || has(ACCT) || has(BSGS),
        // the bounds are a debit's ([`debit`]): the box alone answers the command itself
        "checkBalance" => has(LOC) || has(ACCT) || has(BSGS) || field == "cacheBox",
        "proveTransfer" => debit(&["yTo", "amount"]) || has(NAMED),
        "proveTransferMulti" => {
            debit(&[
                "mode",
                "recipients",
                "decoyFee",
                "minDecoyFee",
                "uaSigner",
                "uaSignerGas",
                "txGasCap",
            ]) || has(NAMED)
        }
        "proveBurn" => debit(&["amount", "recipient", "unwrapBinding"]),
        "openMemo" => has(LOC) || has(ENTRY),
        "recoverTransfer" => has(LOC) || has(ENTRY) || has(BSGS) || has(AUDITOR),
        "taxedSent" => {
            allowed("recoverTransfer", field)
                || has(&["taxWords", "envelopeBlob", "kemPkPayee", "kemPkTax"])
                || field == "secondTaxWords"
        }
        "receivedCredit" => {
            has(LOC)
                || has(BSGS)
                || has(&["pendingSeq", "indexWords", "shieldWords"])
                || has(&["taxWords", "nullifierWords", "envelopeBlob", "spend"])
                || has(&["entryWords", "entryPtr", "blob", "memoWords"])
                || has(&["secondTaxWords", "payIdWords"])
        }
        "poolTaxed" => {
            has(LOC)
                || has(BSGS)
                || has(&["nf", "creditWords", "blob", "taxWords", "envelopeBlob"])
                || has(&["kemPkPayee", "kemPkTax"])
        }
        "poolTaxedCopies" => {
            has(LOC)
                || has(BSGS)
                || has(&["nf", "creditWords", "blob", "taxWords", "envelopeBlob"])
                || has(&["modes", "auditorKeyWords"])
        }
        "auditorRead" => {
            has(LOC)
                || has(ENTRY)
                || has(BSGS)
                || has(AUDITOR)
                || has(&["taxWords", "secondTaxWords"])
        }
        "secondAuditorRead" => has(LOC) || has(BSGS) || has(SECOND_READ) || field == "entryRef",
        "secondAuditorDisclose" => allowed("secondAuditorRead", field) || field == "index",
        "openDisclosure" => {
            has(LOC) || has(ENTRY) || has(BSGS) || has(AUDITOR) || has(&["kind", "index"])
        }
        "poolCredit" => has(LOC) || has(BSGS) || has(&["nf", "creditWords", "blob", "payIdWords"]),
        "poolDeposit" => {
            has(LOC)
                || has(BSGS)
                || has(AUDITOR)
                || has(&[
                    "index",
                    "labelWords",
                    "depositWords",
                    "entryWords",
                    "entryPtr",
                    "blob",
                    "memoWords",
                ])
        }
        "poolLink" => {
            has(LOC)
                || has(BSGS)
                || has(&[
                    "index",
                    "spendWords",
                    "linkWords",
                    "linkBlob",
                    "creditWords",
                    "blob",
                    "modes",
                    "auditorKeyWords",
                    "labels",
                ])
        }
        _ => false,
    }
}

// ------------------------------------------------------------------ words

fn get<'a>(v: &'a Value, k: &str) -> R<&'a Value> {
    v.get(k)
        .filter(|x| !x.is_null())
        .ok_or_else(|| format!("missing `{k}`"))
}

fn hexb(x: &Value) -> R<Vec<u8>> {
    let s = x.as_str().ok_or("hex string expected")?;
    hex::decode(s.strip_prefix("0x").ok_or("0x hex expected")?).map_err(|_| "not hex".to_string())
}

fn word(x: &Value) -> R<W> {
    hexb(x)?
        .try_into()
        .map_err(|_| "a word is 32 bytes".to_string())
}

pub(crate) fn wordf(v: &Value, k: &str) -> R<W> {
    word(get(v, k)?)
}

fn u64f(v: &Value, k: &str) -> R<u64> {
    get(v, k)?
        .as_u64()
        .ok_or_else(|| format!("`{k}` must be a u64"))
}

pub(crate) fn slot_words(v: &Value, k: &str) -> R<Vec<(W, W)>> {
    get(v, k)?
        .as_array()
        .ok_or_else(|| format!("`{k}` must be [{{slot, word}}]"))?
        .iter()
        .map(|o| {
            if o.as_object().is_none_or(|m| m.len() != 2) {
                return Err(format!("`{k}`: {{slot, word}} expected"));
            }
            Ok((wordf(o, "slot")?, wordf(o, "word")?))
        })
        .collect()
}

/// `a + i` (mod 2^256), big-endian.
pub(crate) fn add(a: &W, i: u64) -> W {
    let mut o = *a;
    let mut carry = u128::from(i);
    for b in o.iter_mut().rev() {
        let t = u128::from(*b) + (carry & 0xff);
        *b = t as u8;
        carry = (carry >> 8) + (t >> 8);
    }
    o
}

/// The layout row of `label`.
fn lay(label: &str) -> R<(u64, u64, usize, usize)> {
    LAYOUT
        .iter()
        .chain(TAX_LAYOUT)
        .chain(SECOND_LAYOUT)
        .find(|r| r.0 == label)
        .map(|r| (r.1, r.2, r.3, r.4))
        .ok_or_else(|| format!("no layout row {label}"))
}

/// The namespace slot of `label` (`R + slot`).
pub(crate) fn ns(label: &str) -> R<W> {
    Ok(add(&ROOT, lay(label)?.0))
}

/// `keccak256(key ‖ base)`: a mapping's value slot.
pub(crate) fn map_slot(key: &W, base: &W) -> W {
    keccak256(&[key.as_slice(), base.as_slice()].concat())
}

/// The field `label` of word `w` (its `width` bytes at `byte` from the low end), as a big-endian u64 (width ≤ 8).
fn field_u64(w: &W, label: &str) -> R<u64> {
    let (_, _, byte, width) = lay(label)?;
    let end = 32usize.checked_sub(byte).ok_or("layout")?;
    let b = w
        .get(end.checked_sub(width).ok_or("layout")?..end)
        .ok_or("layout")?;
    if width > 8 {
        return Err("layout".into());
    }
    Ok(b.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x)))
}

/// The bytes at slot `s` from `words` (`[{slot, word}]`): the length word `len` at `s` (`with_len`; else `len_word` is
/// given), then exactly the data slots `keccak256(s) + i` of a long-form `bytes`, in order. Empty: the length word 0 and no
/// data slot. A short form (a value under 32 bytes, none of the fields here) is refused.
fn bytes_at(s: &W, len_word: &W, data: &[(W, W)]) -> R<Vec<u8>> {
    if *len_word == [0; 32] {
        return if data.is_empty() {
            Ok(vec![])
        } else {
            Err("words past an empty bytes".into())
        };
    }
    if len_word[31] & 1 == 0 || len_word[..24].iter().any(|b| *b != 0) {
        return Err("not a long-form bytes length".into());
    }
    let len = usize::try_from(
        (u64::from_be_bytes(len_word[24..].try_into().map_err(|_| "len")?) - 1) / 2,
    )
    .map_err(|_| "len")?;
    let n = len.div_ceil(32);
    if len < 32 || data.len() != n {
        return Err("data slots of a bytes: wrong count".into());
    }
    let d = keccak256(s);
    let mut out = Vec::with_capacity(n * 32);
    for (i, (slot, w)) in data.iter().enumerate() {
        if *slot != add(&d, i as u64) {
            return Err("data slot out of place".into());
        }
        out.extend_from_slice(w);
    }
    out.truncate(len);
    Ok(out)
}

/// A `bytes` given as one `[{slot, word}]` list: its length slot `s` first, then its data slots.
fn bytes_list(s: &W, list: &[(W, W)]) -> R<Vec<u8>> {
    let ((slot, len), data) = list.split_first().ok_or("empty word list")?;
    if slot != s {
        return Err("length slot out of place".into());
    }
    bytes_at(s, len, data)
}

/// A stored point (`bytes`, empty = `O`), strictly decoded.
fn point(b: &[u8]) -> R<G<B>> {
    if b.is_empty() {
        return Ok(G::<B>::default());
    }
    if b.len() != point_len::<B>() {
        return Err("a point is 128 bytes".into());
    }
    decode_point::<B>(b).map_err(|e| e.to_string())
}

/// An account rebuilt from `account` and `accountData` at `acct[ua]`.
#[derive(Clone)]
pub struct Account {
    pub acc: Ciphertext<B>,
    pub pending: Ciphertext<B>,
    pub acc_seq: u64,
    pub pending_seq: u64,
    pub last_rolled_pending_seq: u64,
    pub send_counter: u64,
}

fn account(v: &Value, ua: &W) -> R<Account> {
    let words: Vec<W> = get(v, "account")?
        .as_array()
        .ok_or("`account` must be [word]")?
        .iter()
        .map(word)
        .collect::<R<_>>()?;
    if words.len() != 6 {
        return Err("`account` is the six slots of acct[ua]".into());
    }
    let base = map_slot(ua, &ns("acct[U].accC")?);
    let data = slot_words(v, "accountData")?;
    let mut rest = data.as_slice();
    let mut pts = Vec::with_capacity(4);
    for label in [
        "acct[U].accC",
        "acct[U].accD",
        "acct[U].pendC",
        "acct[U].pendD",
    ] {
        let inner = lay(label)?.1;
        let lw = words.get(inner as usize).ok_or("layout")?;
        let n = if *lw == [0; 32] {
            0
        } else {
            point_len::<B>().div_ceil(32)
        };
        let (mine, tail) = rest
            .split_at_checked(n)
            .ok_or("`accountData`: too few words")?;
        rest = tail;
        pts.push(point(&bytes_at(&add(&base, inner), lw, mine)?)?);
    }
    if !rest.is_empty() {
        return Err("`accountData`: extra words".into());
    }
    let counters = words
        .get(lay("acct[U].accSeq")?.1 as usize)
        .ok_or("layout")?;
    let a = Account {
        acc: Ciphertext {
            c: pts[0],
            d: pts[1],
        },
        pending: Ciphertext {
            c: pts[2],
            d: pts[3],
        },
        acc_seq: field_u64(counters, "acct[U].accSeq")?,
        pending_seq: field_u64(counters, "acct[U].pendingSeq")?,
        last_rolled_pending_seq: field_u64(counters, "acct[U].lastRolledPendingSeq")?,
        send_counter: field_u64(counters, "acct[U].sendCounter")?,
    };
    // a roll-over deletes `pending` (`ZetherLib._rollOver`): nothing new since the last one means `O`
    if a.pending_seq < a.last_rolled_pending_seq
        || (a.pending_seq == a.last_rolled_pending_seq && a.pending != Ciphertext::zero())
    {
        return Err("pending counters inconsistent with pending".into());
    }
    Ok(a)
}

/// A stored entry rebuilt from its words: `R = salt ‖ B_1 ‖ … ‖ B_M` and, on commit-reveal, the memo `salt ‖ sealed`.
#[derive(Clone)]
pub struct Entry {
    pub entry_ref: W,
    pub from: W,
    pub send_counter: u64,
    pub record: Vec<u8>,
    pub memo: Option<Vec<u8>>,
    pub single: bool,
    pub m: usize,
    /// `termsVersion`, `minAmtVersion`, `feeFloorsVersion` of the words a taxed payment was proven against (PFS-0011), beside
    /// the record's pointer; zeros for any other entry.
    pub versions: [u16; 3],
    /// The entry's second auditor, whose form then names `record`'s layout (SAU-0038).
    pub second: Option<Second>,
}

impl Entry {
    /// Leg `j`: `(Y_t, C_out, D_out, C_aud, D_aud)` as `ZetherDisclosure._leg` (`D_aud = D_out` on the single format).
    pub fn leg(&self, j: usize) -> R<[G<B>; 5]> {
        let p = point_len::<B>();
        if j >= self.m {
            return Err("leg outside the entry".into());
        }
        let o = match &self.second {
            Some(s) => 17 + p * s.points(j),
            None => 16 + j * p * if self.single { 4 } else { 5 },
        };
        let pt = |k: usize| {
            point(
                self.record
                    .get(o + k * p..o + (k + 1) * p)
                    .ok_or("record")?,
            )
        };
        Ok([
            pt(0)?,
            pt(1)?,
            pt(2)?,
            pt(3)?,
            if self.single { pt(2)? } else { pt(4)? },
        ])
    }

    /// `C_aud2` of leg `j`; `None` where the form gives the second auditor no copy.
    pub fn second_copy(&self, j: usize) -> R<Option<G<B>>> {
        let p = point_len::<B>();
        let Some(s) = self.second.filter(|s| j < s.copies()) else {
            return Ok(None);
        };
        let o = 17 + p * (s.points(j) + 5);
        point(self.record.get(o..o + p).ok_or("record")?).map(Some)
    }

    /// The record in the built layout, `salt ‖ (Y_t ‖ C_out ‖ D_out ‖ C_aud ‖ D_aud)_j`, whatever the stored one: what the readers
    /// that know no second auditor take. Without the state's copy both its points are `O`, as a built record's.
    pub(crate) fn built_record(&self) -> R<Vec<u8>> {
        let Some(s) = &self.second else {
            return Ok(self.record.clone());
        };
        let mut out = self.record[..16].to_vec();
        for j in 0..self.m {
            let mut l = self.leg(j)?;
            if !s.state_copy {
                l[4] = G::<B>::default();
            }
            for x in &l {
                out.extend(crate::curve::encode_point::<B>(x));
            }
        }
        Ok(out)
    }
}

pub(crate) fn entry(v: &Value, chain_id: u64, chain_uid: &W, token: &[u8; 20]) -> R<Entry> {
    let p = point_len::<B>();
    let from = wordf(v, "fromUA")?;
    let send_counter = u64f(v, "sendCounter")?;
    let entry_ref = schnorr::entry_ref(chain_id, chain_uid, token, &from, send_counter);
    // the two words first: they name the mappings and the layout (SAU-0038)
    let second = second(v)?;
    let [records, memos] = match &second {
        None => ["entries[V]", "memos[V]"],
        Some(_) => ["secondAuditorRecords[V]", "secondAuditorMemos[V]"],
    };
    let inline = bytes_list(
        &map_slot(&entry_ref, &ns(records)?),
        &slot_words(v, "entryWords")?,
    )?;
    let ptr_word = wordf(v, "entryPtr")?;
    let has = |k: &str| v.get(k).is_some_and(|x| !x.is_null());
    let mut versions = [0; 3];
    let (record, memo) = if ptr_word == [0; 32] {
        if inline.is_empty() || has("blob") || has("memoWords") {
            return Err("an inline entry has its record and no blob or memo".into());
        }
        (inline, None)
    } else {
        let (_, _, byte, width) = lay("entryPtrs[V]")?;
        let at = 32 - byte - width;
        if !inline.is_empty() || ptr_word[..6] != [0; 6] || ptr_word[at..] == [0; 20] {
            return Err("a commit-reveal entry has a pointer and no inline record".into());
        }
        versions = versions_at(&ptr_word, at);
        let b = get(v, "blob")?;
        if b.as_object().is_none_or(|o| o.len() != 2) || hexb(get(b, "address")?)? != ptr_word[at..]
        {
            return Err("`blob` is {address, code} of entryPtr".into());
        }
        let code = hexb(get(b, "code")?)?;
        let (stop, r) = code.split_first().ok_or("empty code")?;
        if *stop != 0 {
            return Err("not an SSTORE2 code".into());
        }
        let memo = bytes_list(
            &map_slot(&entry_ref, &ns(memos)?),
            &slot_words(v, "memoWords")?,
        )?;
        (r.to_vec(), Some(memo))
    };
    if let Some(s) = &second {
        s.holds(&record, memo.is_some())?;
    }
    let single = second.is_none() && record.len() == 16 + 4 * p;
    let m = match &second {
        Some(s) => s.legs,
        None if single => 1,
        None => record.len().saturating_sub(16) / (5 * p),
    };
    if second.is_none()
        && !single
        && (record.len() <= 16
            || (record.len() - 16) % (5 * p) != 0
            || m > crate::zether::MAX_RECIPIENTS)
    {
        return Err("not a record R".into());
    }
    if let Some(memo) = &memo {
        if single || memo.len() != crate::zether::memo_len(m) || memo.get(..16) != record.get(..16)
        {
            return Err("the memo is not this record's".into());
        }
    }
    let e = Entry {
        entry_ref,
        from,
        send_counter,
        record,
        memo,
        single,
        m,
        versions,
        second,
    };
    if let Some(s) = &e.second {
        for j in 0..e.m {
            if (e.leg(j)?[3] != G::<B>::default()) != s.state_copy {
                return Err("the entry's copies are not the meta word's".into());
            }
        }
    }
    Ok(e)
}

/// The three versions of PFS-0011, two bytes each, that end before byte `end` of `w`, the terms' the last.
fn versions_at(w: &W, end: usize) -> [u16; 3] {
    [1, 2, 3].map(|i| u16::from_be_bytes([w[end - 2 * i], w[end - 2 * i + 1]]))
}

/// The key of the entry's recorded auditor (ABS-0008, CTR-ZTH-0095), from the record and never the current state; `O` for an
/// entry without the copy, which records nothing. Both words are required inputs (which words they are, is the reading layer's
/// duty, R1-R7). On a token created with bit 32 the entry's auditor is either listed (its UA word) or, by the written bit
/// `shared`, the shared one of the recorded epoch; both absent, or both present, is refused, so a node that answers zero never
/// makes an entry the shared auditor's. On any other token the shared one is the only auditor: a UA word or the bit is refused.
/// A listed auditor's key is `listedAuditors[UA].key`, and its UA is that word. Public data: no key is used.
fn entry_auditor_key(v: &Value, e: &Entry) -> R<G<B>> {
    let modes = wordf(v, "modes")?;
    let (meta, ua) = (wordf(v, "entryAuditorMeta")?, wordf(v, "entryAuditorUA")?);
    let mut audited = false;
    for j in 0..e.m {
        audited |= e.leg(j)?[3] != G::<B>::default();
    }
    if !audited {
        return if meta == [0; 32] && ua == [0; 32] {
            Ok(G::<B>::default())
        } else {
            Err("an entry without the copy records no auditor".into())
        };
    }
    let (_, _, byte, width) = lay("entryAuditorMeta[V].shared")?;
    if meta[..32 - byte - width].iter().any(|b| *b != 0) {
        return Err("not an entryAuditorMeta word".into());
    }
    let epoch = field_u64(&meta, "entryAuditorEpoch[V]")?;
    let shared = field_u64(&meta, "entryAuditorMeta[V].shared")? != 0;
    let listed = ua != [0; 32];
    if field_u64(&modes, "auditorList")? == 0 {
        if shared || listed {
            return Err("a token without an auditor list records the shared auditor alone".into());
        }
    } else if shared == listed {
        return Err("the entry names no auditor, or two".into());
    }
    if !listed {
        return auditor_key_at(v, epoch, field_u64(&modes, "auditorEpoch")?);
    }
    if epoch != 0 {
        return Err("a listed auditor's entry has no epoch".into());
    }
    let label = "listedAuditors[V].key";
    let slot = add(&map_slot(&ua, &ns(label)?), lay(label)?.1);
    let y = point(&bytes_list(&slot, &slot_words(v, "auditorKeyWords")?)?)?;
    if ua_of::<B>(&y) != ua {
        return Err("the key is not the recorded auditor's".into());
    }
    Ok(y)
}

/// The token's auditor key of epoch `at` from `auditorKeyWords`: the current key (slot 5) at the token's epoch
/// `current`, else `auditorKeys[at]` (slot 16); `O` when empty. An epoch past the token's is refused. Public data.
fn auditor_key_at(v: &Value, at: u64, current: u64) -> R<G<B>> {
    if at > current {
        return Err("the record's auditor epoch is past the token's".into());
    }
    let slot = if at == current {
        ns("auditorKey")?
    } else {
        map_slot(&abi_u64(at), &ns("auditorKeys[E]")?)
    };
    point(&bytes_list(&slot, &slot_words(v, "auditorKeyWords")?)?)
}

/// A hidden withdraw's credit to the reader, rebuilt from the words of `poolCredits[nf]` (module doc).
#[derive(Clone)]
pub struct Credit {
    pub nf: W,
    pub key_epoch: u32,
    pub ct: Ciphertext<B>,
}

/// The pool row `label` of [`POOL_LAYOUT`]: its namespace slot and its slot inside the value.
fn pool_lay(label: &str) -> R<(u64, u64)> {
    POOL_LAYOUT
        .iter()
        .chain(POOL_TAX_LAYOUT)
        .chain(POOL_SECOND_LAYOUT)
        .find(|r| r.0 == label)
        .map(|r| (r.1, r.2))
        .ok_or_else(|| format!("no pool layout row {label}"))
}

/// The value slot of the pool mapping `label` at `key`.
pub fn pool_map(key: &W, label: &str) -> R<W> {
    Ok(map_slot(key, &add(&POOL_ROOT, pool_lay(label)?.0)))
}

/// `k`: `[{slot, word}]` holding the one word of `slot`.
pub(crate) fn one_word(v: &Value, k: &str, slot: &W) -> R<W> {
    match slot_words(v, k)?.as_slice() {
        [(s, w)] if s == slot => Ok(*w),
        _ => Err(format!("`{k}` is the one word of its slot")),
    }
}

/// An SSTORE2 record's data: `b` is `{address, code}` of `ptr`, the code `0x00 ‖ data`.
fn sstore2(b: &Value, ptr: &[u8]) -> R<Vec<u8>> {
    if b.as_object().is_none_or(|o| o.len() != 2) || hexb(get(b, "address")?)? != ptr {
        return Err("a blob is {address, code} of its record's pointer".into());
    }
    match hexb(get(b, "code")?)?.split_first() {
        Some((0, r)) => Ok(r.to_vec()),
        _ => Err("not an SSTORE2 code".into()),
    }
}

/// `R_w` of `nf` and its `keyEpoch` from `creditWords` (and `blob`); `None` when the record is absent (its word zero, no
/// inline record, no blob). Public data: no key is used.
/// With a second auditor the record is `poolCreditsSecondAuditor[nf]`'s, one point longer.
pub(crate) fn credit_record(
    v: &Value,
    nf: &W,
    second: Option<&Second>,
) -> R<Option<(u32, Vec<u8>)>> {
    let (pointer, points) = match second.map(|s| s.form) {
        None => ("poolCredits[V].pointer", 5),
        Some(Form::PoolWithdraw) => ("poolCreditsSecondAuditor[V].pointer", 6),
        Some(_) => return Err("this form has no such credit".into()),
    };
    let base = pool_map(nf, pointer)?;
    let words = slot_words(v, "creditWords")?;
    let ((s0, w0), rest) = words.split_first().ok_or("empty `creditWords`")?;
    if *s0 != base || w0[..8].iter().any(|b| *b != 0) {
        return Err("`creditWords` start at the word of the credit of nf".into());
    }
    let inline = bytes_list(&add(&base, pool_lay("poolCredits[V].record")?.1), rest)?;
    let has_blob = v.get("blob").is_some_and(|x| !x.is_null());
    if *w0 == [0; 32] && inline.is_empty() && !has_blob {
        return Ok(None);
    }
    let rw = if w0[12..] == [0; 20] {
        if inline.is_empty() || has_blob {
            return Err("an inline credit has its record and no blob".into());
        }
        inline
    } else {
        if !inline.is_empty() {
            return Err("a credit by pointer has no inline record".into());
        }
        sstore2(get(v, "blob")?, &w0[12..])?
    };
    let p = point_len::<B>();
    if rw.len() != points * p {
        return Err("not a credit record R_w".into());
    }
    if second.is_some_and(|s| (rw[3 * p..4 * p].iter().any(|b| *b != 0)) != s.state_copy) {
        return Err("the credit's copy is not the meta word's".into());
    }
    let e = u32::from_be_bytes(w0[8..12].try_into().map_err(|_| "keyEpoch")?);
    Ok(Some((e, rw)))
}

/// The credit of `nf` from `creditWords` (and `blob`), its `Y_rcpt` the reader's `y`. Public data: no key is used.
fn credit(v: &Value, second: Option<&Second>, y: &G<B>) -> R<Credit> {
    let p = point_len::<B>();
    let nf = wordf(v, "nf")?;
    let (key_epoch, rw) = credit_record(v, &nf, second)?.ok_or("no credit record at nf")?;
    if point(&rw[..p])? != *y {
        return Err("not the recipient of this credit".into());
    }
    Ok(Credit {
        nf,
        key_epoch,
        ct: Ciphertext {
            c: point(&rw[p..2 * p])?,
            d: point(&rw[2 * p..3 * p])?,
        },
    })
}

/// A present auditor record of a spend: the link's `(C_a, D_a)` or the credit's auditor copy `(C_wa, D_wa)`, and its
/// `keyEpoch`.
#[derive(Clone)]
pub struct AuditorRecord {
    pub key_epoch: u32,
    pub ct: Ciphertext<B>,
}

/// A spend's auditor records rebuilt from its words (module doc): `link` `None` for the all-zero link record, `copy`
/// `None` without a credit record or with its copy `(O, O)`; the caller's labels with `[label]G`.
#[derive(Clone)]
pub struct PoolLink {
    pub nf: W,
    pub link: Option<AuditorRecord>,
    pub copy: Option<AuditorRecord>,
    labels: Vec<(W, G<B>)>,
}

/// The spend at `index`, its link and its credit's auditor copy, each present record's epoch bound to the reader's
/// key `y` (one epoch, its key read in `auditorKeyWords`). Public data: no key is used.
///
/// Of a spend with a second auditor: a hidden payout's credit is its own mapping's and has the auditor's copy where `stateCopy` says
/// so, for `D_wa` is the second auditor's too; a taxed one's copies are `poolTaxedCopies`', its `poolCredits` word zero as a twin's.
fn pool_link(v: &Value, second: Option<&Second>, y: &G<B>) -> R<PoolLink> {
    let p = point_len::<B>();
    let slot = map_slot(
        &abi_u64(u64f(v, "index")?),
        &add(&POOL_ROOT, pool_lay("spends[U]")?.0),
    );
    let nf = one_word(v, "spendWords", &slot)?;
    if nf == [0; 32] {
        return Err("no spend at this position".into());
    }
    let lw = one_word(v, "linkWords", &pool_map(&nf, "auditorLinks[V].pointer")?)?;
    let link_blob = v.get("linkBlob").filter(|x| !x.is_null());
    let link = if lw == [0; 32] {
        if link_blob.is_some() {
            return Err("an absent link has no blob".into());
        }
        None
    } else {
        if lw[..8].iter().any(|b| *b != 0) || lw[12..] == [0; 20] {
            return Err("not an auditorLinks word".into());
        }
        let r = sstore2(link_blob.ok_or("missing `linkBlob`")?, &lw[12..])?;
        if r.len() != 3 * p {
            return Err("not a link record (C_a, D_a, C_cp)".into());
        }
        Some(AuditorRecord {
            key_epoch: u32::from_be_bytes(lw[8..12].try_into().map_err(|_| "keyEpoch")?),
            ct: Ciphertext {
                c: point(&r[..p])?,
                d: point(&r[p..2 * p])?,
            },
        })
    };
    if second.is_some_and(|s| !s.pool()) {
        return Err("the second auditor's words are no spend's".into());
    }
    let hidden = second.filter(|s| s.form == Form::PoolWithdraw);
    let copy = match credit_record(v, &nf, hidden)? {
        None if hidden.is_some() => return Err("no credit record at nf".into()),
        Some(_) if second.is_some() && hidden.is_none() => {
            return Err("a taxed payout has no such credit".into())
        }
        None => None,
        Some((key_epoch, rw)) => {
            let ct = Ciphertext {
                c: point(&rw[3 * p..4 * p])?,
                d: point(&rw[4 * p..5 * p])?,
            };
            let o = G::<B>::default();
            let present = hidden.map_or(ct.c != o || ct.d != o, |s| s.state_copy);
            present.then_some(AuditorRecord { key_epoch, ct })
        }
    };
    // every present record names this reader's key: one epoch, its key read in the same words
    let mut epochs = link.iter().chain(copy.iter()).map(|r| r.key_epoch);
    if let Some(e) = epochs.next() {
        if epochs.any(|x| x != e) {
            return Err("the records name two auditor epochs".into());
        }
        let current = field_u64(&wordf(v, "modes")?, "auditorEpoch")?;
        if auditor_key_at(v, u64::from(e), current)? != *y {
            return Err("not this auditor's epoch".into());
        }
    }
    let labels = get(v, "labels")?
        .as_array()
        .ok_or("`labels` must be [word]")?
        .iter()
        .map(|x| {
            let w = word(x)?;
            let l = decode_scalar::<B>(&w).map_err(|e| e.to_string())?;
            Ok((w, generator::<B>() * l))
        })
        .collect::<R<Vec<_>>>()?;
    Ok(PoolLink {
        nf,
        link,
        copy,
        labels,
    })
}

/// A hidden deposit's nested transfer as its auditor reads it: `copy` `None` for an `OPTIONAL` token's omission.
#[derive(Clone)]
pub struct PoolDeposit {
    pub label: W,
    pub copy: Option<Ciphertext<B>>,
}

/// `auditorMode` (CTR-ZTH-0009): an auditor's copy is never made; may be left out.
const MODE_NONE: u64 = 0;
const MODE_OPTIONAL: u64 = 2;

/// A hidden deposit's record: its label, its depositor, the depositor's counter and the transfer's reference.
struct HiddenDeposit {
    label: W,
    from: W,
    counter: u64,
    reference: W,
}

/// The hidden deposit at `index` of the pool's list, from `labelWords` and `depositWords`.
fn hidden_deposit(v: &Value, index: u64, uid: &W, token: &[u8; 20]) -> R<HiddenDeposit> {
    let list = keccak256(&add(&POOL_ROOT, pool_lay("depositLabels.length")?.0));
    let label = one_word(v, "labelWords", &add(&list, index))?;
    if label == [0; 32] {
        return Err("no deposit at this position".into());
    }
    let base = pool_map(&label, "deposits[V].depositor")?;
    let words = slot_words(v, "depositWords")?;
    let [(s0, from), (s1, reference), (s2, w2)] = words.as_slice() else {
        return Err("`depositWords` are the three words of a deposit record".into());
    };
    if [*s0, *s1, *s2] != [base, add(&base, 1), add(&base, 2)] {
        return Err("`depositWords` start at deposits[label]".into());
    }
    let of = |label: &str| -> R<u64> {
        let r = POOL_LAYOUT.iter().find(|r| r.0 == label);
        let (_, _, _, byte, width) = *r.ok_or("no pool layout row")?;
        Ok(w2[32 - byte - width..32 - byte]
            .iter()
            .fold(0, |a, x| (a << 8) | u64::from(*x)))
    };
    let hidden = crate::pool::DepositSource::Hidden;
    let counter = of("deposits[V].sendCounter")?;
    if of("deposits[V].source")? != hidden as u64
        || crate::pool::label(uid, token, from, hidden, counter) != label
    {
        return Err("not this depositor's hidden deposit".into());
    }
    Ok(HiddenDeposit {
        label,
        from: *from,
        counter,
        reference: *reference,
    })
}

/// The hidden deposit at `index` (module doc), its copy bound to the reader's key `y` of the entry's epoch. A copy left out
/// under `FULL`, half a copy and any read under `NONE` are refused. Public data: no key is used.
fn pool_deposit(v: &Value, chain_id: u64, uid: &W, token: &[u8; 20], y: &G<B>) -> R<PoolDeposit> {
    let HiddenDeposit {
        label,
        from,
        counter,
        reference,
    } = hidden_deposit(v, u64f(v, "index")?, uid, token)?;
    let mut at = v.clone();
    at["fromUA"] = json!(hx(&from));
    at["sendCounter"] = json!(counter);
    let e = entry(&at, chain_id, uid, token)?;
    if e.entry_ref != reference || e.single || e.second.is_some() {
        return Err("not the deposit's transfer".into());
    }
    let sink = crate::pool::h_pool(uid, token);
    let legs = (0..e.m).map(|j| e.leg(j)).collect::<R<Vec<_>>>()?;
    let mut to_sink = legs.iter().filter(|l| l[0] == sink);
    let (Some([_, _, _, c, d]), None) = (to_sink.next(), to_sink.next()) else {
        return Err("not one leg to the pool's sink".into());
    };
    let mode = field_u64(&wordf(v, "modes")?, "auditorMode")?;
    let o = G::<B>::default();
    let copy = match (*c == o, *d == o) {
        _ if mode == MODE_NONE => return Err("a token without an auditor".into()),
        (true, true) if mode == MODE_OPTIONAL => None,
        (false, false) if entry_auditor_key(v, &e)? == *y => Some(Ciphertext { c: *c, d: *d }),
        _ => return Err("no copy for this auditor".into()),
    };
    Ok(PoolDeposit { label, copy })
}

/// `env_0 ‖ be8(kemVersion_0)` and the same of role 1, those of `parts`, from `envelopeBlob` at the record's pointer `ptr`: the
/// pointer and the blob exactly with an envelope.
fn envelopes_of(v: &Value, ptr: &[u8], parts: [bool; 2]) -> R<[Option<(u64, Vec<u8>)>; 2]> {
    let one = ENVELOPE_LEN + 8;
    let n = parts.iter().filter(|p| **p).count();
    let has_blob = v.get("envelopeBlob").is_some_and(|x| !x.is_null());
    if (n == 0) != (ptr == [0; 20]) || (n == 0 && has_blob) {
        return Err("an envelope pointer exactly with an envelope".into());
    }
    let data = if n == 0 {
        Vec::new()
    } else {
        sstore2(get(v, "envelopeBlob")?, ptr)?
    };
    if data.len() != n * one {
        return Err("the envelopes' length".into());
    }
    let mut left = data.chunks_exact(one);
    Ok(parts.map(|p| {
        let (bytes, version) = p.then(|| left.next())??.split_at(ENVELOPE_LEN);
        Some((u64::from_be_bytes(version.try_into().ok()?), bytes.to_vec()))
    }))
}

/// A taxed payment from the pool, rebuilt from its words, public data only.
#[derive(Clone)]
pub struct PoolTaxed {
    pub nf: W,
    pub key_epoch: u32,
    /// The credit record's bytes: `Y ‖ c ‖ dW ‖ cA ‖ dA` per leg, leg 0's then `cA2` with a second auditor.
    pub record: Vec<u8>,
    pub tax_class: u8,
    /// The payee, the tax account and, with a fee leg, its payee: each leg's `Y` is the key its UA is the hash of.
    pub parties: Vec<W>,
    pub auditor_on: bool,
    pub pay_id: W,
    pub split_memo: [u8; 24],
    /// By role, as [`Taxed::envelopes`].
    pub envelopes: [Option<(u64, Vec<u8>)>; 2],
    /// `kemPkPayee`, `kemPkTax`, as [`Prepared`]'s.
    pub kem_pks: [Option<Vec<u8>>; 2],
    /// As [`Entry::versions`].
    pub versions: [u16; 3],
    /// The leg whose key is the reader's.
    pub leg: Option<usize>,
    /// Per leg `[c, dW, cA, dA]`.
    legs: Vec<[G<B>; 4]>,
}

/// `poolTaxCredits[nf]` and `poolTaxRecords[nf]`, each held to the other; with a second auditor the two of that form (SAU-0039). The
/// envelopes only for a reader that opens one.
pub(crate) fn pool_taxed(
    v: &Value,
    nf: &W,
    second: Option<&Second>,
    y: &G<B>,
    envelopes: bool,
) -> R<PoolTaxed> {
    let nf = *nf;
    let [credit, tax] = match second.map(|s| s.form) {
        None => ["poolTaxCredits[V].pointer", "poolTaxRecords[V].taxClass"],
        Some(Form::PoolTaxed) => [
            "poolTaxCreditsSecondAuditor[V].pointer",
            "poolTaxRecordsSecondAuditor[V].taxClass",
        ],
        Some(_) => return Err("this form has no taxed credit".into()),
    };
    let w = one_word(v, "creditWords", &pool_map(&nf, credit)?)?;
    if w[..8] != [0; 8] || w[12..] == [0; 20] {
        return Err("no taxed payment at nf".into());
    }
    let record = sstore2(get(v, "blob")?, &w[12..])?;
    let base = pool_map(&nf, tax)?;
    let words = slot_words(v, "taxWords")?;
    let at = |i: u64| if i == 0 { base } else { add(&base, i) };
    let [(_, t), (_, payee), (_, tax_account), (_, fee_payee), (_, pay_id), (_, memo)] =
        words.as_slice()
    else {
        return Err("`taxWords` are the six words of a tax record".into());
    };
    if (0..).zip(&words).any(|(i, (slot, _))| *slot != at(i)) {
        return Err("`taxWords` start at the tax record of nf".into());
    }
    let (tax_class, flags) = (t[31], t[30]);
    if !(1..=MAX_TAX_CLASS).contains(&tax_class)
        || flags > 15
        || t[..4] != [0; 4]
        || memo[..8] != [0; 8]
    {
        return Err("not a taxed payment's record".into());
    }
    let on = |f: u8| flags & f != 0;
    let mut parties = vec![*payee, *tax_account];
    if on(1) {
        parties.push(*fee_payee);
    } else if *fee_payee != [0; 32] {
        return Err("a fee payee without its leg".into());
    }
    let versions = versions_at(t, 10);
    if !on(1) && versions[2] != 0 {
        return Err("a version of the fee floors without a fee leg".into());
    }
    if second.is_some_and(|s| s.state_copy != on(2) || s.legs != parties.len()) {
        return Err("the tax record is not the meta word's".into());
    }
    let p = point_len::<B>();
    let points = |j: usize| second.map_or(5 * j, |s| s.points(j));
    if record.len() != p * points(parties.len()) {
        return Err("the credit record is not one R_w per leg".into());
    }
    let (o, mut legs, mut leg) = (G::<B>::default(), Vec::new(), None);
    for (j, ua) in parties.iter().enumerate() {
        let at = |i: usize| point(&record[p * (points(j) + i)..p * (points(j) + i + 1)]);
        let (key, l) = (at(0)?, [at(1)?, at(2)?, at(3)?, at(4)?]);
        // a second auditor's copy has the state's `D` whether the state's is there or not: `C` says it
        let copy = if second.is_some() { l[2] } else { l[3] };
        if ua_of::<B>(&key) != *ua || (copy != o) != on(2) {
            return Err("the credit record is not the tax record's".into());
        }
        if key == *y {
            leg = Some(j);
        }
        legs.push(l);
    }
    let pk = |k: &str| v.get(k).filter(|x| !x.is_null()).map(hexb).transpose();
    Ok(PoolTaxed {
        nf,
        key_epoch: u32::from_be_bytes(w[8..12].try_into().map_err(|_| "keyEpoch")?),
        record,
        tax_class,
        parties,
        auditor_on: on(2),
        pay_id: *pay_id,
        split_memo: memo[8..].try_into().map_err(|_| "splitMemo")?,
        envelopes: if envelopes {
            envelopes_of(v, &t[10..30], [on(4), on(8)])?
        } else {
            [None, None]
        },
        kem_pks: [pk("kemPkPayee")?, pk("kemPkTax")?],
        versions,
        leg,
        legs,
    })
}

/// A taxed payment's record rebuilt from its words, public data only.
#[derive(Clone)]
pub struct Taxed {
    pub entry: TaxedEntry,
    /// By role, the payee's and the tax account's: the KEM version and the envelope.
    pub envelopes: [Option<(u64, Vec<u8>)>; 2],
}

/// The three words of `entryRecords[entry_ref]`, each at its slot.
fn record_words(v: &Value, entry_ref: &W) -> R<[W; 3]> {
    let base = map_slot(entry_ref, &ns("entryRecords[V].envelopes")?);
    let words = slot_words(v, "taxWords")?;
    let [(s0, w), (s1, from), (s2, pay_id)] = words.as_slice() else {
        return Err("`taxWords` are the three words of an entry's record".into());
    };
    if [*s0, *s1, *s2] != [base, add(&base, 1), add(&base, 2)] {
        return Err("`taxWords` start at entryRecords[entryRef]".into());
    }
    Ok([*w, *from, *pay_id])
}

/// The record of [`record_words`]: an ordinary transfer's has class 0 and nothing but its sender and counter.
fn entry_record([w, from, pay_id]: &[W; 3]) -> R<TaxedEntry> {
    let tax_class = field_u64(w, "entryRecords[V].taxClass")? as u8;
    let flags = field_u64(w, "entryRecords[V].flags")?;
    let bare = flags == 0 && w[12..] == [0; 20] && *pay_id == [0; 32];
    if tax_class > MAX_TAX_CLASS
        || flags > 31
        || w[..2] != [0; 2]
        || *from == [0; 32]
        || (tax_class == 0 && !bare)
    {
        return Err("not an entry's record".into());
    }
    let on = |f: u64| flags & f != 0;
    Ok(TaxedEntry {
        from_ua: *from,
        send_counter: field_u64(w, "entryRecords[V].sendCounter")?,
        tax_class,
        fee_leg: on(1),
        auditor_on: on(2),
        envelope_payee: on(4),
        envelope_tax: on(8),
        pay_id: *pay_id,
    })
}

/// The record `t` at `entry_ref` is the entry `e`'s: its sender and counter, and a taxed one's form and auditor's flag.
pub(crate) fn record_of(t: &TaxedEntry, entry_ref: &W, e: &Entry) -> R<()> {
    if e.entry_ref != *entry_ref || (t.from_ua, t.send_counter) != (e.from, e.send_counter) {
        return Err("the record is another entry's".into());
    }
    if t.tax_class == 0 {
        return if e.versions == [0; 3] {
            Ok(())
        } else {
            Err("an ordinary transfer records no versions".into())
        };
    }
    if e.single || e.m != 2 + usize::from(t.fee_leg) || (!t.fee_leg && e.versions[2] != 0) {
        return Err("the record is not this taxed payment's".into());
    }
    for j in 0..e.m {
        if (e.leg(j)?[3] != G::<B>::default()) != t.auditor_on {
            return Err("the record's copies are not its flag's".into());
        }
    }
    Ok(())
}

/// The record of `entry_ref` and its envelopes' pointer: `entryRecords`', or with a second auditor its sender and counter with that
/// form's own tax record ([`Second::record`]).
pub(crate) fn stored_record(
    v: &Value,
    entry_ref: &W,
    second: Option<&Second>,
) -> R<(TaxedEntry, [u8; 20])> {
    let words = record_words(v, entry_ref)?;
    let t = entry_record(&words)?;
    if let Some(s) = second {
        return s.record(v, entry_ref, t);
    }
    only(v, &["secondTaxWords"], &[])?;
    let mut ptr = [0; 20];
    ptr.copy_from_slice(&words[0][12..]);
    Ok((t, ptr))
}

/// The taxed payment `entry_ref` from `taxWords` and `envelopeBlob`, held to its entry `e`.
fn taxed(v: &Value, entry_ref: &W, e: &Entry) -> R<Taxed> {
    let (entry, ptr) = stored_record(v, entry_ref, e.second.as_ref())?;
    if entry.tax_class == 0 {
        return Err("not a taxed payment's record".into());
    }
    record_of(&entry, entry_ref, e)?;
    let envelopes = envelopes_of(v, &ptr, [entry.envelope_payee, entry.envelope_tax])?;
    Ok(Taxed { entry, envelopes })
}

/// Who an entry's record names, once it is the reader (`auditorRead`).
#[derive(Clone)]
struct ReadBy {
    /// The shared auditor's epoch; none of a listed auditor.
    epoch: Option<u64>,
    /// The tax record, none of an ordinary transfer.
    tax: Option<TaxedEntry>,
}

/// `auditorRead`'s checks of `e` for the reader `y`: the entry records this key, every leg has its copy, and the record is this
/// entry's, absent for a deposit to the pool's `sink` alone. Public data only.
fn read_by(v: &Value, e: &Entry, y: &G<B>, sink: &G<B>) -> R<ReadBy> {
    let auditor = entry_auditor_key(v, e)?;
    if field_u64(&wordf(v, "modes")?, "auditorMode")? == 0 || auditor != *y {
        return Err("not the auditor of this entry".into());
    }
    for j in 0..e.m {
        if e.leg(j)?[3] == G::<B>::default() {
            return Err("a leg without the auditor's copy".into());
        }
    }
    let words = record_words(v, &e.entry_ref)?;
    // PFS-0002: every transfer has its record but the one into the pool, whose deposit record names its sender
    let mut to_pool = false;
    for j in 0..e.m {
        to_pool |= e.leg(j)?[0] == *sink;
    }
    let tax = if to_pool {
        if words != [[0; 32]; 3] || e.versions != [0; 3] || e.second.is_some() {
            return Err("a deposit into the pool has no record".into());
        }
        None
    } else {
        let (t, _) = stored_record(v, &e.entry_ref, e.second.as_ref())?;
        record_of(&t, &e.entry_ref, e)?;
        (t.tax_class != 0).then_some(t)
    };
    let epoch = if wordf(v, "entryAuditorUA")? == [0; 32] {
        let meta = wordf(v, "entryAuditorMeta")?;
        Some(field_u64(&meta, "entryAuditorEpoch[V]")?)
    } else {
        None
    };
    Ok(ReadBy { epoch, tax })
}

/// What a receiver's credit is, from public words alone (PFS-0001, PFS-0007, PFS-0008).
#[derive(Clone, PartialEq, Eq)]
pub enum Credited {
    /// A shield or wrap-shield: the id whose public balance or underlying paid it, in shielded units; `block` 0: not kept.
    Shield { payer: W, amount: u64, block: u64 },
    /// A transfer that is no taxed payment; the entry is [`Prepared::entry`]'s.
    Transfer { leg: usize },
    /// A taxed payment ([`Prepared::taxed`]).
    Taxed,
    /// A spend's payout of a public amount.
    PoolPublic { nullifier: W, amount: u64 },
    /// The payout of the reader's own hidden deposit back to it.
    PoolRagequit {
        nullifier: W,
        amount: u64,
        deposit_index: u32,
        label: W,
    },
    /// A spend's payout of a hidden amount ([`Prepared::credit`]).
    PoolHidden,
    /// A taxed payment from the pool ([`Prepared::pool_taxed`]), a leg of it the reader's.
    PoolTaxed,
    /// The token has a transfer and the pool a spend under the index's word (`both`), or neither has.
    Unresolved { word: W, both: bool },
}

/// The variant alone: a nullifier or a label says which record of the pool is the reader's (CLI-SDK-0002).
impl core::fmt::Debug for Credited {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Credited::Shield { .. } => "Shield",
            Credited::Transfer { .. } => "Transfer",
            Credited::Taxed => "Taxed",
            Credited::PoolPublic { .. } => "PoolPublic",
            Credited::PoolRagequit { .. } => "PoolRagequit",
            Credited::PoolHidden => "PoolHidden",
            Credited::PoolTaxed => "PoolTaxed",
            Credited::Unresolved { .. } => "Unresolved",
        })
    }
}

/// The words a credit's request may hold beside its location and its index, by what the credit is.
const CREDIT_WORDS: &[&str] = &[
    "shieldWords",
    "taxWords",
    "nullifierWords",
    "envelopeBlob",
    "spend",
    "entryWords",
    "entryPtr",
    "blob",
    "memoWords",
    "entrySecondAuditor",
    "entrySecondAuditorMeta",
    "secondTaxWords",
    "payIdWords",
];

pub(crate) fn only(v: &Value, of: &[&str], fields: &[&str]) -> R<()> {
    let more = |k: &&&str| !fields.contains(k) && v.get(**k).is_some_and(|x| !x.is_null());
    match of.iter().find(more) {
        Some(k) => Err(format!("`{k}` is no word of this credit")),
        None => Ok(()),
    }
}

/// A shield's record at `base` from `shieldWords`.
fn shield(v: &Value, base: &W) -> R<Credited> {
    let words = slot_words(v, "shieldWords")?;
    let [(s0, w), (s1, payer_ua)] = words.as_slice() else {
        return Err("`shieldWords` are the two words of a shield's record".into());
    };
    if [*s0, *s1] != [*base, add(base, 1)] {
        return Err("`shieldWords` start at shieldRecords[ua][pendingSeq]".into());
    }
    let mut payer = [0; 32];
    payer[12..].copy_from_slice(&w[12..]);
    if payer == [0; 32] {
        return Err("no shield and no transfer at this credit".into());
    }
    // a derived UA's payer is the ledger's one address, with the UA in the second word
    let ledger = keccak256(b"scaas.ua.pool.v1");
    let derived = payer[12..] == ledger[12..];
    let known = if derived {
        payer_ua[..12] != [0; 12]
    } else {
        *payer_ua == [0; 32]
    };
    if !known {
        return Err("not a shield's payer".into());
    }
    Ok(Credited::Shield {
        payer: if derived { *payer_ua } else { payer },
        amount: field_u64(w, "shieldRecords[U][5].amount")?,
        block: field_u64(w, "shieldRecords[U][5].blockNumber")?,
    })
}

/// The spend `nf` whose record is the word `n` (ZAP-0008, PFS-0007): `kind(8) ‖ changeIndex(32) ‖ w(64) ‖ fee(64) ‖
/// depositIndex(32)` from the low end, the rest of its words in `spend`.
fn spend(v: &Value, n: &W, nf: &W, p: &mut Prepared, y: &G<B>) -> R<Credited> {
    let be = |b: &[u8]| b.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x));
    let (kind, change, w, fee, index) = (
        n[31],
        be(&n[27..31]),
        be(&n[19..27]),
        be(&n[11..19]),
        be(&n[7..11]),
    );
    if n[..7] != [0; 7] || (kind != 2 && index != 0) || (kind == 2 && (change, fee) != (0, 0)) {
        return Err("not a spend's record".into());
    }
    const SPEND: &[&str] = &[
        "creditWords",
        "blob",
        "taxWords",
        "envelopeBlob",
        "labelWords",
        "depositWords",
    ];
    let mut s = v.get("spend").cloned().unwrap_or(Value::Null);
    let of = |s: &Value, fields: &[&str]| -> R<()> {
        let o = s.as_object().ok_or("`spend` is the words of the spend")?;
        match o.keys().find(|k| !SPEND.contains(&k.as_str())) {
            Some(k) => Err(format!("`{k}` is no word of a spend")),
            None => only(s, SPEND, fields),
        }
    };
    let form = p.second.map(|s| s.form);
    match (kind, w, form) {
        (1, _, None) if s.is_null() => Ok(Credited::PoolPublic {
            nullifier: *nf,
            amount: w,
        }),
        (2, _, None) => {
            of(&s, &["labelWords", "depositWords"])?;
            let d = hidden_deposit(&s, index, &p.chain_uid, &p.token)?;
            if d.from != ua_of::<B>(y) {
                return Err("not the depositor of this ragequit".into());
            }
            Ok(Credited::PoolRagequit {
                nullifier: *nf,
                amount: w,
                deposit_index: index as u32,
                label: d.label,
            })
        }
        (3, 0, None) | (5, 0, Some(Form::PoolWithdraw)) => {
            of(&s, &["creditWords", "blob"])?;
            s["nf"] = json!(hx(nf));
            p.credit = Some(credit(&s, p.second.as_ref(), y)?);
            Ok(Credited::PoolHidden)
        }
        (4, 0, None) | (6, 0, Some(Form::PoolTaxed)) => {
            of(&s, &["creditWords", "blob", "taxWords", "envelopeBlob"])?;
            s["nf"] = json!(hx(nf));
            let t = pool_taxed(&s, nf, p.second.as_ref(), y, true)?;
            if t.leg.is_none() {
                return Err("no leg of this key".into());
            }
            p.pool_taxed = Some(t);
            Ok(Credited::PoolTaxed)
        }
        _ => Err("not a spend that credits an account".into()),
    }
}

/// A receiver's credit by its `pendingSeq` (module doc).
fn credited(v: &Value, p: &mut Prepared, y: &G<B>) -> R<Credited> {
    let (ua, seq) = (ua_of::<B>(y), abi_u64(u64f(v, "pendingSeq")?));
    let at = |label: &str| Ok::<_, String>(map_slot(&seq, &map_slot(&ua, &ns(label)?)));
    let reference = one_word(v, "indexWords", &at("creditRefs[U][3]")?)?;
    if reference == [0; 32] {
        only(v, CREDIT_WORDS, &["shieldWords"])?;
        return shield(v, &at("shieldRecords[U][5].payer")?);
    }
    p.second = second(v)?;
    let id = match p.second.map(|s| s.form) {
        Some(Form::Transfer | Form::PoolWithdraw) => {
            p.pay_id = Some(aud2_state::pay_id(v, &reference)?);
            &["payIdWords"][..]
        }
        Some(Form::Taxed) => &["secondTaxWords"],
        _ => &[],
    };
    let of_ref = [SECOND, id].concat();
    let record = record_words(v, &reference)?;
    let n = one_word(v, "nullifierWords", &pool_map(&reference, "nullifiers[V]")?)?;
    // the record that exists, never the word's look; `kind` and `fromUA` are what the token's views tell it from
    match (record[1] != [0; 32], n[31] != 0) {
        (true, false) => {
            let taxes = ["taxWords", "nullifierWords", "envelopeBlob"];
            let entry_words = ["entryWords", "entryPtr", "blob", "memoWords"];
            only(
                v,
                CREDIT_WORDS,
                &[&taxes[..], &entry_words, &of_ref].concat(),
            )?;
            let (t, _) = stored_record(v, &reference, p.second.as_ref())?;
            let mut at = v.clone();
            at["fromUA"] = json!(hx(&t.from_ua));
            at["sendCounter"] = json!(t.send_counter);
            let e = entry(&at, p.chain_id, &p.chain_uid, &p.token)?;
            record_of(&t, &reference, &e)?;
            let mut legs = 0..e.m;
            let leg = loop {
                let j = legs.next().ok_or("no leg of this key")?;
                if e.leg(j)?[0] == *y {
                    break j;
                }
            };
            let of = if t.tax_class == 0 {
                only(v, &["envelopeBlob"], &[])?;
                Credited::Transfer { leg }
            } else {
                p.taxed = Some(taxed(v, &reference, &e)?);
                Credited::Taxed
            };
            p.entry = Some(e);
            Ok(of)
        }
        (false, true) => {
            if record != [[0; 32]; 3] {
                return Err("not an entry's record".into());
            }
            let own = ["taxWords", "nullifierWords", "spend"];
            only(v, CREDIT_WORDS, &[&own[..], &of_ref].concat())?;
            spend(v, &n, &reference, p, y)
        }
        (both, _) => Ok(Credited::Unresolved {
            word: reference,
            both,
        }),
    }
}

/// `abi.encode(uint256(n))`: a mapping key of a value type.
fn abi_u64(n: u64) -> W {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

// ------------------------------------------------------------------ prepare, run

/// A command whose words are parsed, checked and bound to the reader; [`run`] uses the key.
pub struct Prepared {
    cmd: &'static str,
    /// The caller fields (the words removed).
    fields: Map<String, Value>,
    chain_id: u64,
    chain_uid: W,
    token: [u8; 20],
    account: Option<Account>,
    entry: Option<Entry>,
    credit: Option<Credit>,
    link: Option<PoolLink>,
    deposit: Option<PoolDeposit>,
    taxed: Option<Taxed>,
    pool_taxed: Option<PoolTaxed>,
    read_by: Option<ReadBy>,
    second: Option<Second>,
    second_read: Option<SecondRead>,
    pay_id: Option<W>,
    credited: Option<Credited>,
    /// `kemPkPayee`, `kemPkTax`: the recipients' KEM keys at the recorded versions, as `paymentKemAt` gives them.
    kem_pks: [Option<Vec<u8>>; 2],
    y_aud: G<B>,
}

impl Prepared {
    pub fn cmd(&self) -> &'static str {
        self.cmd
    }
    pub fn account(&self) -> Option<&Account> {
        self.account.as_ref()
    }
    pub fn entry(&self) -> Option<&Entry> {
        self.entry.as_ref()
    }
    pub fn credit(&self) -> Option<&Credit> {
        self.credit.as_ref()
    }
    pub fn pool_link(&self) -> Option<&PoolLink> {
        self.link.as_ref()
    }
    pub fn pool_deposit(&self) -> Option<&PoolDeposit> {
        self.deposit.as_ref()
    }
    /// Where the words are of.
    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }
    pub fn chain_uid(&self) -> W {
        self.chain_uid
    }
    pub fn token(&self) -> [u8; 20] {
        self.token
    }
    pub fn taxed(&self) -> Option<&Taxed> {
        self.taxed.as_ref()
    }
    /// What the credit of a `receivedCredit` prepared is.
    pub fn credited(&self) -> Option<&Credited> {
        self.credited.as_ref()
    }
    /// The second auditor of the entry read, `None` without one: whom a payee's payment named (SAU-0042).
    pub fn second(&self) -> Option<&Second> {
        self.second.as_ref()
    }
    /// The reference of a payment to the reader (`receivedCredit`, `poolCredit`, `poolTaxed`) with a second auditor, 0 when the payer gave
    /// none; `None` without a second auditor.
    pub fn second_pay_id(&self) -> Option<W> {
        self.pay_id
    }
    /// The entry of a `secondAuditorRead` or `secondAuditorDisclose` prepared, every condition of SAU-0040 held.
    pub fn second_read(&self) -> Option<&SecondRead> {
        self.second_read.as_ref()
    }
    /// The payment a `poolTaxed` or `poolTaxedCopies` prepared names.
    pub fn pool_taxed(&self) -> Option<&PoolTaxed> {
        self.pool_taxed.as_ref()
    }
}

/// `cmd` of [`COMMANDS`] on `v` for the reader with public key `y` (UA `ua_of(y)`): every field on the allow-list, the
/// location checked, the words parsed and checked, the leg and the role bound to `y`, the ciphertexts rebuilt. Public data
/// only: the key is not touched.
pub fn prepare(cmd: &str, v: &Value, y: &G<B>) -> R<Prepared> {
    let p = prepared(cmd, v, y);
    if cmd == "secondAuditorDisclose" {
        // a requester learns no cause (SAU-0050)
        return p.map_err(|_| aud2_state::NO_DISCLOSURE.into());
    }
    p
}

fn prepared(cmd: &str, v: &Value, y: &G<B>) -> R<Prepared> {
    let cmd = *COMMANDS
        .iter()
        .find(|c| **c == cmd)
        .ok_or("unknown command")?;
    let o = v.as_object().ok_or("a JSON object expected")?;
    if let Some(k) = o.keys().find(|k| !allowed(cmd, k)) {
        return Err(format!("`{k}` is not a field of `{cmd}`"));
    }
    if o.get("curve")
        .is_some_and(|c| c.as_str() != Some("bls12381"))
    {
        return Err("curve must be bls12381".into());
    }
    if !FAMILIES.contains(
        &get(v, "family")?
            .as_str()
            .ok_or("`family` must be a string")?,
    ) {
        return Err("no layout parser for this family".into());
    }
    u64f(v, "block")?;
    if wordf(v, "psid")? != proof_system_id::<B>() {
        return Err("`psid` is not this prover's".into());
    }
    let ua = ua_of::<B>(y);
    if wordf(v, "ua")? != ua {
        return Err("`ua` is not the reader's".into());
    }
    let chain_id = u64f(v, "chainId")?;
    let chain_uid = wordf(v, "chainUid")?;
    let token: [u8; 20] = hexb(get(v, "token")?)?
        .try_into()
        .map_err(|_| "`token` is 20 bytes")?;
    let mut p = Prepared {
        cmd,
        fields: o
            .iter()
            .filter(|(k, _)| !WORDS.contains(&k.as_str()))
            .map(|(k, x)| (k.clone(), x.clone()))
            .collect(),
        chain_id,
        chain_uid,
        token,
        account: None,
        entry: None,
        credit: None,
        link: None,
        deposit: None,
        taxed: None,
        pool_taxed: None,
        read_by: None,
        second: None,
        second_read: None,
        pay_id: None,
        credited: None,
        kem_pks: [None, None],
        y_aud: G::<B>::default(),
    };
    if reads_an_entry(cmd) && cmd != "receivedCredit" {
        p.second = second(v)?;
    }
    match cmd {
        "openMemo" | "recoverTransfer" | "openDisclosure" | "taxedSent" => {
            let e = entry(v, chain_id, &chain_uid, &token)?;
            if cmd != "openDisclosure" && e.from != ua {
                return Err("a sender's command reads the reader's own entries".into());
            }
            if cmd == "openMemo" && e.memo.is_none() {
                return Err("no memo: not a commit-reveal entry".into());
            }
            if cmd == "recoverTransfer" || cmd == "taxedSent" {
                p.y_aud = entry_auditor_key(v, &e)?;
            }
            if cmd == "taxedSent" {
                let t = taxed(v, &e.entry_ref, &e)?;
                let pk = |k: &str| v.get(k).filter(|x| !x.is_null()).map(hexb).transpose();
                p.kem_pks = [pk("kemPkPayee")?, pk("kemPkTax")?];
                p.taxed = Some(t);
            }
            if cmd == "openDisclosure" {
                let j = usize::try_from(u64f(v, "index")?).map_err(|_| "`index`")?;
                let leg = e.leg(j)?;
                match get(v, "kind")?.as_str() {
                    Some("receiver") if leg[0] == *y => {}
                    Some("auditor") => {
                        // the entry's own auditor (its record's key), checked against this reader's key before any key
                        // use: another auditor, and one of another epoch, is refused here (ABS-0008; set-auditor spec §9)
                        let modes = wordf(v, "modes")?;
                        p.y_aud = entry_auditor_key(v, &e)?;
                        if field_u64(&modes, "auditorMode")? == 0
                            || p.y_aud != *y
                            || leg[3] == G::<B>::default()
                        {
                            return Err("not the auditor of this leg".into());
                        }
                    }
                    _ => return Err("not the receiver of this leg".into()),
                }
            }
            p.entry = Some(e);
        }
        "auditorRead" => {
            let e = entry(v, chain_id, &chain_uid, &token)?;
            p.read_by = Some(read_by(v, &e, y, &crate::pool::h_pool(&chain_uid, &token))?);
            p.entry = Some(e);
        }
        "receivedCredit" => {
            p.credited = Some(credited(v, &mut p, y)?);
            if p.second.is_some() && p.pay_id.is_none() {
                let taxed = p.taxed.as_ref().map(|t| t.entry.pay_id);
                p.pay_id = taxed.or(p.pool_taxed.as_ref().map(|t| t.pay_id));
            }
        }
        "secondAuditorRead" | "secondAuditorDisclose" => {
            let at = token_at(&p);
            let r = aud2_state::second_read(v, &at, y)?;
            if cmd == "secondAuditorDisclose" {
                aud2_state::copy_on(&r, v)?;
            }
            p.second_read = Some(r);
        }
        "poolTaxed" => {
            let t = pool_taxed(v, &wordf(v, "nf")?, p.second.as_ref(), y, true)?;
            p.pay_id = p.second.map(|_| t.pay_id);
            p.pool_taxed = Some(t);
        }
        "poolTaxedCopies" => {
            let t = pool_taxed(v, &wordf(v, "nf")?, p.second.as_ref(), y, true)?;
            if p.second.is_some_and(|s| !s.state_copy) {
                return Err("no copy for the state's auditor".into());
            }
            if t.auditor_on {
                let current = field_u64(&wordf(v, "modes")?, "auditorEpoch")?;
                if auditor_key_at(v, t.key_epoch.into(), current)? != *y {
                    return Err("not this auditor's epoch".into());
                }
            }
            p.pool_taxed = Some(t);
        }
        "poolCredit" => {
            let c = credit(v, p.second.as_ref(), y)?;
            match p.second {
                Some(_) => p.pay_id = Some(aud2_state::pay_id(v, &c.nf)?),
                None => only(v, &["payIdWords"], &[])?,
            }
            p.credit = Some(c);
        }
        "poolLink" => p.link = Some(pool_link(v, p.second.as_ref(), y)?),
        "poolDeposit" => p.deposit = Some(pool_deposit(v, chain_id, &chain_uid, &token, y)?),
        _ => {
            // ABS-0001: a payment with the copy names its auditor (the prover checks the two fields against the key)
            if v.get("yAud").is_some_and(|x| !x.is_null())
                && opt_fixed::<32>(v, "auditorUA")? == [0; 32]
            {
                return Err(
                    "`auditorUA` must name the auditor of `yAud` (AuditorNotListed)".into(),
                );
            }
            p.account = Some(account(v, &ua)?);
        }
    }
    Ok(p)
}

/// An auditor copy's amount within the caller's bound.
pub(crate) fn amount_of_copy(ct: &Ciphertext<B>, k: &ZetherKey<B>, f: &Value) -> R<u64> {
    amount_of(ct, k, f, BsgsParams::for_target())
}

fn amount_of(ct: &Ciphertext<B>, k: &ZetherKey<B>, v: &Value, d: BsgsParams) -> R<u64> {
    let bp = bsgs_params::<B>(v, d)?;
    cached_table::<B>(bp.table_bits)
        .map_err(|e| e.to_string())?
        .decrypt(ct, &k.x, bp.bound_bits)
        .map_err(|e| e.to_string())
}

/// An auditor copy's `{amount}`, or `{aboveBound}` when the device's search ends without one (the record is kept).
pub(crate) fn amount_bounded(ct: &Ciphertext<B>, k: &ZetherKey<B>, f: &Value) -> R<Value> {
    match amount_of(ct, k, f, BsgsParams::for_target()) {
        Ok(w) => Ok(json!({"amount": w.to_string()})),
        Err(e) if e == crate::ZError::DecryptBound.to_string() => Ok(json!({"aboveBound": true})),
        Err(e) => Err(e),
    }
}

/// `auditorRead`'s answer: every leg's amount from its auditor copy, or that it is above the bound; a leg is never filled from
/// another or from the tax rule. A leg's `toUA` is its stored key's; null for the leg of a hidden deposit into the pool.
fn auditor_read(p: &Prepared, by: &ReadBy, k: &ZetherKey<B>, f: &Value) -> R<Value> {
    let e = p.entry.as_ref().ok_or("no words")?;
    let sink = crate::pool::h_pool(&p.chain_uid, &p.token);
    let (mut uas, mut legs) = (Vec::new(), Vec::new());
    for j in 0..e.m {
        let [y_t, _, _, c, d] = e.leg(j)?;
        // a hidden deposit's one leg pays the token's pool, which is no account
        let ua = (y_t != sink).then(|| hx(&ua_of::<B>(&y_t)));
        let mut leg = amount_bounded(&Ciphertext { c, d }, k, f)?;
        leg["toUA"] = json!(ua);
        uas.push(ua);
        legs.push(leg);
    }
    let tax = by.tax.as_ref().map(|t| {
        json!({"taxClass": t.tax_class, "payer": hx(&t.from_ua), "payee": uas.first(), "taxAccount": uas.get(1),
            "feePayee": uas.get(2), "payId": hx(&t.pay_id)})
    });
    Ok(
        json!({"entryRef": hx(&e.entry_ref), "fromUA": hx(&e.from), "sendCounter": e.send_counter, "single": e.single,
        "auditor": {"ua": hx(&k.ua()), "epoch": by.epoch}, "legs": legs, "tax": tax}),
    )
}

/// [`prepare`]'s command with the key `k` (the holder's or the auditor's): its JSON answer.
pub fn run<Rn: RngCore + CryptoRng>(p: &Prepared, k: &ZetherKey<B>, rng: &mut Rn) -> R<Value> {
    if p.cmd == "receivedCredit" {
        return Err("a received credit is read by `credit_amount` and `taxed_credit`".into());
    }
    let f = Value::Object(p.fields.clone());
    let chain = |m: &mut Map<String, Value>| {
        m.insert("curve".into(), json!("bls12381"));
        m.insert("chainId".into(), json!(p.chain_id));
        m.insert("chainUid".into(), json!(hx(&p.chain_uid)));
        m.insert("token".into(), json!(hx(&p.token)));
    };
    if let Some(a) = &p.account {
        let counters = json!({"accSeq": a.acc_seq, "pendingSeq": a.pending_seq, "lastRolledPendingSeq": a.last_rolled_pending_seq,
            "sendCounter": a.send_counter});
        return match p.cmd {
            "balance" => Ok(
                json!({"amount": amount_of(&a.acc, k, &f, BsgsParams::for_target())?.to_string(), "state": counters}),
            ),
            "pendingBalance" => Ok(
                json!({"amount": amount_of(&a.pending, k, &f, BsgsParams::MOBILE)?.to_string(), "state": counters}),
            ),
            "checkBalance" => {
                // the holder's own cached balance (its sealed box), at the words' `accSeq`, against the rebuilt `acc`
                let (b, seq) = open_cache_entry(k, get(&f, "cacheBox")?, &p.token)?;
                let ok = seq == a.acc_seq
                    && check_balance(&a.acc, &k.x, b).map_err(|e| e.to_string())?;
                Ok(json!({"ok": ok, "state": counters}))
            }
            _ => {
                let mut m = p.fields.clone();
                m.remove("cacheBox");
                let b = balance_of(p, a, k)?;
                m.insert("balance".into(), json!(b.to_string()));
                for x in BSGS {
                    m.remove(*x);
                }
                chain(&mut m);
                m.insert("acc".into(), ct_json::<B>(&a.acc));
                m.insert("sendCounter".into(), json!(a.send_counter));
                m.insert("accSeq".into(), json!(a.acc_seq));
                let raw = Value::Object(m);
                let gens = Gens::<B>::new();
                match p.cmd {
                    "proveTransfer" => prove_transfer_with::<B, _>(&gens, Some(k), &raw, rng),
                    "proveTransferMulti" => {
                        prove_transfer_multi_with::<B, _>(&gens, Some(k), &raw, rng)
                    }
                    _ => prove_burn_with::<B, _>(&gens, Some(k), &raw, rng),
                }
            }
        };
    }
    if let Some(c) = &p.credit {
        let w = amount_of(&c.ct, k, &f, BsgsParams::for_target())?;
        return Ok(json!({"nf": hx(&c.nf), "keyEpoch": c.key_epoch, "amount": w.to_string()}));
    }
    if let Some(l) = &p.link {
        // the link's label: `[label]G == C_a − x·D_a` (the product through `secret_mul`); the copy's `w` within the bound
        let mut out = json!({"nf": hx(&l.nf), "link": null, "credit": null});
        if let Some(r) = &l.link {
            let m = r.ct.c - secret_mul::<B>(&r.ct.d, &k.x).map_err(|e| e.to_string())?;
            let label = l.labels.iter().find(|(_, g)| *g == m).map(|(w, _)| hx(w));
            out["link"] = json!({"keyEpoch": r.key_epoch, "label": label});
        }
        if let Some(r) = &l.copy {
            out["credit"] = amount_bounded(&r.ct, k, &f)?;
            out["credit"]["keyEpoch"] = json!(r.key_epoch);
        }
        return Ok(out);
    }
    if let Some(d) = &p.deposit {
        let copy = d
            .copy
            .as_ref()
            .map(|ct| amount_bounded(ct, k, &f))
            .transpose()?;
        return Ok(json!({"label": hx(&d.label), "copy": copy}));
    }
    if let Some(t) = &p.pool_taxed {
        // the reader's own leg, or every leg's copy: never a sum of them
        let mut out = json!({"nf": hx(&t.nf), "keyEpoch": t.key_epoch});
        if p.cmd == "poolTaxed" {
            let [c, d, ..] = t.leg.and_then(|j| t.legs.get(j)).ok_or("no leg")?;
            let w = amount_of(
                &Ciphertext { c: *c, d: *d },
                k,
                &f,
                BsgsParams::for_target(),
            )?;
            out["amount"] = json!(w.to_string());
        } else if t.auditor_on {
            let copy = |l: &[G<B>; 4]| amount_bounded(&Ciphertext { c: l[2], d: l[3] }, k, &f);
            out["copies"] = t.legs.iter().map(copy).collect::<R<Vec<_>>>()?.into();
        }
        return Ok(out);
    }
    if let Some(r) = &p.second_read {
        let at = token_at(p);
        if p.cmd == "secondAuditorRead" {
            return aud2_state::read(r, k, &f);
        }
        return aud2_state::disclose(r, &at, k, &f, rng).map_err(|e| {
            // a fault of the device is no answer about the copy
            if crate::device_fault(&e).is_some() {
                e
            } else {
                aud2_state::NO_DISCLOSURE.into()
            }
        });
    }
    let e = p.entry.as_ref().ok_or("no words")?;
    if let Some(by) = &p.read_by {
        return auditor_read(p, by, k, &f);
    }
    let mut m = Map::new();
    chain(&mut m);
    m.insert("entry".into(), json!(hx(&e.built_record()?)));
    m.insert("sendCounter".into(), json!(e.send_counter));
    if let Some(memo) = &e.memo {
        m.insert("memo".into(), json!(hx(memo)));
    }
    match p.cmd {
        "openMemo" => open_memo_with::<B>(Some(k), &Value::Object(m)),
        "recoverTransfer" | "taxedSent" => {
            for x in BSGS {
                if let Some(b) = p.fields.get(*x) {
                    m.insert((*x).into(), b.clone());
                }
            }
            if p.y_aud != G::<B>::default() {
                m.insert(
                    "yAud".into(),
                    json!(hx(&crate::curve::encode_point::<B>(&p.y_aud))),
                );
            }
            let mut out = recover_transfer_with::<B, _>(Some(k), &Value::Object(m), rng)?;
            if let Some(s) = &e.second {
                aud2_state::recovered(p, e, s, k, &mut out)?;
            }
            Ok(out)
        }
        _ => {
            let j = u64f(&f, "index")?;
            let [y_t, c_out, d_out, c_aud, d_aud] =
                e.leg(usize::try_from(j).map_err(|_| "`index`")?)?;
            let (kind, ct) = match get(&f, "kind")?.as_str() {
                Some("auditor") => (OpeningKind::Auditor, Ciphertext { c: c_aud, d: d_aud }),
                _ => (OpeningKind::ReceiverX, Ciphertext { c: c_out, d: d_out }),
            };
            let amount = amount_of(&ct, k, &f, BsgsParams::for_target())?;
            let leg = schnorr::Entry {
                chain_id: p.chain_id,
                chain_uid: p.chain_uid,
                token: p.token,
                entry_ref: e.entry_ref,
                index: j,
                y_t,
                c_out,
                d_out,
                y_a: p.y_aud,
                c_aud,
                d_aud,
            };
            let opening = schnorr::open_chaum_pedersen(&leg, amount, kind, k, rng)
                .map_err(|e| e.to_string())?;
            Ok(
                json!({"kind": kind as u8, "amount": amount.to_string(), "entryRef": hx(&e.entry_ref), "opening": hx(&opening)}),
            )
        }
    }
}

fn token_at(p: &Prepared) -> TokenAt {
    TokenAt {
        chain_id: p.chain_id,
        chain_uid: p.chain_uid,
        token: p.token,
    }
}

/// Whether the `tableBits` / `boundBits` of `v` are ones a table is made for: the caller's own setting, no word of the chain, so
/// that a reader of many records refuses the call by it and no record.
pub fn device_bits(v: &Value) -> R<()> {
    bsgs_bits(v, BsgsParams::MOBILE).map(drop)
}

/// The amount of the credit a `receivedCredit` prepared names: a public one as its record has it, the reader's own leg or credit
/// decrypted, never another. `None`: an unresolved word.
pub fn credit_amount(p: &Prepared, k: &ZetherKey<B>) -> R<Option<u64>> {
    let of = p.credited().ok_or("not a received credit")?;
    let leg = |[_, c, d, ..]: [G<B>; 5]| Ciphertext { c, d };
    let ct = match of {
        Credited::Shield { amount, .. }
        | Credited::PoolPublic { amount, .. }
        | Credited::PoolRagequit { amount, .. } => return Ok(Some(*amount)),
        Credited::Unresolved { .. } => return Ok(None),
        Credited::Taxed => return taxed_credit(p, k).map(|c| Some(c.amount)),
        Credited::Transfer { leg: j } => leg(p.entry().ok_or("no words")?.leg(*j)?),
        Credited::PoolHidden => p.credit().ok_or("no words")?.ct,
        Credited::PoolTaxed => {
            let t = p.pool_taxed().ok_or("no words")?;
            let [c, d, ..] = *t.leg.and_then(|j| t.legs.get(j)).ok_or("no leg")?;
            Ciphertext { c, d }
        }
    };
    let f = Value::Object(p.fields.clone());
    amount_of(&ct, k, &f, BsgsParams::for_target()).map(Some)
}

/// The taxed payment a `receivedCredit` prepared names, its own leg decrypted and nothing else ([`TaxedCredit`]).
pub fn taxed_credit(p: &Prepared, k: &ZetherKey<B>) -> R<TaxedCredit> {
    let (Some(Credited::Taxed), Some(t), Some(e)) = (&p.credited, &p.taxed, &p.entry) else {
        return Err("not a taxed payment's credit".into());
    };
    let bp = bsgs_params::<B>(&Value::Object(p.fields.clone()), BsgsParams::for_target())?;
    tax_state::read_taxed_credit(
        k,
        &token_at(p),
        &e.entry_ref,
        &t.entry,
        &e.built_record()?,
        bp,
    )
    .map_err(|e| e.to_string())
}

/// The sender's own reference in an envelope of its payment.
#[derive(Clone, PartialEq, Eq)]
pub enum SentReference {
    /// The payment has no envelope for this role.
    NoEnvelope,
    /// The envelope does not open with the recipient's key at the recorded version (ZTX-0005: replaced by a reorganisation, or not
    /// read): nothing is known of its `payNo`.
    Unavailable,
    Opened(PayRef),
}

/// The sender's own taxed payment, from its words and its key.
#[derive(Clone, PartialEq, Eq)]
pub struct TaxedSent {
    pub entry_ref: W,
    pub entry: TaxedEntry,
    /// As [`Entry::versions`].
    pub versions: [u16; 3],
    pub payee: W,
    pub tax_account: W,
    pub fee_payee: Option<W>,
    pub net: u64,
    pub tax: u64,
    /// 0 without a fee leg.
    pub hidden_fee: u64,
    /// By role.
    pub references: [SentReference; 2],
    /// The payment's second auditor, whose copy the record was rebuilt with; `None` for one without.
    pub second: Option<Second>,
}

/// The payment a `taxedSent` prepared names: every amount and party as [`run`]'s `recoverTransfer` rebuilds the record from the
/// sender's key, and each envelope re-opened under its `seedPay`.
pub fn taxed_sent<Rn: RngCore + CryptoRng>(
    p: &Prepared,
    k: &ZetherKey<B>,
    rng: &mut Rn,
) -> R<TaxedSent> {
    let (Some(t), Some(e), "taxedSent") = (&p.taxed, &p.entry, p.cmd) else {
        return Err("a sent payment reads the words of `taxedSent`".into());
    };
    let out = run(p, k, rng)?;
    let legs = get(&out, "legs")?.as_array().ok_or("legs")?;
    let leg = |j: usize| -> R<(W, u64)> {
        let l = legs.get(j).ok_or("legs")?;
        let amount = get(l, "amount")?.as_str().and_then(|a| a.parse().ok());
        Ok((wordf(l, "toUA")?, amount.ok_or("amount")?))
    };
    let ((payee, net), (tax_account, tax)) = (leg(0)?, leg(1)?);
    let fee = t.entry.fee_leg.then(|| leg(2)).transpose()?;
    let record = e.built_record()?;
    let reference = |role: Role| {
        let i = role as usize;
        let Some((version, bytes)) = &t.envelopes[i] else {
            return SentReference::NoEnvelope;
        };
        let kem_pk = p.kem_pks[i].as_deref().unwrap_or_default();
        tax_state::reopen(
            k,
            &token_at(p),
            &t.entry,
            &record,
            role,
            *version,
            kem_pk,
            bytes,
        )
        .map_or(SentReference::Unavailable, SentReference::Opened)
    };
    Ok(TaxedSent {
        entry_ref: e.entry_ref,
        entry: t.entry.clone(),
        versions: e.versions,
        payee,
        tax_account,
        fee_payee: fee.map(|f| f.0),
        net,
        tax,
        hidden_fee: fee.map_or(0, |f| f.1),
        references: [reference(Role::Payee), reference(Role::TaxAccount)],
        second: p.second,
    })
}

/// A debit's balance: the holder's cache box entry at the words' `accSeq`, else BSGS of the rebuilt `acc`.
fn balance_of(p: &Prepared, a: &Account, k: &ZetherKey<B>) -> R<u64> {
    let f = Value::Object(p.fields.clone());
    if let Some(bx) = p.fields.get("cacheBox") {
        let (b, seq) = open_cache_entry(k, bx, &p.token)?;
        if seq == a.acc_seq {
            return Ok(b);
        }
    }
    amount_of(&a.acc, k, &f, BsgsParams::for_target())
}

/// zether-pool L3 Task 16: the debited account and its balance for a builder outside this module (the pool deposit's
/// transfer, whose two steps `ua-rs`'s facade runs around the statement digest): `p` prepared as `checkBalance` (the
/// location, the account words, the cache box, the BSGS bounds), the balance as a debit's ([`run`]'s). Never returned to a caller of a
/// command.
pub fn debit(p: &Prepared, k: &ZetherKey<B>) -> R<(Account, u64)> {
    let a = match (&p.account, p.cmd) {
        (Some(a), "checkBalance") => a,
        _ => return Err("a debit reads the account words of `checkBalance`".into()),
    };
    Ok((a.clone(), balance_of(p, a, k)?))
}

/// zether.js `CACHE_INFO` and the AAD of `sealBalanceCache` on BLS12-381.
const CACHE_INFO: &[u8] = b"scaas-zether-balance-cache-v1";
const CACHE_AAD: &[u8] = b"zether-cache:bls12381";

/// Unpadded base64url (the box's `iv` and `ct`).
fn b64url(s: &str) -> R<Vec<u8>> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => Ok(c - b'A'),
        b'a'..=b'z' => Ok(c - b'a' + 26),
        b'0'..=b'9' => Ok(c - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err("not base64url".to_string()),
    };
    let (mut out, mut acc, mut n) = (Vec::new(), 0u32, 0);
    for c in s.bytes() {
        acc = (acc << 6) | u32::from(val(c)?);
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((acc >> n) as u8);
        }
    }
    Ok(out)
}

/// The holder's entry `<UA>:<token>` (lowercase `0x` hex) of its sealed balance-cache box `{iv, ct}` (clientkeys
/// `sealBalanceCache`: AES-256-GCM under `HKDF-SHA256(x, no salt, "scaas-zether-balance-cache-v1", 32)`, AAD
/// `zether-cache:bls12381`): `(balance, accSeq)`. A box that does not open under `k`, or holds no such entry, is refused. No
/// outsider can make a box that opens (T15l, Fable P3-1: the balance hint is the holder's own, never a caller's number).
pub fn open_cache_entry(k: &ZetherKey<B>, bx: &Value, token: &[u8; 20]) -> R<(u64, u64)> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    if bx.as_object().is_none_or(|o| o.len() != 2) {
        return Err("the cache box is {iv, ct}".into());
    }
    let field = |f: &str| {
        b64url(
            get(bx, f)?
                .as_str()
                .ok_or("the cache box's fields are base64url")?,
        )
    };
    let iv: [u8; 12] = field("iv")?.try_into().map_err(|_| "a 12-byte iv")?;
    let x = zeroize::Zeroizing::new(crate::curve::encode_scalar::<B>(&k.x));
    let mut ck = zeroize::Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<sha2::Sha256>::new(None, &x[..])
        .expand(CACHE_INFO, &mut ck[..])
        .map_err(|_| "hkdf")?;
    let pt = zeroize::Zeroizing::new(
        aes_gcm::Aes256Gcm::new_from_slice(&ck[..])
            .map_err(|_| "aes")?
            .decrypt(
                &aes_gcm::Nonce::from(iv),
                Payload {
                    msg: &field("ct")?,
                    aad: CACHE_AAD,
                },
            )
            .map_err(|_| "the cache box does not open under this key")?,
    );
    let entries: Value =
        serde_json::from_slice(&pt).map_err(|_| "the cache entries are not JSON")?;
    let e = entries
        .get(format!("{}:{}", hx(&k.ua()), hx(token)))
        .ok_or("no entry for this key's UA and token")?;
    let n = |f: &str| match &e[f] {
        Value::String(s) => s.parse::<u64>().map_err(|_| format!("cache `{f}`")),
        x => x.as_u64().ok_or(format!("cache `{f}`")),
    };
    Ok((n("balance")?, n("accSeq")?))
}

/// [`prepare`]'s `balance` (`acc`) or `pendingBalance` (`pending`) by BSGS on the caller's own table (public data; e.g.
/// `zether-read-balance --table-file`), bound `2^bound_bits`.
pub fn amount_with_table(
    p: &Prepared,
    k: &ZetherKey<B>,
    t: &BsgsTable<B>,
    bound_bits: u32,
) -> R<u64> {
    let a = p.account.as_ref().ok_or("not an account command")?;
    let ct = match p.cmd {
        "balance" => &a.acc,
        "pendingBalance" => &a.pending,
        _ => return Err("not a balance command".into()),
    };
    t.decrypt(ct, &k.x, bound_bits).map_err(|e| e.to_string())
}

/// [`prepare`] then [`run`]: `cmd` on the words of `v` with the key `k`.
pub fn call_with_key<Rn: RngCore + CryptoRng>(
    cmd: &str,
    v: &Value,
    k: &ZetherKey<B>,
    rng: &mut Rn,
) -> R<Value> {
    run(&prepare(cmd, v, &k.y)?, k, rng)
}

#[cfg(test)]
mod tests {
    /// CLI-SDK-0002: a credit prints its kind, never the nullifier, label or word that says which record is the reader's.
    #[test]
    fn a_credit_prints_its_kind_alone() {
        use super::Credited;
        let (w, amount) = ([0xe7; 32], 7);
        let of = [
            Credited::Shield {
                payer: w,
                amount,
                block: 7,
            },
            Credited::PoolPublic {
                nullifier: w,
                amount,
            },
            Credited::PoolRagequit {
                nullifier: w,
                amount,
                deposit_index: 7,
                label: w,
            },
            Credited::Unresolved {
                word: w,
                both: true,
            },
        ];
        assert_eq!(
            format!("{of:?}"),
            "[Shield, PoolPublic, PoolRagequit, Unresolved]"
        );
    }

    #[test]
    fn b64url_decodes() {
        assert_eq!(super::b64url("AQIDBA").unwrap(), [1, 2, 3, 4]);
        assert!(super::b64url("AQ=").is_err());
    }
}
