// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The amount of a debit's leg, checked by the holder of the debited key (CLI-SGN-0089; CTR-PQZ-0019). For a wallet that is shown a
//! debit it did not build: an `msig`'s cosigner. A leg is op 1's one leg or leg `j` of op 7's `M`. Its
//! callers are the pool's step 1 and [`super::cosign`]: an `msig`'s op 1 and op 7.
//!
//! The leg's randomness is derived again from `seed_enc` (the key's seed, the debit's location and salt), the digits are read
//! from `v` less that encryption of zero, and the leg encrypted again must be `u` and `v` byte for byte. **The secret key is applied
//! to no ciphertext** (ARCH-POS-0013). UNAUDITED.
use super::*;
use crate::facade::pqz_pool::Held;

/// A leg and what its encryption is made of: public words of one debit statement.
#[cfg_attr(feature = "vectors", derive(Clone, Copy))]
pub struct OwnLeg<'a> {
    /// The debit's `proofSystemId`.
    pub id: &'a Word,
    pub chain_uid: &'a Word,
    pub token: &'a [u8; 20],
    pub from_ua: &'a Word,
    /// The statement's `sendCounter` word whole (CTR-PQZ-0019: no width conversion).
    pub send_counter: &'a Word,
    pub salt: &'a [u8; 16],
    /// The key debited.
    pub pk_f: &'a [u8],
    /// The leg's recipient's.
    pub pk_t: &'a [u8],
    /// Whether the debit carries auditor copies.
    pub aud: bool,
    /// Op 7: `(M, j)`; op 1: `None`.
    pub multi: Option<(usize, usize)>,
    /// `u` of the leg's group (op 1: the debit's), and the leg's `v`.
    pub u: &'a [u8],
    pub v: &'a [u8],
}

/// An amount this module recovered from a leg: made nowhere else.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CheckedAmount(u64);

/// Prints no amount (row 16's class): a log line of a cosigner's review must not tell the group's hidden amount.
impl core::fmt::Debug for CheckedAmount {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CheckedAmount(..)")
    }
}

impl CheckedAmount {
    /// `amount` as a split leg of this key gave it ([`split_leg_opened`]).
    pub(super) fn read(amount: u64) -> Self {
        Self(amount)
    }
    pub fn get(self) -> u64 {
        self.0
    }
}

/// The two verdicts on a leg.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegCheck {
    Checked(CheckedAmount),
    /// The leg is not this key's encryption under the debit's own location and salt: nothing to be approved. Checked: `u` and `v`
    /// are what the seed makes there for the amount read. Not checked: that the statement is fresh (its `sendCounter` the
    /// account's current one): an earlier debit's location, salt and `u` with `v` moved by a multiple of `Δ` is `Checked` as
    /// another amount (review F1, OA-2). So the verdict and its kind are for the key holder's review alone, never told to the
    /// proposal's source; a caller that knows the account's `sendCounter` compares it first.
    Refused,
}

impl PqzKey {
    /// The amount of `l`, under this key's own lease. An `Err` is no verdict on the leg, never to be shown as one: `KeyRevoked` or
    /// another fault of the store or the library, or `Argument` / `PqzSetMismatch` for a question this key cannot answer (another
    /// key or version debited, a recipient's key that is none, no such leg, another parameter set).
    pub(crate) fn leg_amount(&self, l: &OwnLeg<'_>) -> Result<LegCheck> {
        if l.pk_f != self.pk {
            return Err(Error::Argument);
        }
        let _lease = Held::new(self.lease());
        Ok(match self.leg_opened(l)? {
            Some((amount, _)) => LegCheck::Checked(CheckedAmount(amount)),
            None => LegCheck::Refused,
        })
    }

    /// The number an auditor link's ciphertext `ct` (64-bit lanes) encrypts to this key (PQP-0036), on a token whose precompile
    /// verified its proof: `auditRead`'s flow, the ciphertext rebuilt from the link record's words by the one caller,
    /// [`PqzKey::pool_link_read`].
    pub(crate) fn landed_link(&self, ct: &[u8]) -> Result<u64> {
        let ct: &[u8; CT_BYTES] = ct.try_into().map_err(|_| Error::Argument)?;
        self.with_sk(|_, sk| value(pqzl::try_dec_win(&sk.0.s, ct, 0)))
    }

    /// The amount and the randomness of `l`, `None` when it does not compare; under a lease its caller holds.
    pub(super) fn leg_opened(&self, l: &OwnLeg<'_>) -> Result<Option<(u64, Wiped)>> {
        self.with_sk(|seed32, _| {
            let (uid, from) = (l.chain_uid, l.from_ua);
            let seed = seed_enc(seed32, uid, l.token, from, l.send_counter, l.salt)?;
            self.leg_opened_with(&Zeroizing::new(seed), l)
        })
    }

    /// [`PqzKey::leg_opened`] from the encryption's seed.
    pub(super) fn leg_opened_with(
        &self,
        seed: &[u8; 32],
        l: &OwnLeg<'_>,
    ) -> Result<Option<(u64, Wiped)>> {
        let mut words = [[0u8; 32]; DISC_WORDS];
        *words.get_mut(1).ok_or(Error::Argument)? = *l.id;
        let (enc, i) = self.sender_enc(seed, l.pk_t, l.aud, l.multi, &words, [0; 16])?;
        compared(enc, i, l.u, l.v)
    }
}

/// The amount `(u, v)` carries over the encryption of zero `enc`, whose leg is `i`, and that encryption; `None` when `(u, v)` is not
/// it with an amount added, byte for byte.
fn compared(enc: Wiped, i: usize, u: &[u8], v: &[u8]) -> Result<Option<(u64, Wiped)>> {
    let (amount, v_eq) = sender_amount(v, enc.0.vs.get(i).ok_or(Error::Argument)?);
    let same = enc.0.u[..].ct_eq(u) & v_eq;
    Ok(bool::from(same).then_some((amount, enc)))
}

/// [`PqzKey::leg_opened`] of an op 1 of the split relation, whose leg is encrypted apart from the sender's own under its leg seed
/// (CTR-PQZ-0040), to the recipient and, with the copy, the auditor: `seed_leg` that seed.
pub(super) fn split_leg_opened(
    seed_leg: &[u8; 32],
    pk_t: &[u8],
    aud: bool,
    u: &[u8],
    v: &[u8],
) -> Result<Option<(u64, Wiped)>> {
    // the randomness depends on the recipients' count alone ([`stand_in`])
    let auditor = aud.then(|| stand_in(1));
    let pks: Vec<_> = core::iter::once(pk_ref(pk_t)?).chain(&auditor).collect();
    let enc = answered(pqzl::try_enc_win(
        &pks,
        None,
        &vec![[0; 16]; pks.len()],
        seed_leg,
    ))?;
    compared(Wiped(enc), 0, u, v)
}

#[cfg(feature = "vectors")]
impl PqzKey {
    /// [`PqzKey::leg_amount`], for the tests.
    pub fn vectors_leg_amount(&self, l: &OwnLeg<'_>) -> Result<LegCheck> {
        self.leg_amount(l)
    }
}

/// Row 16's class (Codex P3-6, P5-2; review OC-2, OD-1, OE-2, F3): `Debug` of every type that holds a hidden amount prints no amount,
/// of either pool, whatever holds it. A distinctive amount, looked for in decimal and in hex.
#[cfg(test)]
mod debug_holds_no_amount {
    use super::*;
    use crate::facade::pqz_pool::{
        PqzPoolAmount, PqzPoolDomain, PqzPoolLine, PqzPoolPassShown, PqzPoolStep1Shown,
        PqzPoolStep1Terms,
    };

    const A: u64 = 0x1234_5678_9abc;

    fn none_in(what: &str, s: String) {
        let (dec, hex) = (A.to_string(), format!("{A:x}"));
        assert!(
            !s.contains(&dec) && !s.to_ascii_lowercase().contains(&hex),
            "{what}: {s}"
        );
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn debug_prints_no_hidden_amount() {
        let c = CheckedAmount(A);
        none_in("CheckedAmount", format!("{c:?}"));
        none_in("LegCheck", format!("{:?}", LegCheck::Checked(c)));
        let p = PqzPoolAmount::stated(A);
        none_in("PqzPoolAmount", format!("{p:?}"));
        none_in("PqzPoolLine", format!("{:?}", PqzPoolLine::Amount(p)));
        let pool = PqzPoolDomain {
            contract: [0; 20],
            chain_id: 1,
            chain_uid: [0; 32],
        };
        let terms = PqzPoolStep1Terms {
            pool,
            registry: [0; 20],
            depositor: [0; 32],
            amount: A,
            fee: 0,
            beneficiary: [0; 32],
            shield_in: 0,
            auditor: false,
            mode: Mode::Hash,
            verification: Verification::Precompile,
            envelope: [0; 32],
            valid_until_block: 0,
        };
        none_in("PqzPoolStep1Terms", format!("{terms:?}"));
        let lines = vec![PqzPoolLine::Amount(p)];
        let shown = PqzPoolStep1Shown {
            terms,
            payee: None,
            lines,
        };
        none_in("PqzPoolStep1Shown", format!("{shown:?}"));
        let payee = crate::wallet::PqzPoolPayee {
            recipient: [0; 32],
            kem_version: 1,
            kem_pk_hash: [0; 32],
            k: 1,
            a_k: [0; 8],
        };
        let pass = PqzPoolPassShown {
            payee,
            change: A,
            lines: vec![],
        };
        none_in("PqzPoolPassShown", format!("{pass:?}"));
        // the debit a scoped key opened, and a command's fields (B0's check, review P3s 1 and 3)
        let opened = crate::pqz3k::OpenedDebit {
            t: vec![1, 2, 3],
            balance: A,
        };
        none_in("OpenedDebit", format!("{opened:?}"));
        let enc = format!(r#"{{"pks": [], "values": [{A}]}}"#);
        let cmd = PqzCmd::from_json("enc", enc.as_bytes()).expect("an enc command parses");
        none_in("PqzCmd", format!("{cmd:?}"));
        // a deposit's payee, which no log line may link to it (review MC-1 / ME-1): the name alone
        let payee = crate::wallet::PqzPoolPayee {
            recipient: [0xA7; 32],
            kem_version: 1,
            kem_pk_hash: [0xA8; 32],
            k: 3,
            a_k: [A; 8],
        };
        assert_eq!(format!("{payee:?}"), "PqzPoolPayee");
        let e = crate::wallet::Expect::PqzPoolPublicDeposit {
            token: [0; 20],
            chain_id: 1,
            chain_uid: [0; 32],
            depositor: [0; 32],
            denomination: 1,
            creator: false,
            payee: Some(payee),
            batch: "0".into(),
            nonce: "1".into(),
            valid_until_block: 0,
        };
        none_in("Expect::PqzPoolPublicDeposit", format!("{e:?}"));
        let attested = crate::wallet::CustodyAttested {
            attestation: crate::wallet::CustodyAttestation {
                msig: [0; 32],
                member: [0; 32],
                role: 1,
                record_digest: [0; 32],
                signature: vec![],
            },
            record: serde_json::json!({"payee": {"k": A}}),
        };
        assert_eq!(format!("{attested:?}"), "CustodyAttested");
        // the payee too (OE-2): name alone
        assert_eq!(format!("{shown:?}"), "PqzPoolStep1Shown { .. }");
        let custody = crate::facade::pqz_pool::PqzPoolCustodyShown {
            msig: [0; 32],
            member: [0; 32],
            role: 1,
            payee: None,
        };
        assert_eq!(format!("{custody:?}"), "PqzPoolCustodyShown { .. }");
        let record = crate::facade::pqz_pool::PqzPoolVerifiedRecord::Deposit {
            digest: [0; 32],
            payee: None,
        };
        assert_eq!(format!("{record:?}"), "Deposit { .. }");
        #[cfg(feature = "zether")]
        zether_types();
    }

    /// S1-01: a recovery's and a scan's answer prints no word that ties two records to one wallet: no nullifier, deposit or
    /// position, of a line of two spends either. Each value is this wallet's; the names alone are printed.
    #[test]
    fn debug_of_a_wallets_answer_links_no_records() {
        use crate::facade::pqz_pool::{
            PqzPoolCarry, PqzPoolIdentity, PqzPoolKept, PqzPoolLineEnd, PqzPoolLineNote,
            PqzPoolRecovered, PqzPoolRecoveredLine, PqzPoolScanned, PqzPoolSpentNote,
        };
        let kept = PqzPoolKept {
            identity: PqzPoolIdentity::Deposit(1),
            mark: 1,
            entry: "entry".into(),
        };
        assert_eq!(format!("{kept:?}"), "PqzPoolKept { .. }");
        let scanned = PqzPoolScanned {
            notes: vec![],
            kept: vec![kept.clone()],
            unmatched: vec![PqzPoolIdentity::Leaf(2)],
            needs: vec![3],
        };
        assert_eq!(format!("{scanned:?}"), "PqzPoolScanned { .. }");
        let note = |n: u64| PqzPoolLineNote {
            position: Some(4),
            v: Some(A),
            beta: false,
            passed: false,
            k: 1,
            kem_version: 1,
            spent: Some(PqzPoolSpentNote {
                nullifier: [n; 8],
                kind: 1,
                w: Some(A),
                w_verified: true,
            }),
        };
        let line = PqzPoolRecoveredLine {
            deposit_no: 1,
            from: None,
            notes: vec![note(5), note(6)],
            end: PqzPoolLineEnd::Live,
            nullifier: Some([7; 8]),
            entry: Some(kept),
        };
        assert_eq!(format!("{line:?}"), "PqzPoolRecoveredLine { .. }");
        let out = PqzPoolRecovered {
            lines: vec![line],
            unmatched: vec![PqzPoolIdentity::Deposit(8)],
            carries: vec![PqzPoolCarry {
                position: 9,
                delivery_count: 10,
                next: 11,
            }],
        };
        assert_eq!(format!("{out:?}"), "PqzPoolRecovered { .. }");
        own_records();
        #[cfg(feature = "zether")]
        zether_answers();
    }

    /// `Debug` of each value is its type's name alone.
    macro_rules! alone {
        ($($t:ident $({ $($f:tt)* })?),+ $(,)?) => {
            $(assert_eq!(format!("{:?}", $t $({ $($f)* })?), concat!(stringify!($t), " { .. }"));)+
        };
    }

    /// The PQZ pool's other values that hold a deposit number, a leaf index, a nullifier or a salt of the wallet's own.
    fn own_records() {
        use crate::facade::pqz_pool::tree::{TreeFollow, TreePath, TREE_DEPTH};
        use crate::facade::pqz_pool::{
            Line, MemoId, PqzPoolDeliveryAt, PqzPoolDepositComplete, PqzPoolDepositWords,
            PqzPoolHiddenDeposit, PqzPoolIdentity, PqzPoolLineEnd, PqzPoolLineWords,
            PqzPoolLinkBuilt, PqzPoolLinkRecord, PqzPoolPublicDepositBuilt, PqzPoolResend,
            PqzPoolSender, PqzPoolStepARecord, PqzPoolTaxBuilt, PqzPoolTaxDeposits,
            PqzPoolTaxLanded, PqzPoolTaxLink, PqzPoolWaits, PqzPoolWithdrawBuilt, Spent,
        };
        let none = Vec::new;
        let sender = PqzPoolSender {
            relayer: [0; 20],
            fee_recipient: [0; 32],
            valid_until_block: 1,
        };
        let record = PqzPoolStepARecord {
            nullifier: [7; 8],
            salt: [8; 16],
            cw: [0; 8],
            w_memo: [0; 8],
            recipient: [0; 32],
        };
        assert_eq!(format!("{record:?}"), "PqzPoolStepARecord { .. }");
        let spent = Spent {
            chain_uid: [0; 32],
            token: [0; 20],
            nf: [7; 8],
            salt: [8; 16],
        };
        assert_eq!(format!("{spent:?}"), "Spent { .. }");
        alone!(
            PqzPoolTaxLink {
                sender,
                link_commit: [5; 8],
                deposit_no: 6
            },
            PqzPoolTaxLanded {
                record,
                fee_b: 0,
                auditor_epoch: 1,
                second_auditor: None
            },
            PqzPoolTaxDeposits {
                step_a_fees: 0,
                admitted: vec![(6, None)],
                own_ended: vec![6],
                foreign_ragequits: 0
            },
            PqzPoolLinkRecord {
                nullifier: [7; 8],
                salt: [8; 16],
                link_commit: [5; 8]
            },
            PqzPoolDeliveryAt {
                chain_uid: [0; 32],
                token: [0; 20],
                deposit_no: 6,
                kem_version: 1,
                kem_ct: none(),
                sealed_note: none(),
                commitment: None,
                leaf: Some([4; 8])
            },
            PqzPoolResend {
                chain_uid: [0; 32],
                token: [0; 20],
                deposit_no: 6,
                leaf_index: 4,
                kem_version: 1,
                kem_ct: none(),
                sealed_note: none()
            },
            PqzPoolLineWords {
                deposit_count: 9,
                deposit: (
                    6,
                    PqzPoolDepositWords {
                        commitment: [0; 8],
                        leaf_index: 4,
                        source: 1,
                        status: 2
                    }
                ),
                credit: None
            },
            TreeFollow {
                index: 4,
                leaf: None,
                siblings: [None; TREE_DEPTH]
            },
            TreePath {
                index: 4,
                leaf: [4; 8],
                siblings: [[0; 8]; TREE_DEPTH]
            },
        );
        // what a proving call answers: the entry's struct names the deposit or the nullifier
        let op = serde_json::json!({"depositNo": "6", "nullifier": "7", "salt": "8"});
        let (stmt, proof) = (none(), none());
        alone!(
            PqzPoolHiddenDeposit {
                stmt: none(),
                proof: none(),
                p: 1,
                own_tag: [0; 32],
                memo: none(),
                salt: [8; 16],
                commitment: [0; 8],
                delivery: op.clone(),
                op_memo_hash: [0; 32],
                auth: op.clone(),
                digest: [0; 32],
                key_version: 1,
                pqz_key_hash: [0; 32],
                signature: None,
                opening_auditor: None
            },
            PqzPoolDepositComplete {
                stmt: none(),
                proof: none(),
                note_in: op.clone(),
                leaf: [4; 8]
            },
            PqzPoolPublicDepositBuilt {
                deposit: op.clone(),
                digest: [0; 32],
                signature: None
            },
            PqzPoolWithdrawBuilt {
                op: op.clone(),
                stmt: none(),
                proof: none(),
                out: None,
                second: None
            },
            PqzPoolLinkBuilt {
                op: op.clone(),
                stmt: none(),
                proof: none(),
                u: none(),
                v: none()
            },
            PqzPoolTaxBuilt {
                op: op.clone(),
                out: op,
                stmt,
                proof
            },
        );
        for id in [PqzPoolIdentity::Deposit(6), PqzPoolIdentity::Leaf(4)] {
            assert_eq!(format!("{id:?}"), "PqzPoolIdentity { .. }");
        }
        let end = PqzPoolLineEnd::Waiting {
            position: 4,
            on: PqzPoolWaits::Leaf,
        };
        assert_eq!(format!("{end:?}"), "PqzPoolLineEnd { .. }");
        assert_eq!(format!("{:?}", MemoId::Deposit([8; 16])), "MemoId { .. }");
        assert_eq!(format!("{:?}", Line::RhoChange(spent)), "Line { .. }");
    }

    /// The Zether pool's, beside.
    #[cfg(feature = "zether")]
    fn zether_answers() {
        use crate::wallet::{
            ImportOut, KeptEntry, KeptRead, LineEnd, LineRoot, PoolAmount, ReceivedCredit,
            RecoverOut, RecoveredLine, RecoveredSpend, ScanNote, ScanOut,
        };
        let w = PoolAmount::Value(A);
        let spend = |n: u8| RecoveredSpend {
            nf: [n; 32],
            kind: 1,
            change_index: u64::from(n),
            w,
            fee: 3,
            second: None,
        };
        assert_eq!(format!("{:?}", spend(1)), "RecoveredSpend { .. }");
        let line = RecoveredLine {
            root: Some(4),
            from: None,
            label: Some([5; 32]),
            v: w,
            passed: false,
            k: 1,
            outcome: LineRoot::Own,
            spends: vec![spend(1), spend(2)],
            end: LineEnd::Live(6),
            live_v: w,
            nullifier: Some([7; 32]),
        };
        assert_eq!(format!("{line:?}"), "RecoveredLine { .. }");
        let kept = KeptEntry {
            root: Some(4),
            from: None,
            position: 6,
            mark: 1,
            entry: "entry".into(),
        };
        assert_eq!(format!("{kept:?}"), "KeptEntry { .. }");
        let credit = ReceivedCredit {
            nf: [8; 32],
            w,
            second: None,
        };
        assert_eq!(format!("{credit:?}"), "ReceivedCredit { .. }");
        let out = RecoverOut {
            lines: vec![line],
            kept: vec![kept],
            stale: vec![9],
            credits: vec![credit],
            taxed: vec![],
            paid: vec![],
        };
        assert_eq!(format!("{out:?}"), "RecoverOut { .. }");
        let scan = ScanOut {
            notes: vec![],
            kept: vec![],
            stale: vec![10],
        };
        assert_eq!(format!("{scan:?}"), "ScanOut { .. }");
        let read = KeptRead {
            notes: vec![],
            kept: vec![],
            stale: vec![11],
        };
        assert_eq!(format!("{read:?}"), "KeptRead { .. }");
        let note = ScanNote {
            position: 12,
            v: A,
            label: [5; 32],
            passed: false,
            k: 1,
            kem_version: None,
            nullifier: None,
        };
        let import = ImportOut {
            note,
            kept: vec![],
            stale: vec![13],
        };
        assert_eq!(format!("{import:?}"), "ImportOut { .. }");
        use crate::facade::zether_pool::tree::{AspPath, PathFollow, DEPTH};
        use crate::facade::zether_pool::typed::PoolTyped;
        use crate::facade::zether_pool::wire::Resend;
        use crate::wallet::{LabelRecord, OutgoingEntry, Ragequit};
        alone!(
            PathFollow {
                index: 4,
                leaf: None,
                siblings: [None; DEPTH]
            },
            AspPath {
                position: 4,
                siblings: [[0; 32]; DEPTH]
            },
            Resend {
                chain_uid: [0; 32],
                token: [0; 20],
                leaf_index: 4,
                kem_version: 1,
                kem_ct: vec![],
                sealed_note: vec![]
            },
            LabelRecord {
                depositor: [1; 32],
                source: 2,
                nonce: 4
            },
            OutgoingEntry {
                label: [5; 32],
                leaf: [4; 32],
                entry: "entry".into()
            },
            Ragequit {
                circuit_id: 1,
                fields: serde_json::json!({"label": "5", "nullifier": "7"}),
                public: vec![]
            },
            PoolTyped {
                statement: None,
                ctx: Some([7; 32]),
                signed: None,
                purpose: None
            },
        );
        assert_eq!(format!("{:?}", LineEnd::Live(6)), "LineEnd { .. }");
    }

    /// The Zether pool's types, beside: one rule for both pools' logs (Zether ≠ PQZ: nothing here calls Zether code).
    #[cfg(feature = "zether")]
    fn zether_types() {
        use crate::facade::zether_pool::typed::PayeeTerms;
        use crate::wallet::{
            DepositShown, KeptNote, KeptRead, LineEnd, LineRoot, PoolAmount, PoolTaxPaid,
            ReceivedCredit, RecoverOut, RecoveredLine, RecoveredSpend, ResendFrom, TransferShown,
        };
        use zether_prover::state::SentReference::NoEnvelope;
        for w in [PoolAmount::Value(A), PoolAmount::Unverified(A)] {
            none_in("PoolAmount", format!("{w:?}"));
            let spend = RecoveredSpend {
                nf: [0; 32],
                kind: 1,
                change_index: 0,
                w,
                fee: 0,
                second: None,
            };
            none_in("RecoveredSpend", format!("{spend:?}"));
            let line = RecoveredLine {
                root: Some(0),
                from: None,
                label: Some([0; 32]),
                v: w,
                passed: false,
                k: 1,
                outcome: LineRoot::Own,
                spends: vec![spend],
                end: LineEnd::Live(0),
                live_v: w,
                nullifier: None,
            };
            let credits = vec![ReceivedCredit {
                nf: [0; 32],
                w,
                second: None,
            }];
            let out = RecoverOut {
                lines: vec![line],
                kept: Vec::new(),
                stale: Vec::new(),
                credits,
                taxed: Vec::new(),
                paid: vec![PoolTaxPaid {
                    nf: [0; 32],
                    payee: [0; 32],
                    tax_account: [0; 32],
                    fee_payee: None,
                    tax_class: 1,
                    pay_id: [0; 32],
                    split: [w; 3],
                    references: [NoEnvelope, NoEnvelope],
                    second: None,
                }],
            };
            none_in("RecoverOut", format!("{out:?}"));
        }
        let note = KeptNote {
            entry: 0,
            position: 0,
            mark: 0,
            v: A,
            label: [0; 32],
            passed: false,
            k: 1,
        };
        none_in("KeptNote", format!("{note:?}"));
        let read = KeptRead {
            notes: vec![note],
            kept: Vec::new(),
            stale: Vec::new(),
        };
        none_in("KeptRead", format!("{read:?}"));
        let payee = PayeeTerms {
            recipient: [0; 32],
            kem_version: 1,
            kem_pk_hash: [0; 32],
            k: 1,
            a_k: [0; 32],
        };
        let transfer = TransferShown { payee, amount: A };
        none_in("TransferShown", format!("{transfer:?}"));
        let deposit = DepositShown {
            amount: A,
            fee: 0,
            auditor: false,
            payee: Some(payee),
            group_terms: false,
            attesting: None,
        };
        none_in("DepositShown", format!("{deposit:?}"));
        let from = ResendFrom::Deposit {
            v: A,
            source: 1,
            nonce: 0,
            salt: [0; 16],
        };
        none_in("ResendFrom", format!("{from:?}"));
        let change = ResendFrom::Change {
            v: A,
            label: [0; 32],
            nf: [0; 32],
        };
        none_in("ResendFrom", format!("{change:?}"));
        // an auditor's copy of a hidden withdraw (review P3 2)
        use crate::facade::zether_pool::link::{LinkCredit, LinkLabel, LinkRead};
        let read = LinkRead {
            nf: [0; 32],
            link: LinkLabel::Absent,
            credit: LinkCredit::Value(A),
        };
        none_in("LinkRead", format!("{read:?}"));
    }
}
