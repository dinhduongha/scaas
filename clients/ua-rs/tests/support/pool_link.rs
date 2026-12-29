// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// A linked withdraw's auditor link as the chain keeps it (pqz-pool L3 Task 19; `#[path]` module of the tests that read one):
// a public deposit of the spender, its withdraw with the link on and the link's own proof, all by the product's calls, then
// the link record's four words, its slot and its SSTORE2 code laid out here as `PqzPoolStore.Link` packs them. UNAUDITED.
#![allow(dead_code)]
use crate::pqz_chain::{pack, pool_record_slot, slot, CHAIN_ID, TOKEN, UID};
use pqz_ffi::pool::hash::{self as ph, PoolMatrix, PoolSet};
use pqz_ffi::stmt::pool::PQZH_POOL_ID_MDS;
use pqz_ffi::stmt::u64_word;
use scaas_ua::facade::pqz_pack::unpack;
use scaas_ua::facade::pqz_pool::tree::{TreeFollow, TreePath, TreeState, Trees};
use scaas_ua::facade::pqz_pool::{
    deposit_lines, pqz_key_hash, Elem, PqzPoolDeliveryWords, PqzPoolDepositWords, PqzPoolDomain,
    PqzPoolKeyRecord, PqzPoolLinkArgs, PqzPoolLinkAuditor, PqzPoolLinkBuilt, PqzPoolLinkFor,
    PqzPoolLinkRecord, PqzPoolLinkWords, PqzPoolModes, PqzPoolNoteSpent, PqzPoolOpening,
    PqzPoolPages, PqzPoolPublicArgs, PqzPoolReaderKey, PqzPoolRules, PqzPoolSender, PqzPoolSpend,
    PqzPoolSpendArgs, PqzPoolToken,
};
use scaas_ua::keccak256;
use scaas_ua::pqz3k::{PqzKeyHandle, Scope};
use scaas_ua::wallet::{Expect, Wallet};

include!("pool_history.rs");

pub type Word = [u8; 32];
const WORDS: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const SPENDER: Word = [0x51; 32];
/// The label's deposit number: what the auditor reads.
pub const NO: u32 = 7;
/// The auditor's key version in the link record.
pub const VERSION: u64 = 3;
pub const AUD: Word = [0xAD; 32];
const V: u64 = 1_000_000;
pub const DOMAIN: PqzPoolDomain = PqzPoolDomain {
    contract: TOKEN,
    chain_id: CHAIN_ID,
    chain_uid: UID,
};

/// The auditor's three-key handle at `version`.
pub fn auditor(w: &Wallet, ua: Word, version: u64) -> PqzKeyHandle {
    let s = Scope {
        account: 0,
        index: 0,
        ua,
        kind: 0x0130,
        chain_uid: UID,
        token: None,
        version,
    };
    w.pqz_scoped_key(&s).unwrap()
}

/// The token of these tests, at the build's set.
pub fn token() -> PqzPoolToken {
    PqzPoolToken {
        chain_uid: UID,
        token: TOKEN,
        set: PoolSet::from_name(pqz_ffi::stmt::SET).unwrap(),
        matrix: PoolMatrix::Mds,
        pool_psid: PQZH_POOL_ID_MDS,
    }
}

pub struct Spender {
    pub w: Wallet,
    pub h: PqzPoolSpend,
    pub t: PqzPoolToken,
    path: TreePath,
    roots: Vec<Elem>,
    salt: [u8; 16],
}

impl Spender {
    pub fn new() -> Spender {
        #[cfg(feature = "vectors")]
        scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
        let w = Wallet::from_mnemonic(WORDS, "").unwrap();
        let h = w.pqz_pool_spend(SPENDER).unwrap();
        let t = token();
        let modes = PqzPoolModes {
            creator: false,
            named_asp: false,
            reads_agreed: true,
        };
        let a = PqzPoolPublicArgs {
            token: &t,
            domain: &DOMAIN,
            modes,
            denomination: V,
            payee: None,
            batch: "0",
            nonce: "1",
            valid_until_block: 900,
        };
        let e = Expect::PqzPoolPublicDeposit {
            token: TOKEN,
            chain_id: CHAIN_ID,
            chain_uid: UID,
            depositor: SPENDER,
            denomination: V,
            creator: false,
            payee: None,
            batch: "0".into(),
            nonce: "1".into(),
            valid_until_block: 900,
        };
        let l = deposit_lines(modes, false, false, false, None, None, None);
        let d = h
            .seal_and_sign_public_deposit(&a, &e, &l, None)
            .unwrap()
            .deposit;
        let leaf = PoolHash(t).leaf(V, false, NO, &history_digest(&d["precommitment"]));
        let leaves = [[1; 8], [2; 8], [3; 8], leaf, [5; 8]];
        let run = Trees::new(t.set, t.matrix, &UID, &TOKEN)
            .leaf_run(&TreeState::empty(), &[&leaves], Some(&TreeFollow::new(3)))
            .unwrap();
        Spender {
            h,
            t,
            path: run.path.unwrap(),
            roots: vec![run.root],
            salt: history_hex(&d["salt"]).try_into().unwrap(),
            w,
        }
    }

    pub fn rules(&self) -> PqzPoolRules {
        PqzPoolRules {
            creator: false,
            association: false,
            auditor_link: true,
            withdraw_form: 2,
            auditor: true,
            opening: false,
            key_scope: 1,
            reads_agreed: true,
        }
    }

    /// The deposit's spend on a token of `rules`.
    pub fn args(&self, rules: PqzPoolRules, sender: PqzPoolSender) -> PqzPoolSpendArgs<'_> {
        PqzPoolSpendArgs {
            token: &self.t,
            domain: &DOMAIN,
            rules,
            note: PqzPoolNoteSpent {
                path: &self.path,
                roots: &self.roots,
                leaf_count: 5,
                opening: PqzPoolOpening::PublicDeposit {
                    deposit_no: NO,
                    salt: self.salt,
                    denomination: V,
                },
                line: None,
                association: None,
            },
            sender,
            fee: 11,
            fee_l: if rules.auditor_link { 5 } else { 0 },
            pass: None,
        }
    }

    /// A public withdraw with the link on: its link record.
    pub fn withdraw(&self) -> PqzPoolLinkRecord {
        let a = self.args(self.rules(), sender(0xAB));
        let b = self.h.prove_withdraw(&a, [0xEE; 32], 400).unwrap();
        link_record(&b.op)
    }

    /// The link of `rec` to the auditor's key `pk`, sent by `relayer`.
    pub fn link(&self, rec: &PqzPoolLinkRecord, pk: &[u8], relayer: u8) -> PqzPoolLinkBuilt {
        self.link_by(rec, pk, sender(relayer))
    }

    pub fn link_by(
        &self,
        rec: &PqzPoolLinkRecord,
        pk: &[u8],
        sender: PqzPoolSender,
    ) -> PqzPoolLinkBuilt {
        let record = key_record(pk, VERSION);
        self.h
            .prove_link(&PqzPoolLinkArgs {
                token: &self.t,
                domain: &DOMAIN,
                rules: self.rules(),
                record: rec,
                deposit_no: NO,
                auditor: PqzPoolReaderKey {
                    ua: AUD,
                    key: pk,
                    open_kem: None,
                    record: &record,
                },
                made_for: PqzPoolLinkFor::Landing(sender),
            })
            .unwrap()
    }
}

/// The link record the withdraw `op` leaves.
pub fn link_record(op: &serde_json::Value) -> PqzPoolLinkRecord {
    PqzPoolLinkRecord {
        nullifier: history_digest(&op["nullifier"]),
        salt: history_hex(&op["salt"]).try_into().unwrap(),
        link_commit: history_digest(&op["linkCommit"]),
    }
}

fn sender(relayer: u8) -> PqzPoolSender {
    PqzPoolSender {
        relayer: [relayer; 20],
        fee_recipient: [0xFE; 32],
        valid_until_block: 900,
    }
}

/// The registry key record of `pk`.
pub fn key_record(pk: &[u8], version: u64) -> PqzPoolKeyRecord {
    PqzPoolKeyRecord {
        scope: 1,
        version,
        pqz_key_hash: pqz_key_hash(pk).unwrap(),
        open_kem_hash: [0; 32],
    }
}

/// `keccak256(abi.encode(nf))`.
pub fn nf_key(nf: &Elem) -> Word {
    let b: Vec<u8> = nf.iter().flat_map(|w| w.to_be_bytes()).collect();
    keccak256(&b)
}

/// A landed link's page: owned words, viewed by [`Page::view`].
#[derive(Clone)]
pub struct Page {
    pub key: Word,
    pub slot: Word,
    pub words: [Word; 5],
    pub pointer: [u8; 20],
    pub code: Vec<u8>,
    pub auditor: PqzPoolLinkAuditor,
    pub agreed: bool,
}

impl Page {
    /// The record of `rec` once `b` landed, at auditor epoch 1 (current), on an `OFFCHAIN` or a `PRECOMPILE` token.
    pub fn of(rec: &PqzPoolLinkRecord, b: &PqzPoolLinkBuilt, offchain: bool) -> Page {
        let mut p = Page::packed(rec, &[&b.u[..], &b.v].concat(), offchain);
        if offchain {
            p.words[4] = keccak256(&b.proof);
        }
        p
    }
    /// [`Page::of`] with the ciphertext `P(u) ‖ P(v)` as the record's.
    pub fn packed(rec: &PqzPoolLinkRecord, ct: &[u8], offchain: bool) -> Page {
        let key = nf_key(&rec.nullifier);
        let c: Vec<u8> = rec
            .link_commit
            .iter()
            .flat_map(|w| w.to_be_bytes())
            .collect();
        let pointer = [0xB1; 20];
        // solc's packing, the first field low: `address blob, uint64 feeL, uint32 auditorEpoch`; `bool linked, uint64 keyVersion,
        // uint32 pqzVerifierEpoch`, then `bytes32 proofHash` (PFS-0031: both 0 on a `PRECOMPILE` token)
        let (mut at, mut landed) = ([0; 32], [0; 32]);
        at[12..].copy_from_slice(&pointer);
        at[4..12].copy_from_slice(&5u64.to_be_bytes());
        at[..4].copy_from_slice(&1u32.to_be_bytes());
        landed[31] = 1;
        landed[23..31].copy_from_slice(&VERSION.to_be_bytes());
        landed[19..23].copy_from_slice(&if offchain { 3u32 } else { 0 }.to_be_bytes());
        Page {
            slot: pool_record_slot(&key, 135),
            key,
            words: [
                c[..32].try_into().unwrap(),
                c[32..].try_into().unwrap(),
                at,
                landed,
                [u8::from(offchain); 32],
            ],
            pointer,
            code: [&[0][..], ct].concat(),
            auditor: PqzPoolLinkAuditor {
                mode: mode_word(1, offchain),
                ua_slot: slot(7),
                ua: AUD,
            },
            agreed: true,
        }
    }
    pub fn view<'a>(&'a self, t: &'a PqzPoolToken) -> PqzPoolLinkWords<'a> {
        PqzPoolLinkWords {
            token: t,
            nullifier_key: self.key,
            slot: self.slot,
            words: self.words,
            pointer: self.pointer,
            code: &self.code,
            auditor: self.auditor,
            reads_agreed: self.agreed,
        }
    }
    /// The page with the ciphertext `u ‖ v` (64-bit lanes) in the place of the landed one.
    pub fn with_ct(&self, u: &[u8], v: &[u8]) -> Page {
        let mut p = self.clone();
        p.code = [&[0][..], &pack(u), &pack(v)].concat();
        assert_eq!(p.code.len(), self.code.len());
        assert!(unpack(&p.code[1..]).is_some());
        p
    }
}

/// The token's slot 0 of `scaas.pqz`: `auditorMode` 2, `pqzVerifyMode`, the current auditor epoch.
pub fn mode_word(epoch: u32, offchain: bool) -> Word {
    let mut w = [0; 32];
    w[31] = 0x0a;
    w[10] = 2;
    w[9] = offchain.into();
    w[2..6].copy_from_slice(&epoch.to_be_bytes());
    w
}

/// The slot of `auditorUAs[epoch]`, an epoch before the current one.
pub fn past_auditor_slot(epoch: u64) -> Word {
    keccak256(&[u64_word(epoch), slot(25)].concat())
}
