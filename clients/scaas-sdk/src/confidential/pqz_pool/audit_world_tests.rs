// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 33 over the scripted pool of the scan's tests: one real link proof (op 14) for the auditor's registry key
//! or its three-key handle, read by the public calls. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::super::fixture::{arr, vectors, SET};
use super::super::pages::abi::PqzPoolLinkRecord as Landed;
use super::super::pages::El;
use super::super::world::fake_chain::{hash_of, CHAIN_ID};
use super::super::world::*;
use super::super::written;
use super::abi::{PqzPoolDigest, PqzPoolLink, PqzPoolLinkOpen, PqzSignedVerdict};
use super::*;
use crate::vault::MemoryStore;
use alloy::primitives::U256;
use scaas_rpc::Policy;
use scaas_ua::facade::pqz::TaxedBlob;
use scaas_ua::facade::pqz_pool::{
    Line, PqzPoolDomain, PqzPoolKeyRecord, PqzPoolLinkArgs, PqzPoolLinkBuilt, PqzPoolLinkFor,
    PqzPoolLinkRecord, PqzPoolReaderKey, PqzPoolRules, PqzPoolSender, Spent,
};
use scaas_ua::wallet::PqzHeldOpening;

#[path = "link_again_tests.rs"]
mod again;

/// The kind of the wallet's UA key here: a PQZ holder that signs.
const KIND: u16 = 0x0131;
const VERSION: u64 = 1;
const LINK_PTR: Address = Address::repeat_byte(0x1b);
const AT: u64 = 0x10;

fn tx() -> String {
    format!("0x{}", "7c".repeat(32))
}
fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}

struct Linked {
    w: World,
    key: KeyRef,
    /// the nullifier's hash, and the link's own proof
    nf_key: W,
    built: PqzPoolLinkBuilt,
    /// the wallet's link prover over the record, for a relayer: the same ciphertext, another proof
    prove: Box<dyn Fn([u8; 20]) -> PqzPoolLinkBuilt + Send + Sync>,
    no: u64,
}

impl Linked {
    /// A public withdraw of the wallet's own deposit, linked to the auditor: the wallet's own UA. `scope`: an `OFFCHAIN` token.
    async fn new(scope: Option<Address>) -> Linked {
        let (w, key) = World::signing(false, KIND).await;
        let (ua, of, t) = (w.depositors.0, wallet(OWNER), token());
        let (pk, kem) = match scope {
            None => (of.pqz_key_version(0, 0, VERSION).unwrap().pk(), vec![]),
            // the shared key goes with an opening (CTR-PQZ-0037), the token's own has none here
            Some(own) if own.is_zero() => {
                let s = KeyScope {
                    account: 0,
                    index: 0,
                    ua,
                    kind: KIND,
                    chain_uid: t.chain_uid,
                    token: None,
                    version: VERSION,
                };
                let k = of.pqz_scoped_key(&s).unwrap();
                (k.pk(), k.open_kem_pk())
            }
            Some(own) => {
                let of_token = own.into_array();
                let k = of.pqz_token_key_without_opening(
                    0,
                    0,
                    &t.chain_uid,
                    &of_token,
                    VERSION,
                    AcceptTokenKeyExposure,
                );
                (k.unwrap().pk(), vec![])
            }
        };
        Linked::to(w, key, scope, (ua, pk, kem)).await
    }

    /// [`Linked::new`] on the world `w`, the auditor's UA, PQZ key and opening KEM key (none: no opening) these, `key` its request's.
    async fn to(
        mut w: World,
        key: KeyRef,
        scope: Option<Address>,
        (ua, pk, kem): (W, Vec<u8>, Vec<u8>),
    ) -> Linked {
        let (owner, of, t) = (w.depositors.0, wallet(OWNER), token());
        let me = of.pqz_pool_spend(owner).unwrap();
        let (n, salt) = (w.sim.public(1_000), [0x5a; 16]);
        let nf = w.sim.nf(&me, &n);
        w.sim
            .spend_with(&me, &n, 400, How::Public, Change::Kept, salt, None);
        let spent = Spent {
            chain_uid: t.chain_uid,
            token: t.token,
            nf,
            salt,
        };
        let rho = derived(&me, &t, Line::RhoL(spent));
        let no = [n.no.into(), 0, 0, 0, 0, 0, 0, 0];
        let link_commit = w.sim.hist.hash().two(12, &[], &rho, &no);
        let key_scope = scope.map_or(1, |own| if own.is_zero() { 2 } else { 3 });
        let open_kem = (!kem.is_empty()).then_some(&kem[..]);
        let record = PqzPoolKeyRecord {
            scope: key_scope,
            version: VERSION,
            pqz_key_hash: pqz_key_hash(&pk).unwrap(),
            open_kem_hash: open_kem.map_or([0; 32], scaas_ua::keccak256),
        };
        let (pk_a, kem_a) = (pk.clone(), kem.clone());
        let prove = move |relayer| {
            // a wallet's drop revokes its keys: this one lives as long as the prover
            let _open = &of;
            let (pk, open_kem) = (&pk_a, (!kem_a.is_empty()).then_some(&kem_a[..]));
            me.prove_link(&PqzPoolLinkArgs {
                token: &t,
                domain: &PqzPoolDomain {
                    contract: t.token,
                    chain_id: CHAIN_ID,
                    chain_uid: t.chain_uid,
                },
                rules: PqzPoolRules {
                    creator: false,
                    association: false,
                    auditor_link: true,
                    withdraw_form: 2,
                    auditor: true,
                    opening: open_kem.is_some(),
                    key_scope,
                    reads_agreed: true,
                },
                record: &PqzPoolLinkRecord {
                    nullifier: nf,
                    salt,
                    link_commit,
                },
                deposit_no: n.no,
                auditor: PqzPoolReaderKey {
                    ua,
                    key: pk,
                    open_kem,
                    record: &record,
                },
                made_for: PqzPoolLinkFor::Landing(PqzPoolSender {
                    relayer,
                    fee_recipient: [0xfe; 32],
                    valid_until_block: 900,
                }),
            })
            .unwrap()
        };
        let built = prove([0xab; 20]);
        let nf_key = key_of(&nf);
        w.audited(ua, scope);
        if key_scope == 3 && open_kem.is_some() {
            w.opens();
        }
        w.node.s.lock().unwrap().open_kem = kem.clone();
        w.linked(
            nf_key,
            Landed {
                linkCommit: digest(&link_commit),
                blob: LINK_PTR,
                feeL: 0,
                auditorEpoch: 0,
                linked: true,
                keyVersion: VERSION,
                // PFS-0031: an `OFFCHAIN` token's alone
                proofHash: match scope {
                    Some(_) => scaas_ua::keccak256(&built.proof).into(),
                    None => B256::ZERO,
                },
                pqzVerifierEpoch: if scope.is_some() { 3 } else { 0 },
            },
        );
        {
            let mut c = w.node.c.lock().unwrap();
            c.code.insert(
                low(LINK_PTR),
                hex(&[&[0u8][..], &built.u, &built.v].concat()),
            );
            c.code
                .insert(low(KEY_PTR), hex(&[&[0u8][..], &pk].concat()));
            let nf: Vec<u8> = nf.iter().flat_map(|w| w.to_be_bytes()).collect();
            let topic = hex(PoolLinked::SIGNATURE_HASH.as_slice());
            c.logs.push(json!({"address": low(TOKEN), "topics": [topic], "data": hex(&nf),
                "blockNumber": format!("{AT:#x}"), "blockHash": hash_of(AT), "transactionHash": tx(), "transactionIndex": "0x0",
                "logIndex": "0x0", "removed": false}));
        }
        w.land();
        let no = n.no.into();
        let l = Linked {
            w,
            key,
            nf_key,
            built,
            prove: Box::new(prove),
            no,
        };
        l.sent(TOKEN, &l.calldata(&l.built.proof));
        l
    }

    /// The spend log of the linked withdraw as one in two steps to [`OTHER`]: its step A, its link, the payout `event` whose blob is at `blob`.
    fn paid_after(&self, event: u8, blob: Address) -> Vec<Spend> {
        let record = |event| {
            let first = written::First {
                key: self.nf_key,
                fee: 11,
                ..Default::default()
            };
            let owed = written::Owed {
                to: OTHER,
                ..Default::default()
            };
            let s = self.w.node.s.lock().unwrap();
            let landed = &s.links[&self.nf_key];
            let link = written::Linked {
                commit: landed.linkCommit.clone(),
                ..Default::default()
            };
            let mut r = written::step_a(first, &owed, Some(&link));
            written::link(&mut r, landed);
            written::step_b(&mut r, event, blob);
            r
        };
        let of = |e| Spend {
            spendEvent: e,
            ..record(event)
        };
        [3, 4, event].map(of).to_vec()
    }

    fn calldata(&self, proof: &[u8]) -> Vec<u8> {
        let o = &self.built.op;
        let b = |k: &str| crate::text::unhex(o[k].as_str().unwrap()).unwrap();
        let w = |k: &str| {
            U256::from_be_slice(&crate::text::unhex(o["nullifier"][k].as_str().unwrap()).unwrap())
        };
        mtxPoolLinkCall {
            l: PqzPoolLinkOpen {
                chainUid: B256::from_slice(&b("chainUid")),
                token: Address::from_slice(&b("token")),
                nullifier: PqzPoolDigest {
                    w0: w("w0"),
                    w1: w("w1"),
                },
                linkHash: B256::from_slice(&b("linkHash")),
                relayer: Address::from_slice(&b("relayer")),
                feeRecipient: B256::from_slice(&b("feeRecipient")),
                validUntilBlock: 900,
            },
            link: PqzPoolLink {
                u: self.built.u.clone().into(),
                v: self.built.v.clone().into(),
            },
            proof: proof.to_vec().into(),
            pqzVerdict: PqzSignedVerdict::default(),
        }
        .abi_encode()
    }

    /// The link's transaction is a call of `to` with `input`.
    fn sent(&self, to: Address, input: &[u8]) {
        let t = json!({"hash": tx(), "type": "0x2", "chainId": format!("{CHAIN_ID:#x}"), "nonce": "0x0", "gas": "0x5208",
            "maxFeePerGas": "0x8", "maxPriorityFeePerGas": "0x1", "gasPrice": "0x8", "to": low(to), "value": "0x0",
            "accessList": [], "input": hex(input), "r": "0x1", "s": "0x1", "yParity": "0x0", "v": "0x0",
            "from": format!("0x{}", "11".repeat(20)), "blockHash": hash_of(AT), "blockNumber": format!("{AT:#x}"),
            "transactionIndex": "0x0"});
        self.w.node.s.lock().unwrap().txs.insert(tx(), t);
    }
    fn pruned(&self) {
        self.w.node.s.lock().unwrap().txs.clear();
    }
    /// The link's receipt holds a verdict of `by` over `statement` and `proof`.
    fn receipt(&self, by: Address, statement: W, proof: W) {
        let topic = hex(PqzVerified::SIGNATURE_HASH.as_slice());
        let data = hex(&[statement, proof, [0xe0; 32], be(3)].concat());
        let log = json!({"address": low(by), "topics": [topic], "data": data, "blockNumber": format!("{AT:#x}"),
            "blockHash": hash_of(AT), "transactionHash": tx(), "transactionIndex": "0x0", "logIndex": "0x0", "removed": false});
        let r = json!({"transactionHash": tx(), "transactionIndex": "0x0", "blockHash": hash_of(AT),
            "blockNumber": format!("{AT:#x}"), "from": format!("0x{}", "11".repeat(20)), "to": low(TOKEN),
            "cumulativeGasUsed": "0x1", "gasUsed": "0x1", "effectiveGasPrice": "0x1", "contractAddress": null, "logs": [log],
            "logsBloom": format!("0x{}", "00".repeat(256)), "status": "0x1", "type": "0x2"});
        let mut s = self.w.node.s.lock().unwrap();
        s.receipts.insert(tx(), r);
    }
    /// The link's record holds the proof hash `hash`.
    fn landed_with(&self, hash: W) {
        let mut s = self.w.node.s.lock().unwrap();
        s.links.get_mut(&self.nf_key).unwrap().proofHash = hash.into();
        for r in s.spends.iter_mut().filter(|r| r.link.linked) {
            r.link.proofHash = hash.into();
        }
    }
    async fn fresh_audit(&self) -> PqzAnonAudit {
        let (sdk, r) = self.fresh().await;
        sdk.confidential().pqz_anon_audit_scan(r).await.unwrap()
    }

    fn request(&self) -> PqzAnonAuditRequest {
        PqzAnonAuditRequest {
            signer: self.key.clone(),
            chain: "local".into(),
            token: low(TOKEN),
            from_block: 1,
            accept_token_key_exposure: false,
        }
    }
    async fn audit(&self) -> PqzAnonAudit {
        let c = self.w.sdk.confidential();
        c.pqz_anon_audit_scan(self.request()).await.unwrap()
    }
    /// The same wallet with an empty store.
    async fn fresh(&self) -> (Arc<Sdk>, PqzAnonAuditRequest) {
        let sdk = sdk_on(MemoryStore::new(), &[&self.w.node.url]).await;
        let seed = words_in(&sdk, OWNER).await;
        let signer = KeyRef::Ua {
            seed,
            kind: KIND,
            account: 0,
            index: 0,
        };
        let r = PqzAnonAuditRequest {
            signer,
            ..self.request()
        };
        (sdk, r)
    }
    fn read(&self) -> PqzAnonAuditLink {
        self.as_read(false)
    }
    fn as_read(&self, replacement: bool) -> PqzAnonAuditLink {
        PqzAnonAuditLink::Deposit {
            deposit_no: self.no,
            replacement,
        }
    }
    /// An export of `of` with no landing place: of a verifier's store, or made again by the withdrawer.
    fn export_of(&self, of: &PqzPoolLinkBuilt) -> Vec<u8> {
        let e = Evidence {
            nullifier_key: self.nf_key,
            at: None,
            op: of.op.clone(),
            proof: hex(&of.proof),
        };
        super::export(&[e]).unwrap()
    }
}

fn transactions(w: &World) -> usize {
    w.asked().iter().filter(|l| *l == "transaction").count()
}

/// PQP-0036, PQP-0116: amounts, endpoints and the link, on both kinds of token; an `OFFCHAIN` link's transaction is asked for once,
/// and the kept evidence reads it again where no node serves it any more.
#[tokio::test(flavor = "multi_thread")]
async fn auditor_reads_a_linked_withdraw() {
    for scope in [None, Some(Address::ZERO)] {
        let mut l = Linked::new(scope).await;
        l.w.asked();
        let got = l.audit().await;
        assert_eq!(transactions(&l.w), usize::from(scope.is_some()));
        let public = |n: u64| PqzAnonAuditAmount::Public {
            amount: n.to_string(),
        };
        let d = &got.deposits[0];
        assert_eq!((d.deposit_no, d.leaf_index), (l.no, Some(0)));
        assert_eq!(d.depositor, hex(&l.w.depositors.0));
        assert!(d.amount == public(1_000));
        let s = &got.spends[0];
        assert_eq!((got.deposits.len(), got.spends.len()), (1, 1));
        assert_eq!(
            (&s.nullifier_key, s.kind, &s.recipient, &s.fee[..]),
            (&hex(&l.nf_key), 1, &Some(hex(&OTHER)), "11")
        );
        assert!(s.amount == public(400));
        assert!(s.link == l.read(), "{:?}", s.link);
        // PFS-0024: a deposit in force has no exclusion's reference, an excluded one the latest word of its record
        assert_eq!((d.excluded, &d.exclude_ref), (false, &None));
        l.pruned();
        l.w.later();
        l.w.excluded.insert(l.no);
        l.w.node.s.lock().unwrap().epoch = 1;
        l.w.land();
        let again = l.audit().await;
        let d = &again.deposits[0];
        let reference = hex(&[0x5e; 32]);
        assert_eq!((d.excluded, &d.exclude_ref), (true, &Some(reference)));
        assert!(again.spends[0].link == l.read());
        assert_eq!(transactions(&l.w), 0);
    }
}

/// PQP-0036, PFS-0031: a link without its landed evidence is unread under its own name, nothing kept of it. A report of misconduct is
/// made only where the landing call's own arguments and the landed verdict's statement agree on a proof that does not verify; its
/// hash is the record's, its verifier that of the link's epoch.
#[tokio::test(flavor = "multi_thread")]
async fn each_unread_case_shown_as_unread() {
    use PqzAnonAuditLink as L;
    let l = Linked::new(Some(Address::ZERO)).await;
    let bad = bad_of(&l);
    let shown = async || l.audit().await.spends[0].link.clone();
    let statement = scaas_ua::keccak256(&l.built.stmt);
    let good = scaas_ua::keccak256(&l.built.proof);
    l.pruned();
    assert!(shown().await == L::HistoryUnavailable);
    // another proof than the record's: nobody is blamed, whatever its receipt says
    l.sent(TOKEN, &l.calldata(&bad));
    l.receipt(TOKEN, statement, good);
    assert!(shown().await == L::Mismatched);
    // the landed proof beside one altered argument of its call
    let landed = l.calldata(&l.built.proof);
    let mut altered = mtxPoolLinkCall::abi_decode(&landed).unwrap();
    altered.l.validUntilBlock += 1;
    let altered = altered.abi_encode();
    l.sent(TOKEN, &altered);
    assert!(shown().await == L::Mismatched);
    // beside the call that landed, neither hides it
    let batch = [&[0x11; 36][..], &l.calldata(&bad), &altered].concat();
    l.sent(OTHER_TO, &[&batch[..], &landed].concat());
    assert!(shown().await == l.read());

    // a verifier signed for a proof that does not verify
    let l = Linked::new(Some(Address::ZERO)).await;
    let shown = async || l.fresh_audit().await.spends[0].link.clone();
    let hash = scaas_ua::keccak256(&bad_of(&l));
    l.landed_with(hash);
    l.sent(TOKEN, &l.calldata(&bad_of(&l)));
    let statement = scaas_ua::keccak256(&l.built.stmt);
    assert!(shown().await == L::Mismatched, "no receipt served");
    for (by, statement, hash) in [
        (OTHER_TO, statement, hash),
        (TOKEN, [1; 32], hash),
        (TOKEN, statement, [1; 32]),
    ] {
        l.receipt(by, statement, hash);
        assert!(shown().await == L::Mismatched, "not the landed verdict");
    }
    l.receipt(TOKEN, statement, hash);
    let mut verifier = [0xe0; 32];
    verifier[31] = 3;
    let report = L::LandedProofRefused {
        proof_hash: hex(&hash),
        statement_hash: hex(&statement),
        verifier: hex(&verifier),
        pqz_verifier_epoch: 3,
        tx: tx(),
        block: AT,
    };
    assert!(shown().await == report);
    // no landed link has no hash: refused with no transaction asked for, though its proof would verify
    l.landed_with([0; 32]);
    l.sent(TOKEN, &l.calldata(&l.built.proof));
    l.w.asked();
    assert!(shown().await == L::Refused);
    assert_eq!(transactions(&l.w), 0);
}
fn bad_of(l: &Linked) -> Vec<u8> {
    let mut bad = l.built.proof.clone();
    *bad.last_mut().unwrap() ^= 1;
    bad
}
const OTHER_TO: Address = Address::repeat_byte(0x77);

/// CTR-PQZ-0037, PQP-0116: without the caller's word a token with its own key and no opening is refused whole to its auditor, by name and
/// on its configuration: no list, no
/// blob, no key record and no transaction is asked for, so no key is derived; an import of its evidence is refused as well. A
/// wallet's scan of the same token goes on.
#[tokio::test(flavor = "multi_thread")]
async fn audit_scan_own_key_token_refused() {
    let l = Linked::new(Some(TOKEN)).await;
    let kems = l.w.node.s.lock().unwrap().kem_reads.clone();
    let c = l.w.sdk.confidential();
    // `rec`, the token's code, `poolOn`, `poolConfig` and the word of its key class
    const CONFIG: usize = 5;
    let none = super::export(&[]).unwrap();
    l.w.asked();
    for import in [false, true] {
        l.w.node.s.lock().unwrap().left = Some(100);
        let got = match import {
            false => c.pqz_anon_audit_scan(l.request()).await,
            true => c.pqz_anon_audit_import(l.request(), none.clone()).await,
        };
        assert_eq!(code(got), "TokenKeyExposureNotAccepted");
        assert_eq!(l.w.asked(), Vec::<String>::new(), "no page");
        assert_eq!(l.w.node.s.lock().unwrap().left, Some(100 - CONFIG));
    }
    assert_eq!(kems.load(std::sync::atomic::Ordering::SeqCst), 0);
    l.w.node.s.lock().unwrap().left = None;
    l.w.scan().await;
}

/// [`Linked::paid_after`] of a step B under the auditor epoch `epoch`.
fn paid_by(l: &Linked, event: u8, blob: Address, epoch: u32) -> Vec<Spend> {
    let mut all = l.paid_after(event, blob);
    all.iter_mut()
        .for_each(|s| s.nullifier.auditorEpoch = epoch);
    all
}

/// The origin of the payout of `l`'s spend: its nullifier and the pool's kind (PFS-0003).
fn payout_of(l: &Linked) -> Vec<u8> {
    let of = |k: &str| crate::text::unhex(l.built.op["nullifier"][k].as_str().unwrap()).unwrap();
    [of("w0"), of("w1"), vec![2]].concat()
}

/// PQP-0035: a hidden payout on an opening token is read by the opening in its blob, a 0 too, and by nothing else: one whose opening
/// is another's is `Refused` though its copy is under the auditor's key, one whose copy is not the leg's is too, and the pool's other
/// records read. Another epoch's auditor's is not this key's.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_anon_audit_scan_reads_an_opening_payout() {
    use scaas_ua::facade::pqz_ffi::opening::OPENING;
    use scaas_ua::facade::pqz_pack::{PKP, VP};
    use PqzAnonAuditAmount as A;
    const BLOB: Address = Address::repeat_byte(0x7a);
    const AT_OTHER: Address = Address::repeat_byte(0x4c);
    let mut l = Linked::new(Some(Address::ZERO)).await;
    let ua = l.w.depositors.0;
    let own = crate::text::unhex(&l.w.node.c.lock().unwrap().code[&low(KEY_PTR)]).unwrap();
    let kem = l.w.node.s.lock().unwrap().open_kem.clone();
    let theirs = wallet(PAYEE).pqz_key(0, 0).unwrap().pk();
    let put = |l: &Linked, at: Address, code: &[u8]| {
        let mut c = l.w.node.c.lock().unwrap();
        c.code.insert(low(at), hex(code));
    };
    // the payee's key is one of its own, its opening KEM key the fake registry's one
    l.w.node.s.lock().unwrap().keyed_apart = Some((OTHER, AT_OTHER));
    put(&l, AT_OTHER, &[&[0u8][..], &theirs].concat());
    let origin = payout_of(&l);
    let blob = |n| {
        op_one(
            n,
            (&OTHER, &theirs, &kem, 1),
            (&ua, &own[1..], &kem),
            (0x71, &origin),
        )
    };
    let good = blob(70);
    // `… ‖ O_t ‖ O_a ‖ ownTag ‖ kv ‖ origin ‖ n`
    let end = good.len() - (32 + 8 * 2 + origin.len() + 1);
    let mut opening = good.clone();
    opening[end - OPENING..end].copy_from_slice(&blob(71)[end - OPENING..end]);
    let mut copy = good.clone();
    let at = 1 + 16 + PKP;
    copy.copy_within(at..at + VP, at + VP);
    let mut theirs_too = good.clone();
    theirs_too[end - 2 * OPENING] ^= 1;
    let value = |n: u64| A::Value {
        amount: n.to_string(),
    };
    for (why, code, amount) in [
        ("read", &good, value(70)),
        ("a 0", &blob(0), value(0)),
        ("another's opening", &opening, A::Refused),
        ("another copy", &copy, A::Refused),
        ("the payee's opening", &theirs_too, A::Refused),
    ] {
        put(&l, BLOB, code);
        let paid = paid_by(&l, 5, BLOB, 0);
        l.w.node.s.lock().unwrap().spends = paid;
        let (sdk, r) = l.fresh().await;
        let got = sdk.confidential().pqz_anon_audit_scan(r).await.unwrap();
        assert!(got.spends[0].amount == amount, "{why}");
        assert!(got.spends[0].link == l.read(), "{why}");
    }
    put(&l, BLOB, &good);
    l.w.audited_next(OTHER);
    l.w.land();
    let paid = paid_by(&l, 5, BLOB, 1);
    l.w.node.s.lock().unwrap().spends = paid;
    let (sdk, r) = l.fresh().await;
    let got = sdk.confidential().pqz_anon_audit_scan(r).await.unwrap();
    assert!(got.spends[0].amount == A::NotThisKey);
}

/// The pool of `l` with a hidden deposit of 70 and a hidden payout of 71, their copies under the auditor's key.
fn hidden_too(l: &mut Linked, ua: &W) {
    const AT_OTHER: Address = Address::repeat_byte(0x4c);
    let own = crate::text::unhex(&l.w.node.c.lock().unwrap().code[&low(KEY_PTR)]).unwrap();
    let kem = l.w.node.s.lock().unwrap().open_kem.clone();
    let theirs = wallet(PAYEE).pqz_key(0, 0).unwrap().pk();
    let n = l.w.sim.hidden(70);
    let credit = step_one((n.no, 70), ua, &own[1..], &kem, 0x77);
    let payout = op_one(
        71,
        (&OTHER, &theirs, &kem, 1),
        (ua, &own[1..], &kem),
        (0x71, &payout_of(l)),
    );
    {
        let mut c = l.w.node.c.lock().unwrap();
        c.code.insert(low(blob_ptr(n.no.into())), hex(&credit));
        c.code.insert(low(PAYOUT), hex(&payout));
        c.code
            .insert(low(AT_OTHER), hex(&[&[0u8][..], &theirs].concat()));
        let mut s = l.w.node.s.lock().unwrap();
        s.sunk_for = *ua;
        s.keyed_apart = Some((OTHER, AT_OTHER));
    }
    l.w.land();
    let paid = paid_by(l, 5, PAYOUT, 0);
    l.w.node.s.lock().unwrap().spends = paid;
}
const PAYOUT: Address = Address::repeat_byte(0x7a);

/// The amounts of [`hidden_too`]'s two copies, and the link's.
fn copies(a: &PqzAnonAudit) -> [&PqzAnonAuditAmount; 2] {
    assert_eq!((a.deposits.len(), a.spends.len()), (2, 1));
    let public = PqzAnonAuditAmount::Public {
        amount: "1000".into(),
    };
    assert!(a.deposits[0].amount == public);
    [&a.deposits[1].amount, &a.spends[0].amount]
}
fn both() -> [PqzAnonAuditAmount; 2] {
    ["70", "71"].map(|n| PqzAnonAuditAmount::Value { amount: n.into() })
}

/// CTR-PQZ-0037, PQP-0035, PQP-0036: the auditor of a token with its own key and no opening reads its deposits, payouts and links on the
/// caller's word alone, and is told what that key is exposed to. A link whose landed proof does not verify stays unread. The word opens
/// nothing on another token.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_anon_audit_scan_own_key_token() {
    let mut l = Linked::new(Some(TOKEN)).await;
    let ua = l.w.depositors.0;
    hidden_too(&mut l, &ua);
    let (sdk, r) = l.fresh().await;
    let refused = sdk.confidential().pqz_anon_audit_scan(r.clone()).await;
    assert_eq!(code(refused), "TokenKeyExposureNotAccepted");
    let accepted = |r: PqzAnonAuditRequest| PqzAnonAuditRequest {
        accept_token_key_exposure: true,
        ..r
    };
    let r = accepted(r);
    let got = sdk.confidential().pqz_anon_audit_scan(r.clone()).await;
    let got = got.unwrap();
    assert!(copies(&got) == both().each_ref());
    assert!(got.spends[0].link == l.read());
    assert!(got.key_exposure.as_deref().unwrap().contains("verifier"));
    // what was kept with it is read again on the same word alone
    let c = sdk.confidential();
    let refused = c.pqz_anon_audit_scan(PqzAnonAuditRequest {
        accept_token_key_exposure: false,
        ..r
    });
    assert_eq!(code(refused.await), "TokenKeyExposureNotAccepted");

    let bad = bad_of(&l);
    let hash = scaas_ua::keccak256(&bad);
    l.landed_with(hash);
    l.sent(TOKEN, &l.calldata(&bad));
    l.receipt(TOKEN, scaas_ua::keccak256(&l.built.stmt), hash);
    let (sdk, r) = l.fresh().await;
    let got = sdk.confidential().pqz_anon_audit_scan(accepted(r)).await;
    let got = got.unwrap();
    let link = &got.spends[0].link;
    assert!(matches!(link, PqzAnonAuditLink::LandedProofRefused { .. }));
    assert!(copies(&got) == both().each_ref());

    // the shared key with the opening: the word changes nothing and nothing is said
    let l = Linked::new(Some(Address::ZERO)).await;
    let r = accepted(l.request());
    let got = l.w.sdk.confidential().pqz_anon_audit_scan(r).await.unwrap();
    assert!(got.key_exposure.is_none() && got.spends[0].link == l.read());
}

/// MOK-0014, PQP-0035: an `msig` auditor reads the pool of an opening token with the key its wallet holds, the one its record was made
/// from, over pages a strict majority of nodes gave, as a single key does. A wallet without that key reads no row and derives none; on one
/// node's word, or where the token's own key has no opening, the scan is refused whole.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_anon_audit_scan_msig_auditor() {
    const GROUP: W = [0x6d; 32];
    let draw = |w: &scaas_ua::wallet::Wallet| {
        let of = PqzHeldOpening {
            chain_uid: token().chain_uid,
            token: Some(TOKEN.into_array()),
        };
        w.vectors_draw_pqz_opening_key(&GROUP, VERSION, &of, |b| {
            b.fill(0x3e);
            Ok(())
        })
        .unwrap()
    };
    let (w, key) = World::signing(false, KIND).await;
    let slots = vec![MsigSlot::Member { index: 0, key }];
    let signer = KeyRef::Msig {
        ua: hex(&GROUP),
        slots: slots.clone(),
    };
    let of = wallet(OWNER);
    let k = draw(&of);
    let theirs = (GROUP, k.pk(), k.open_kem_pk());
    let mut l = Linked::to(w, signer, Some(TOKEN), theirs).await;
    hidden_too(&mut l, &GROUP);

    let scan = async |l: &Linked| {
        let c = l.w.sdk.confidential();
        c.pqz_anon_audit_scan(l.request()).await
    };
    assert_eq!(code(scan(&l).await), "ReadNotAgreed", "on one node's word");
    let more = [l.w.second().await, l.w.second().await];
    let mut urls = vec![l.w.node.url.clone()];
    urls.extend(more.iter().map(|n| n.url.clone()));
    let urls: Vec<&str> = urls.iter().map(|u| &u[..]).collect();
    l.w.reopen(&urls, Policy::StrictMajority).await;

    let got = scan(&l).await.unwrap();
    let none = PqzAnonAuditAmount::NotThisKey;
    assert!(copies(&got) == [&none, &none], "a wallet without the key");
    assert!(got.spends[0].link == PqzAnonAuditLink::NotThisKey);

    let seed = l.w.r.seed.clone();
    draw(&l.w.sdk.open_seed(&seed).unwrap().wallet);
    let got = scan(&l).await.unwrap();
    assert!(copies(&got) == both().each_ref());
    assert!(got.spends[0].link == l.read());
    assert!(got.key_exposure.is_none());

    // no slot, or two: no wallet is named
    for slots in [vec![], [slots.clone(), slots].concat()] {
        l.key = KeyRef::Msig {
            ua: hex(&GROUP),
            slots,
        };
        assert_eq!(code(scan(&l).await), "Argument");
    }
}

/// The `msig` on a token whose own key has no opening: no held key is one of it, whatever the caller accepts.
#[tokio::test(flavor = "multi_thread")]
async fn an_msig_has_no_key_of_a_token_without_the_opening() {
    let l = Linked::new(Some(TOKEN)).await;
    let r = PqzAnonAuditRequest {
        signer: KeyRef::Msig {
            ua: hex(&l.w.depositors.0),
            slots: vec![MsigSlot::Member {
                index: 0,
                key: l.key.clone(),
            }],
        },
        accept_token_key_exposure: true,
        ..l.request()
    };
    let c = l.w.sdk.confidential();
    assert_eq!(code(c.pqz_anon_audit_scan(r).await), "Argument");
}

/// The taxed payout of the main or fee blob at `at`: its code and the record the token's view gives.
fn put_taxed(l: &Linked, at: Address, code: &[u8], r: &TaxedBlob) {
    use crate::confidential::pqz_received::abi::{taxedBlobCall, TaxedBlobView};
    let record = TaxedBlobView {
        part: r.part,
        opening: r.opening,
        auditorOn: r.auditor_on,
        feeLeg: r.fee_leg,
        envelope0: r.envelope0,
        envelope1: r.envelope1,
        sealedRef: r.sealed_ref,
        taxClass: r.tax_class,
        auditorEpoch: r.auditor_epoch,
        auditorUA: r.auditor_ua.into(),
        other: r.other.into(),
        pool: r.pool,
        feeShared: r.fee_shared,
        ..Default::default()
    };
    let mut c = l.w.node.c.lock().unwrap();
    c.code.insert(low(at), hex(code));
    let data = hex(&alloy::sol_types::SolCall::abi_encode(&taxedBlobCall {
        blob: at,
    }));
    let r = alloy::sol_types::SolValue::abi_encode(&record);
    c.answers.retain(|(_, d, _)| *d != data);
    c.answers.push((low(TOKEN), data, hex(&r)));
}

/// PPX-0043, PQP-0116: a taxed payout is read by its record, each leg to the account the blob names, and a copy that opens to nothing
/// says so for its leg alone; its link reads. An untaxed step B is this auditor's to read by op 1's layout, its garbage copy `Refused`.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_anon_audit_scan_taxed_payout() {
    use scaas_ua::facade::pqz_pack::{PKP, VP};
    const BLOB: Address = Address::repeat_byte(0x7a);
    let l = Linked::new(None).await;
    // a payout of this spend, its ciphertexts a credit's under another key: they open to no amount
    let other = wallet(PAYEE).pqz_key(0, 0).unwrap().pk();
    let c = step_one((0, 70), &l.w.depositors.0, &other, &[], 0x77);
    let (u, vs) = c[1 + 16..].split_at(PKP);
    let of = |k: &str| crate::text::unhex(l.built.op["nullifier"][k].as_str().unwrap()).unwrap();
    let nf = El::from_slice(&[of("w0"), of("w1")].concat());
    let vs = [&vs[..VP], &vs[VP..2 * VP]];
    let blob = written::payout_blob(&nf, [0; 16], u, &vs, OTHER, &[1, VERSION]);
    const TAX: W = [0x7a; 32];
    let v = [0xff; VP];
    let copies = [&v[..], &v[..]];
    let main = written::taxed_blob(
        &nf,
        ([4; 16], &vec![0; PKP]),
        [(&copies, OTHER), (&copies, TAX)],
        ([9; 32], [0; 44]),
        &[1, 1, VERSION],
    );
    let record = TaxedBlob {
        part: 1,
        pool: true,
        fee_shared: false,
        opening: false,
        auditor_on: true,
        fee_leg: false,
        envelope0: false,
        envelope1: false,
        sealed_ref: false,
        tax_class: 1,
        auditor_epoch: 0,
        auditor_ua: l.w.depositors.0,
        other: [0; 20],
    };
    for (event, code) in [(5, &blob), (6, &main)] {
        put_taxed(&l, BLOB, code, &record);
        l.w.node.s.lock().unwrap().spends = l.paid_after(event, BLOB);
        let (sdk, r) = l.fresh().await;
        let got = sdk.confidential().pqz_anon_audit_scan(r).await.unwrap();
        assert_eq!(got.spends.len(), 1);
        assert_eq!(got.spends[0].recipient, Some(hex(&OTHER)));
        match (event, &got.spends[0].amount) {
            (5, PqzAnonAuditAmount::Refused) => {}
            (6, PqzAnonAuditAmount::Taxed { legs, tax }) => {
                let to = |ua: &W| crate::confidential::PqzAuditPaid::Account { ua: hex(ua) };
                let of: Vec<_> = legs
                    .iter()
                    .map(|l| (l.to.clone(), l.amount.clone()))
                    .collect();
                assert_eq!(of, [(to(&OTHER), None), (to(&TAX), None)]);
                assert_eq!((tax.tax_class, &tax.pay_id), (1, &hex(&[9; 32])));
            }
            _ => panic!("event {event}"),
        }
        assert!(got.spends[0].link == l.read(), "event {event}");
    }
}

/// The taxed payouts the contract's own vectors hold with an auditor, on tokens with openings or without: each main blob with its STOP
/// byte, its fee blob and its record.
fn taxed_rows(opening: bool) -> Vec<(Vec<u8>, Vec<u8>, TaxedBlob)> {
    let dir = format!("pqz-pool/{SET}");
    let all = vectors(&format!("{dir}/entries.json"));
    let rows = all["tokens"].as_array().unwrap().iter();
    let rows = rows.flat_map(|t| t["rows"].as_array().unwrap());
    let mut out = vec![];
    for x in rows.filter(|x| x["entry"] == "mtxPoolPayWithTax") {
        let (r, on) = (&x["record"], |k: &str| x["record"][k] == true);
        if !on("auditorOn") || on("opening") != opening {
            continue;
        }
        let file = vectors(&format!("{dir}/{}", x["rowFile"].as_str().unwrap()));
        let code = |k: &str| {
            let b = crate::text::unhex(file[k].as_str().unwrap()).unwrap();
            [vec![0; usize::from(!b.is_empty())], b].concat()
        };
        let record = TaxedBlob {
            part: 1,
            pool: true,
            fee_shared: on("feeShared"),
            opening,
            auditor_on: true,
            fee_leg: on("feeLeg"),
            envelope0: on("envelope0"),
            envelope1: on("envelope1"),
            sealed_ref: on("sealedRef"),
            tax_class: r["taxClass"].as_u64().unwrap() as u8,
            auditor_epoch: r["auditorEpoch"].as_u64().unwrap() as u32,
            auditor_ua: arr(&r["auditorUA"]),
            other: [u8::from(!code("feeBlob").is_empty()); 20],
        };
        out.push((code("mainBlob"), code("feeBlob"), record));
    }
    out
}

/// PFS-0003: every form of a stored blob with an auditor's copy is read by its own layout. A step 1 and a payout, which a deposit's record
/// and a spend's name, hold the sender's `v`, 0 in a payout, and give the auditor's version by their tail. A taxed payout's main and
/// fee blob hold none: their record says how they are read, and [`a_taxed_payout_is_read_by_its_record_in_every_form`] that the audit
/// never takes them for the others.
#[test]
fn the_auditors_version_is_read_from_every_form() {
    use super::super::tax::page_reads;
    use scaas_ua::facade::pqz_pack::{PKP, VP};
    use scaas_ua::pqz3k::OPENING;
    // op 1 as the contract stored it
    let state = vectors(&format!("pqz/{SET}/state.json"));
    let step_ones = state["tails"].as_array().unwrap().iter().filter(|x| {
        let name = x["name"].as_str().unwrap();
        name.starts_with("op1 ") && name.contains("audited")
    });
    let mut seen = 0;
    for x in step_ones {
        let code = crate::text::unhex(x["code"].as_str().unwrap()).unwrap();
        let kv: Vec<u64> = serde_json::from_value(x["kv"].clone()).unwrap();
        assert_eq!(kv.len(), 2);
        assert_eq!(blob_versions(&code), Some(kv), "{}", x["name"]);
        seen += 1;
    }
    assert_eq!(seen, 3, "the rows of a step 1's form");
    let payout = [&[7; 64][..], &[2]].concat();
    for origin in [written::from_balance(&OTHER, 9), payout] {
        let (vs, kv) = ([&[0; VP][..]; 2], [3, VERSION]);
        let plain = written::credit_blob(&origin, [1; 16], &[0; PKP], &vs, OTHER, &kv);
        assert_eq!(blob_versions(&plain), Some(kv.to_vec()));
        // with openings: the sender's `u` before its `v`, one opening for each reader after it
        let at = 1 + 16 + PKP + 2 * VP + 32;
        let more = [&[0; PKP][..], &[0; VP], &[5; 2 * OPENING]].concat();
        let open = [&plain[..at], &more, &plain[at + VP..]].concat();
        assert_eq!(blob_versions(&open), Some(kv.to_vec()));
    }
    let (closed, open) = (taxed_rows(false), taxed_rows(true));
    assert_eq!((closed.len(), open.len()), (2, 1));
    for (main, fee, r) in closed.iter().chain(&open) {
        let own = TaxedBlob { part: 2, ..*r };
        let fee = (!fee.is_empty()).then_some((&fee[..], &own));
        let got = page_reads((main, r), fee).unwrap();
        assert!(got.keys.contains(&(r.auditor_ua, 0)));
        assert_eq!(got.keys.len(), 3 + usize::from(r.fee_leg));
    }
}

/// PPX-0043: a taxed payout as the contract stores it, in each form an auditor's token has, is read by its record: the auditor it
/// names is another's here, so it is `NotThisKey`, never `Absent` or `Refused` as another layout would say.
#[tokio::test(flavor = "multi_thread")]
async fn a_taxed_payout_is_read_by_its_record_in_every_form() {
    const BLOB: Address = Address::repeat_byte(0x7a);
    for scope in [None, Some(Address::ZERO)] {
        let l = Linked::new(scope).await;
        let rows = taxed_rows(scope.is_some());
        assert!(!rows.is_empty());
        for (main, fee, r) in rows {
            put_taxed(&l, BLOB, &main, &r);
            if !fee.is_empty() {
                // the two name each other (PPX-0044)
                let own = TaxedBlob {
                    part: 2,
                    other: BLOB.into_array(),
                    ..r
                };
                put_taxed(&l, Address::from(r.other), &fee, &own);
            }
            l.w.node.s.lock().unwrap().spends = l.paid_after(6, BLOB);
            let (sdk, r) = l.fresh().await;
            let got = sdk.confidential().pqz_anon_audit_scan(r).await.unwrap();
            assert_eq!(got.spends.len(), 1);
            assert!(got.spends[0].amount == PqzAnonAuditAmount::NotThisKey);
        }
    }
}

/// PQP-0036: who a merged payout is for stands in its blob alone, and the auditor reads it there; a public withdraw without the link names
/// nobody on the chain, and none is shown.
#[tokio::test(flavor = "multi_thread")]
async fn the_payee_of_a_merged_payout_is_read_from_its_blob() {
    let (mut w, signer) = World::signing(false, KIND).await;
    let (ua, me) = (w.depositors.0, wallet(OWNER));
    let me = me.pqz_pool_spend(ua).unwrap();
    w.keyed(1);
    let n = w.sim.public(1_000);
    let n = w.sim.spend(&me, &n, 400, How::Public, Change::Kept);
    w.merged(&n, 300, &me);
    w.land();
    let r = PqzAnonAuditRequest {
        signer,
        chain: "local".into(),
        token: low(TOKEN),
        from_block: 1,
        accept_token_key_exposure: false,
    };
    let c = w.sdk.confidential();
    let got = c.pqz_anon_audit_scan(r).await.unwrap();
    let to: Vec<_> = got.spends.iter().map(|s| s.recipient.clone()).collect();
    assert_eq!(to, [None, Some(hex(&OTHER))]);
}

/// A linked withdraw, and a step-1 credit whose auditor's copy is under another key: it opens to no amount. Ciphertexts of zeros would
/// not do, they open to 0.
async fn unread_credit(scope: Option<Address>) -> Linked {
    let mut l = Linked::new(scope).await;
    let n = l.w.sim.hidden(70);
    let other = wallet(PAYEE).pqz_key(0, 0).unwrap().pk();
    let kem = match scope {
        Some(_) => l.w.node.s.lock().unwrap().open_kem.clone(),
        None => vec![],
    };
    let blob = step_one((n.no, 70), &l.w.depositors.0, &other, &kem, 0x77);
    l.w.node.s.lock().unwrap().sunk_for = l.w.depositors.0;
    let at = low(blob_ptr(n.no.into()));
    l.w.node.c.lock().unwrap().code.insert(at, hex(&blob));
    l.w.land();
    l
}

/// [`unread_credit`]'s audit on a chain that serves no `finalized` block: read at the chain profile's own.
async fn audited_by_depth(scope: Option<Address>) -> (Linked, PqzAnonAudit) {
    let mut l = unread_credit(scope).await;
    l.w.by_depth().await;
    let last = l.w.node.c.lock().unwrap().finalized;
    let got = l.audit().await;
    assert_eq!((got.block, got.deposits.len()), (last, 2));
    (l, got)
}

/// The history of an `OFFCHAIN` link: its logs and its transaction.
#[tokio::test(flavor = "multi_thread")]
async fn audit_history_read_without_a_finalized_tag() {
    let (l, got) = audited_by_depth(Some(Address::ZERO)).await;
    assert!(got.spends[0].link == l.read());
}

/// The epoch words of the hidden deposits that name this auditor.
#[tokio::test(flavor = "multi_thread")]
async fn audit_epochs_read_without_a_finalized_tag() {
    let (_, got) = audited_by_depth(None).await;
    assert!(got.deposits[1].amount == PqzAnonAuditAmount::Refused);
}

/// A step-1 credit whose words are none is `Refused` at its own place, on an `OFFCHAIN` token as under a registry key: the rest of the
/// audit is read.
#[tokio::test(flavor = "multi_thread")]
async fn a_credit_that_does_not_read_is_refused_alone() {
    for scope in [Some(Address::ZERO), None] {
        let l = unread_credit(scope).await;
        let got = l.audit().await;
        assert_eq!(got.deposits.len(), 2);
        let public = PqzAnonAuditAmount::Public {
            amount: "1000".into(),
        };
        assert!(got.deposits[0].amount == public, "{scope:?}");
        let refused = got.deposits[1].amount == PqzAnonAuditAmount::Refused;
        assert!(refused, "{scope:?}");
        assert!(got.spends[0].link == l.read(), "{scope:?}");
    }
}

/// `Absent` says the record has no copy for an auditor, which a tail with one version alone tells: a deposit's and a payout's blob whose
/// tail does not parse is `Refused`.
#[tokio::test(flavor = "multi_thread")]
async fn a_blob_that_does_not_parse_is_refused_not_absent() {
    use scaas_ua::facade::pqz_pack::{PKP, VP};
    use PqzAnonAuditAmount as A;
    const BLOB: Address = Address::repeat_byte(0x7a);
    let l = unread_credit(None).await;
    let credit = |vs: &[&[u8]], kv: &[u64]| {
        written::credit_blob(&[0; 41], [0; 16], &[0; PKP], vs, OTHER, kv)
    };
    let one = |kind: u8| {
        let mut b = credit(&[&[0; VP]], &[1]);
        let at = b.len() - 2;
        b[at] = kind;
        b
    };
    // no origin of a known kind, and a tail that parses over too few bytes
    let short = [&[0; 1 + 16][..], &one(1)[1 + 16 + PKP..]].concat();
    for (code, amount) in [
        (one(1), A::Absent),
        (one(0), A::Refused),
        (short, A::Refused),
    ] {
        let step_one = low(blob_ptr(1));
        {
            let mut c = l.w.node.c.lock().unwrap();
            for at in [step_one, low(BLOB)] {
                c.code.insert(at, hex(&code));
            }
        }
        l.w.node.s.lock().unwrap().spends = l.paid_after(5, BLOB);
        let (sdk, r) = l.fresh().await;
        let got = sdk.confidential().pqz_anon_audit_scan(r).await.unwrap();
        assert!(got.deposits[1].amount == amount, "a deposit's {amount:?}");
        assert!(got.spends[0].amount == amount, "a payout's {amount:?}");
    }
}

/// Another auditor's link, and a link still owed, are named as that; no transaction is asked for either.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_not_this_auditors_or_not_landed() {
    let mut l = Linked::new(Some(Address::ZERO)).await;
    l.w.audited(OTHER, Some(Address::ZERO));
    l.w.asked();
    assert!(l.audit().await.spends[0].link == PqzAnonAuditLink::NotThisKey);
    let ua = l.w.depositors.0;
    l.w.audited(ua, Some(Address::ZERO));
    {
        let mut s = l.w.node.s.lock().unwrap();
        let r = s.links.get_mut(&l.nf_key).unwrap();
        (r.linked, r.blob, r.keyVersion) = (false, Address::ZERO, 0);
    }
    l.w.spends.retain(|(_, event)| *event != 4);
    l.w.land();
    let (sdk, r) = l.fresh().await;
    let got = sdk.confidential().pqz_anon_audit_scan(r).await.unwrap();
    assert!(got.spends[0].link == PqzAnonAuditLink::Pending);
    assert_eq!(transactions(&l.w), 0);
}

/// PQP-0036: an export read by another store with no history at all, kept there only once it verified.
#[tokio::test(flavor = "multi_thread")]
async fn exported_evidence_is_verified_then_kept() {
    let l = Linked::new(Some(Address::ZERO)).await;
    l.audit().await;
    let c = l.w.sdk.confidential();
    let b = c.pqz_anon_audit_export(l.request()).await.unwrap();
    assert_eq!(super::import(&b).unwrap().len(), 1);
    l.pruned();
    let (sdk, r) = l.fresh().await;
    let c = sdk.confidential();
    let garbled = String::from_utf8(b.clone()).unwrap();
    let at = garbled.find("\"proof\":\"0x").unwrap() + 11;
    let digit = if &garbled[at..=at] == "0" { "1" } else { "0" };
    let garbled = [&garbled[..at], digit, &garbled[at + 1..]].concat();
    let go = async |b: &[u8]| {
        let got = c.pqz_anon_audit_import(r.clone(), b.to_vec()).await;
        got.map(|a| a.spends[0].link.clone())
    };
    assert!(go(garbled.as_bytes()).await.unwrap() == PqzAnonAuditLink::Mismatched);
    let kept = c.pqz_anon_audit_export(r.clone()).await.unwrap();
    assert!(super::import(&kept).unwrap().is_empty());
    l.w.asked();
    assert!(go(&b).await.unwrap() == l.read());
    assert_eq!(transactions(&l.w), 0);
    assert_eq!(c.pqz_anon_audit_export(r.clone()).await.unwrap(), b);
    traced(&l.w.node);
    assert_eq!(code(go(&b[1..]).await), "Argument");
    assert_eq!(traced(&l.w.node), Vec::<Value>::new());
}

/// PFS-0030, PFS-0031: evidence without a landing place reads the link. A proof the withdrawer's wallet made again, after the
/// auditor's rotation too, is shown as a replacement, kept, exported and imported again; the landed proof is written over it, it
/// never over the landed one; another link's item is none of this one's.
#[tokio::test(flavor = "multi_thread")]
async fn a_replacement_reads_the_link_and_is_shown_as_one() {
    let mut l = Linked::new(Some(Address::ZERO)).await;
    let again = (l.prove)([0xcd; 20]);
    assert_eq!((&again.u, &again.v), (&l.built.u, &l.built.v));
    assert_ne!(again.proof, l.built.proof);
    l.pruned();
    l.w.audited_next(OTHER);
    l.w.land();
    let (landed, replaced) = (l.export_of(&l.built), l.export_of(&again));
    let (sdk, r) = l.fresh().await;
    let c = sdk.confidential();
    let go = async |b: &[u8]| {
        let got = c.pqz_anon_audit_import(r.clone(), b.to_vec()).await;
        got.unwrap().spends[0].link.clone()
    };
    let kept = async || c.pqz_anon_audit_export(r.clone()).await.unwrap();
    let mut other: Value = serde_json::from_slice(&landed).unwrap();
    other["links"][0]["nullifierKey"][0] = 0xee.into();
    let other = other.to_string();
    assert!(go(other.as_bytes()).await == PqzAnonAuditLink::HistoryUnavailable);
    assert!(go(&replaced).await == l.as_read(true));
    assert_eq!(kept().await, replaced);
    let scan = c.pqz_anon_audit_scan(r.clone()).await.unwrap();
    assert!(scan.spends[0].link == l.as_read(true), "as kept");
    assert!(go(&landed).await == l.read());
    assert_eq!(kept().await, landed);
    assert!(go(&replaced).await == l.read());
    assert_eq!(kept().await, landed);
    // from the export alone, on an empty store: the same read
    let (sdk, r) = l.fresh().await;
    let c = sdk.confidential();
    let got = c.pqz_anon_audit_import(r, replaced.clone()).await.unwrap();
    assert!(got.spends[0].link == l.as_read(true));
}

/// PQP-0092: an auditor's page reads are a wallet's, request for request.
#[tokio::test(flavor = "multi_thread")]
async fn auditor_reads_equal_a_wallets_page_reads() {
    let l = Linked::new(None).await;
    let (a, r) = l.fresh().await;
    l.w.asked();
    a.confidential().pqz_anon_audit_scan(r).await.unwrap();
    let audit = l.w.asked();
    // another UA's wallet: nothing in the pool is its own
    let hash = l.w.sim.payee.payment_kem_key(1).unwrap().kem_pk_hash();
    l.w.node.s.lock().unwrap().kems = vec![(1, hash)];
    let wallet = sdk_on(MemoryStore::new(), &[&l.w.node.url]).await;
    let seed = words_in(&wallet, PAYEE).await;
    let r = request(&seed, PAYEE_UA);
    l.w.asked();
    wallet.confidential().pqz_anon_scan(r).await.unwrap();
    assert!(audit.iter().any(|x| x.starts_with("spends")));
    assert_eq!(audit, l.w.asked());
}

/// The auditor's calls take a UA key: a request that names a pool handle, or another key, is refused with nothing asked.
#[tokio::test(flavor = "multi_thread")]
async fn pool_handle_refused_for_an_audit_call() {
    let (w, key) = World::signing(false, KIND).await;
    let r = PqzAnonAuditRequest {
        signer: KeyRef::Native {
            seed: w.r.seed.clone(),
            network: "evm".into(),
            index: 0,
        },
        chain: "local".into(),
        token: low(TOKEN),
        from_block: 1,
        accept_token_key_exposure: false,
    };
    traced(&w.node);
    let c = w.sdk.confidential();
    assert_eq!(code(c.pqz_anon_audit_scan(r.clone()).await), "Argument");
    assert_eq!(code(c.pqz_anon_audit_export(r.clone()).await), "Argument");
    assert_eq!(traced(&w.node), Vec::<Value>::new());
    let good = PqzAnonAuditRequest { signer: key, ..r };
    let mut v = serde_json::to_value(&good).unwrap();
    assert!(serde_json::from_value::<PqzAnonAuditRequest>(v.clone()).is_ok());
    v["view"] = "spend".into();
    assert!(serde_json::from_value::<PqzAnonAuditRequest>(v).is_err());
}

/// The code of a hidden deposit's step 1 of `amount`, its copy under the auditor's key `pk` at [`VERSION`]; with `kem` an opening token's,
/// the auditor's opening in it (CTR-PQZ-0040). The auditor is the depositor of deposit `no` too, its counter as [`World::land`]'s record.
fn step_one((no, amount): (u32, u64), ua: &W, pk: &[u8], kem: &[u8], seed: u8) -> Vec<u8> {
    let pool = scaas_ua::facade::pqz_pool::vectors_pqz_pool_sink_key(&token().chain_uid).unwrap();
    let sink = scaas_ua::pqz_pool_sink();
    let origin = written::from_balance(ua, no.into());
    op_one(
        amount,
        (&sink, &pool, &[], 0),
        (ua, pk, kem),
        (seed, &origin),
    )
}

/// Op 1's blob of `amount` for `to` (its UA, PQZ key, opening KEM key and their version; the sink has no opening), and the auditor's
/// copy; `origin` its payment's. A payout of the pool has the same layout.
fn op_one(
    amount: u64,
    (to, pk_t, kem_t, version): (&W, &[u8], &[u8], u64),
    (ua, pk, kem): (&W, &[u8], &[u8]),
    (seed, origin): (u8, &[u8]),
) -> Vec<u8> {
    use scaas_ua::facade::pqz_ffi::opening::{self as op, Party, Role};
    use scaas_ua::facade::pqz_ffi::pqzl::keygen;
    let t = token();
    let key = |k: &[u8]| -> Box<[u8; scaas_ua::facade::pqz_ffi::stmt::PK_BYTES]> {
        k.to_vec().into_boxed_slice().try_into().unwrap()
    };
    let (own, pk_t, pk_a) = (keygen(&[0x46; 32]).unwrap(), key(pk_t), key(pk));
    let d = core::array::from_fn(|i| ((amount >> (4 * i)) & 15) as u8);
    let s = op::enc_split(&own.pk, [2; 16], to, &pk_t, d, Some(&pk_a), &[seed; 32]);
    let s = s.unwrap().unwrap();
    let (u, vs) = (op::pack(&s.leg.u[..]), &s.leg.vs);
    let mut b = [
        &[0u8][..],
        &[0x5a; 16],
        &u,
        &op::pack(&vs[0]),
        &op::pack(&vs[1]),
        to,
    ]
    .concat();
    if !kem.is_empty() {
        b.extend(&u);
    }
    b.extend(op::pack(&vs[0]));
    if !kem.is_empty() {
        let party = |ua, pk, v, kem_pk, key_version| Party {
            ua,
            key_version,
            pk,
            kem_pk,
            v,
            opening: &[],
        };
        let c = op::Credit {
            chain_uid: &t.chain_uid,
            token: &t.token,
            u: &s.leg.u,
            to: party(to, &pk_t, &vs[0], kem_t, version),
            auditor: Some(party(ua, &pk_a, &vs[1], kem, VERSION)),
        };
        let a = c.auditor.as_ref().unwrap();
        b.extend(match kem_t.is_empty() {
            true => vec![0; op::OPENING],
            false => op::seal(Role::Recipient, &c, &c.to, &s.seed_leg).unwrap(),
        });
        b.extend(op::seal(Role::Auditor, &c, a, &s.seed_leg).unwrap());
    }
    b.extend([0x0e; 32]);
    b.extend(version.to_be_bytes());
    b.extend(VERSION.to_be_bytes());
    b.extend(origin);
    b.push(2);
    b
}

/// Two nodes that serve `code` at `ptr` beside all `w` has, and three audits of one new store over them, the third once the chain has
/// [`grown`]: the first one's answer and that of the one after the user's reread over `w`'s own words, then what each node was asked by
/// each of the three.
async fn audits(
    w: &World,
    ptr: Address,
    code: &[u8],
) -> ((PqzAnonAudit, PqzAnonAudit), Vec<[Vec<Value>; 2]>) {
    let (a, b) = (w.second().await, w.second().await);
    for n in [&a, &b] {
        n.c.lock().unwrap().code.insert(low(ptr), hex(code));
    }
    let sdk = sdk_on(MemoryStore::new(), &[&a.url, &b.url]).await;
    let seed = words_in(&sdk, OWNER).await;
    let r = PqzAnonAuditRequest {
        signer: KeyRef::Ua {
            seed: seed.clone(),
            kind: KIND,
            account: 0,
            index: 0,
        },
        chain: "local".into(),
        token: low(TOKEN),
        from_block: 1,
        accept_token_key_exposure: false,
    };
    let c = sdk.confidential();
    for n in [&a, &b] {
        traced(n);
    }
    let first = c.pqz_anon_audit_scan(r.clone()).await.unwrap();
    // what a later audit says of the same records
    let of = |mut a: PqzAnonAudit| {
        a.deposits.truncate(first.deposits.len());
        a.spends.truncate(first.spends.len());
        a
    };
    let same = |a: PqzAnonAudit| {
        let a = of(a);
        a.deposits == first.deposits && a.spends == first.spends
    };
    let mut all = vec![];
    for i in 0..3 {
        let asked = [traced(&a), traced(&b)];
        assert!(asked.iter().any(|l| !l.is_empty()));
        all.push(asked);
        if i == 1 {
            grown(&a);
            grown(&b);
        }
        if i < 2 {
            assert!(same(c.pqz_anon_audit_scan(r.clone()).await.unwrap()));
        }
    }
    // the chain's own words again: the user's own reread takes them, no audit before it
    let own = w.node.c.lock().unwrap().code[&low(ptr)].clone();
    for n in [&a, &b] {
        n.c.lock().unwrap().code.insert(low(ptr), own.clone());
    }
    assert!(
        same(c.pqz_anon_audit_scan(r.clone()).await.unwrap()),
        "asked for again before the user's reread"
    );
    let scan = request(&seed, w.depositors.0);
    c.pqz_anon_replay(scan).await.unwrap();
    let healed = of(c.pqz_anon_audit_scan(r).await.unwrap());
    ((first, healed), all)
}

/// ARCH-POS-0013, CLI-UAL-0037: whether a ciphertext under the auditor's registry key read is told by no request, in the same run or a later
/// one, whoever served it: a deposit's credit, a link and a hidden payout.
#[tokio::test(flavor = "multi_thread")]
async fn what_a_registry_key_reads_shows_in_no_request() {
    use scaas_ua::facade::pqz_pack::{PKP, VP};
    use PqzAnonAuditAmount as A;
    let value = |n: &str| A::Value { amount: n.into() };
    let mut l = Linked::new(None).await;
    let (ua, n) = (l.w.depositors.0, l.w.sim.hidden(70));
    let own = crate::text::unhex(&l.w.node.c.lock().unwrap().code[&low(KEY_PTR)]).unwrap();
    let other = wallet(PAYEE).pqz_key(0, 0).unwrap().pk();
    let (good, bad) = (
        step_one((n.no, 70), &ua, &own[1..], &[], 0x77),
        step_one((n.no, 70), &ua, &other, &[], 0x77),
    );
    let ptr = blob_ptr(n.no.into());
    l.w.node.s.lock().unwrap().sunk_for = ua;
    l.w.node.c.lock().unwrap().code.insert(low(ptr), hex(&good));
    l.w.land();
    let ((read, _), asked) = audits(&l.w, ptr, &good).await;
    assert!(read.deposits[1].amount == value("70") && read.spends[0].link == l.read());
    let ((refused, healed), same) = audits(&l.w, ptr, &bad).await;
    assert!(refused.deposits[1].amount == A::Refused && healed.deposits == read.deposits);
    assert_eq!(asked, same, "a deposit's credit");

    let mut bad = crate::text::unhex(&l.w.node.c.lock().unwrap().code[&low(LINK_PTR)]).unwrap();
    // the first digit of the auditor's copy
    let at = bad.len() - VP;
    bad[at] ^= 0x40;
    let ((refused, healed), same) = audits(&l.w, LINK_PTR, &bad).await;
    assert!(refused.spends[0].link != l.read() && healed.spends[0].link == l.read());
    assert_eq!(asked, same, "a link");

    // under the shared scoped key, with the credit's opening
    let mut l = Linked::new(Some(Address::ZERO)).await;
    let (ua, n) = (l.w.depositors.0, l.w.sim.hidden(70));
    let own = crate::text::unhex(&l.w.node.c.lock().unwrap().code[&low(KEY_PTR)]).unwrap();
    let kem = l.w.node.s.lock().unwrap().open_kem.clone();
    let good = step_one((n.no, 70), &ua, &own[1..], &kem, 0x77);
    let bad = step_one((n.no, 70), &ua, &other, &kem, 0x77);
    let ptr = blob_ptr(n.no.into());
    l.w.node.s.lock().unwrap().sunk_for = ua;
    l.w.node.c.lock().unwrap().code.insert(low(ptr), hex(&good));
    l.w.land();
    let ((read, _), asked) = audits(&l.w, ptr, &good).await;
    assert!(read.deposits[1].amount == value("70"), "a scoped key");
    let ((refused, healed), same) = audits(&l.w, ptr, &bad).await;
    assert!(refused.deposits[1].amount == A::Refused && healed.deposits == read.deposits);
    assert_eq!(asked, same, "a scoped key's credit");

    let (mut w, _) = World::signing(false, KIND).await;
    let (ua, me) = (w.depositors.0, wallet(OWNER));
    let me = me.pqz_pool_spend(ua).unwrap();
    w.keyed(1);
    w.audited(ua, None);
    let n = w.sim.public(1_000);
    w.merged(&n, 300, &me);
    w.land();
    let ptr = payout_ptr(&w.sim.spends[0].key);
    let good = crate::text::unhex(&w.node.c.lock().unwrap().code[&low(ptr)]).unwrap();
    // the payee's copy in the auditor's place
    let (mut bad, at) = (good.clone(), 1 + 16 + PKP);
    bad.copy_within(at..at + VP, at + VP);
    let ((read, _), asked) = audits(&w, ptr, &good).await;
    assert!(read.spends[0].amount == value("300"));
    let ((refused, healed), same) = audits(&w, ptr, &bad).await;
    assert!(refused.spends[0].amount == A::Refused && healed.spends == read.spends);
    assert_eq!(asked, same, "a payout");
}
