// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 33 over the scripted pool of the scan's tests: one real link proof (op 14) for the auditor's registry key
//! or its three-key handle, read by the public calls. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::super::pages::abi::PqzPoolLinkRecord as Landed;
use super::super::world::fake_chain::{hash_of, CHAIN_ID};
use super::super::world::*;
use super::super::written;
use super::abi::{PqzPoolDigest, PqzPoolLink, PqzPoolLinkOpen, PqzSignedVerdict};
use super::*;
use crate::vault::MemoryStore;
use alloy::primitives::U256;
use scaas_ua::facade::pqz_pool::{
    Line, PqzPoolDomain, PqzPoolKeyRecord, PqzPoolLinkArgs, PqzPoolLinkBuilt, PqzPoolLinkRecord,
    PqzPoolReaderKey, PqzPoolRules, PqzPoolSender, Spent,
};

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
        let (mut w, key) = World::signing(false, KIND).await;
        let (ua, of, t) = (w.depositors.0, wallet(OWNER), token());
        let me = of.pqz_pool_spend(ua).unwrap();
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
        let (pk, kem) = match scope {
            None => (of.pqz_key_version(0, 0, VERSION).unwrap().pk(), vec![]),
            Some(own) => {
                let s = KeyScope {
                    account: 0,
                    index: 0,
                    ua,
                    kind: KIND,
                    chain_uid: t.chain_uid,
                    token: (!own.is_zero()).then_some(own.into_array()),
                    version: VERSION,
                };
                let k = of.pqz_scoped_key(&s).unwrap();
                // the shared key goes with an opening (CTR-PQZ-0037), the token's own has none here
                let kem = own.is_zero().then(|| k.open_kem_pk());
                (k.pk(), kem.unwrap_or_default())
            }
        };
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
                sender: PqzPoolSender {
                    relayer,
                    fee_recipient: [0xfe; 32],
                    valid_until_block: 900,
                },
            })
            .unwrap()
        };
        let built = prove([0xab; 20]);
        let nf_key = key_of(&nf);
        w.audited(ua, scope);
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

/// CTR-PQZ-0037, PQP-0116: a token with its own key and no opening is refused whole to its auditor, on its configuration: no list, no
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
        assert_eq!(code(got), "PqzOpeningUnsupported");
        assert_eq!(l.w.asked(), Vec::<String>::new());
        assert_eq!(l.w.node.s.lock().unwrap().left, Some(100 - CONFIG));
    }
    assert_eq!(kems.load(std::sync::atomic::Ordering::SeqCst), 0);
    l.w.node.s.lock().unwrap().left = None;
    l.w.scan().await;
}

/// PPX-0043, PQP-0116: a taxed payout's amounts are not read, whatever its blob holds, and its link is. The same record landed by an
/// untaxed step B is this auditor's to read, and its garbage copy `Refused`.
#[tokio::test(flavor = "multi_thread")]
async fn audit_scan_taxed_spend_is_no_read() {
    use scaas_ua::facade::pqz_pack::{PKP, VP};
    const BLOB: Address = Address::repeat_byte(0x7a);
    let l = Linked::new(None).await;
    // op 1's layout by its length and tail: the recipient's version and the auditor's
    let mut blob = vec![0; 1 + 16 + PKP + 2 * VP + 32];
    for v in [1, VERSION] {
        blob.extend(v.to_be_bytes());
    }
    blob.extend([[0; 64].as_slice(), &[2]].concat()); // a pool payout's origin (PFS-0003)
    blob.push(2);
    l.w.node
        .c
        .lock()
        .unwrap()
        .code
        .insert(low(BLOB), hex(&blob));
    let record = |event| {
        let first = written::First {
            key: l.nf_key,
            fee: 11,
            ..Default::default()
        };
        let owed = written::Owed {
            to: OTHER,
            ..Default::default()
        };
        let s = l.w.node.s.lock().unwrap();
        let landed = &s.links[&l.nf_key];
        let link = written::Linked {
            commit: landed.linkCommit.clone(),
            ..Default::default()
        };
        let mut r = written::step_a(first, &owed, Some(&link));
        written::link(&mut r, landed);
        written::step_b(&mut r, event, BLOB);
        r
    };
    // the log's entries of that key: its step A, its link, the payout
    let log = |event| {
        let of = |e| super::super::pages::Spend {
            spendEvent: e,
            ..record(event)
        };
        [3, 4, event].map(of).to_vec()
    };
    for (event, amount) in [
        (5, PqzAnonAuditAmount::Refused),
        (6, PqzAnonAuditAmount::NoRead),
    ] {
        l.w.node.s.lock().unwrap().spends = log(event);
        let (sdk, r) = l.fresh().await;
        let got = sdk.confidential().pqz_anon_audit_scan(r).await.unwrap();
        assert_eq!(got.spends.len(), 1);
        assert_eq!(got.spends[0].recipient, Some(hex(&OTHER)));
        assert!(got.spends[0].amount == amount, "event {event}");
        assert!(got.spends[0].link == l.read(), "event {event}");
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
    };
    let c = w.sdk.confidential();
    let got = c.pqz_anon_audit_scan(r).await.unwrap();
    let to: Vec<_> = got.spends.iter().map(|s| s.recipient.clone()).collect();
    assert_eq!(to, [None, Some(hex(&OTHER))]);
}

/// A linked withdraw, and a step-1 credit whose words are none.
async fn unread_credit(scope: Option<Address>) -> Linked {
    use scaas_ua::facade::pqz_pack::{PKP, VP};
    let mut l = Linked::new(scope).await;
    let n = l.w.sim.hidden(70);
    // the tail alone is an op's: the recipient's version and the auditor's
    let mut blob = vec![0; 1 + 16 + PKP + 2 * VP + 32];
    for v in [1, VERSION] {
        blob.extend(v.to_be_bytes());
    }
    blob.extend([[0; 40].as_slice(), &[1]].concat()); // a step 1's origin (PFS-0003)
    blob.push(2);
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
    l.w.asked();
    assert_eq!(code(go(&b[1..]).await), "Argument");
    assert_eq!(l.w.asked(), Vec::<String>::new());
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
    };
    w.asked();
    let c = w.sdk.confidential();
    assert_eq!(code(c.pqz_anon_audit_scan(r.clone()).await), "Argument");
    assert_eq!(code(c.pqz_anon_audit_export(r.clone()).await), "Argument");
    assert_eq!(w.asked(), Vec::<String>::new());
    let good = PqzAnonAuditRequest { signer: key, ..r };
    let mut v = serde_json::to_value(&good).unwrap();
    assert!(serde_json::from_value::<PqzAnonAuditRequest>(v.clone()).is_ok());
    v["view"] = "spend".into();
    assert!(serde_json::from_value::<PqzAnonAuditRequest>(v).is_err());
}

/// The code of a hidden deposit's step 1 of `amount`, its copy under the auditor's key `pk` at [`VERSION`]; with `kem` an opening token's,
/// the auditor's opening in it (CTR-PQZ-0040).
fn step_one(amount: u64, ua: &W, pk: &[u8], kem: &[u8], seed: u8) -> Vec<u8> {
    use scaas_ua::facade::pqz_ffi::opening::{self as op, Party, Role};
    use scaas_ua::facade::pqz_ffi::pqzl::keygen;
    let (t, to) = (token(), scaas_ua::pqz_pool_sink());
    let key = |k: Vec<u8>| -> Box<[u8; scaas_ua::facade::pqz_ffi::stmt::PK_BYTES]> {
        k.into_boxed_slice().try_into().unwrap()
    };
    let pool = scaas_ua::facade::pqz_pool::vectors_pqz_pool_sink_key(&t.chain_uid).unwrap();
    let (own, pk_t, pk_a) = (keygen(&[0x46; 32]).unwrap(), key(pool), key(pk.to_vec()));
    let d = core::array::from_fn(|i| ((amount >> (4 * i)) & 15) as u8);
    let s = op::enc_split(&own.pk, [2; 16], &to, &pk_t, d, Some(&pk_a), &[seed; 32]);
    let s = s.unwrap().unwrap();
    let (u, vs) = (op::pack(&s.leg.u[..]), &s.leg.vs);
    let mut b = [
        &[0u8][..],
        &[0x5a; 16],
        &u,
        &op::pack(&vs[0]),
        &op::pack(&vs[1]),
        &to,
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
            to: party(&to, &pk_t, &vs[0], &[], 0),
            auditor: Some(party(ua, &pk_a, &vs[1], kem, VERSION)),
        };
        let a = c.auditor.as_ref().unwrap();
        b.extend(vec![0; op::OPENING]);
        b.extend(op::seal(Role::Auditor, &c, a, &s.seed_leg).unwrap());
    }
    b.extend([0x0e; 32]);
    b.extend(0u64.to_be_bytes());
    b.extend(VERSION.to_be_bytes());
    b.extend([[0; 40].as_slice(), &[1]].concat()); // a step 1's origin (PFS-0003)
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
        step_one(70, &ua, &own[1..], &[], 0x77),
        step_one(70, &ua, &other, &[], 0x77),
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
    let good = step_one(70, &ua, &own[1..], &kem, 0x77);
    let bad = step_one(70, &ua, &other, &kem, 0x77);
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
