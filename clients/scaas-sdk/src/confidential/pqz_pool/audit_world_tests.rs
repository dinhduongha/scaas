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
use scaas_rpc::Policy;
use scaas_ua::facade::pqz_pool::{
    Line, PqzPoolDomain, PqzPoolKeyRecord, PqzPoolLinkArgs, PqzPoolLinkBuilt, PqzPoolLinkRecord,
    PqzPoolReaderKey, PqzPoolRules, PqzPoolSender, Spent,
};
use scaas_ua::wallet::PqzHeldOpening;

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
        let built = me
            .prove_link(&PqzPoolLinkArgs {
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
                    key: &pk,
                    open_kem,
                    record: &record,
                },
                sender: PqzPoolSender {
                    relayer: [0xab; 20],
                    fee_recipient: [0xfe; 32],
                    valid_until_block: 900,
                },
            })
            .unwrap();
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
        PqzAnonAuditLink::Deposit {
            deposit_no: self.no,
        }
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
        let l = Linked::new(scope).await;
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
        l.pruned();
        l.w.later();
        assert!(l.audit().await.spends[0].link == l.read());
        assert_eq!(transactions(&l.w), 0);
    }
}

/// PQP-0036: history unavailable, evidence not shown to be the landed one, a landed proof that does not verify: three names, no
/// amount, and none of them kept.
#[tokio::test(flavor = "multi_thread")]
async fn each_unread_case_shown_as_unread() {
    use PqzAnonAuditLink as L;
    let l = Linked::new(Some(Address::ZERO)).await;
    let mut bad = l.built.proof.clone();
    *bad.last_mut().unwrap() ^= 1;
    let bad = l.calldata(&bad);
    let shown = async || l.audit().await.spends[0].link.clone();
    l.pruned();
    assert!(shown().await == L::HistoryUnavailable);
    l.sent(TOKEN, &bad);
    assert!(shown().await == L::LandedProofRefused);
    // a batch's call may be one that did not land: nobody is blamed
    let batch = [&[0x11; 36][..], &bad].concat();
    l.sent(OTHER_TO, &batch);
    assert!(shown().await == L::Mismatched);
    // beside the one that landed, it hides nothing
    l.sent(
        OTHER_TO,
        &[&batch[..], &l.calldata(&l.built.proof)].concat(),
    );
    assert!(shown().await == l.read());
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
        assert_eq!(l.w.asked(), Vec::<String>::new());
        assert_eq!(l.w.node.s.lock().unwrap().left, Some(100 - CONFIG));
    }
    assert_eq!(kems.load(std::sync::atomic::Ordering::SeqCst), 0);
    l.w.node.s.lock().unwrap().left = None;
    l.w.scan().await;
}

/// The log's entries of `l`'s spend: its step A for [`OTHER`], its link, and the step B of `event` that pays by the blob at `blob`, its
/// auditor copy to the auditor of `epoch`.
fn paid_by(l: &Linked, event: u8, blob: Address, epoch: u32) -> Vec<super::super::pages::Spend> {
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
    written::link(&mut r, landed.blob, landed.keyVersion);
    written::step_b(&mut r, event, blob);
    r.nullifier.auditorEpoch = epoch;
    let of = |e| super::super::pages::Spend {
        spendEvent: e,
        ..r.clone()
    };
    [3, 4, event].map(of).to_vec()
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
    let blob = |n| op_one(n, (&OTHER, &theirs, &kem, 1), (&ua, &own[1..], &kem), 0x71);
    let good = blob(70);
    // `… ‖ O_t ‖ O_a ‖ ownTag ‖ kv ‖ n`
    let end = good.len() - (32 + 8 * 2 + 1);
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
    let credit = step_one(70, ua, &own[1..], &kem, 0x77);
    let payout = op_one(71, (&OTHER, &theirs, &kem, 1), (ua, &own[1..], &kem), 0x71);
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

    let mut bad = l.built.proof.clone();
    *bad.last_mut().unwrap() ^= 1;
    l.sent(TOKEN, &l.calldata(&bad));
    let (sdk, r) = l.fresh().await;
    let got = sdk.confidential().pqz_anon_audit_scan(accepted(r)).await;
    let got = got.unwrap();
    assert!(got.spends[0].link == PqzAnonAuditLink::LandedProofRefused);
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

/// PPX-0043, PQP-0116: a taxed payout is read by its record, each leg to the account the blob names, and a copy that opens to nothing
/// says so for its leg alone; its link reads. An untaxed step B is this auditor's to read by op 1's layout, its garbage copy `Refused`.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_anon_audit_scan_taxed_payout() {
    use scaas_ua::facade::pqz_pack::{PKP, VP};
    const BLOB: Address = Address::repeat_byte(0x7a);
    let l = Linked::new(None).await;
    // op 1's layout by its length and tail: the recipient's version and the auditor's
    let mut blob = vec![0; 1 + 16 + PKP + 2 * VP + 32];
    for v in [1, VERSION] {
        blob.extend(v.to_be_bytes());
    }
    blob.push(2);
    const TAX: W = [0x7a; 32];
    let v = vec![0xff; VP];
    let copies = [&v[..], &v[..]];
    let main = written::taxed_blob(
        ([4; 16], &vec![0; PKP]),
        [(&copies, OTHER), (&copies, TAX)],
        ([9; 32], [0; 44]),
        &[1, 1, VERSION],
    );
    let record = super::super::super::tax_seller::abi::TaxedBlobView {
        part: 1,
        pool: true,
        auditorOn: true,
        taxClass: 1,
        auditorUA: l.w.depositors.0.into(),
        ..Default::default()
    };
    for (event, code) in [(5, &blob), (6, &main)] {
        {
            let mut c = l.w.node.c.lock().unwrap();
            c.code.insert(low(BLOB), hex(code));
            let call = super::super::super::tax_seller::abi::taxedBlobCall { blob: BLOB };
            let data = hex(&alloy::sol_types::SolCall::abi_encode(&call));
            let r = alloy::sol_types::SolValue::abi_encode(&record);
            c.answers.push((low(TOKEN), data, hex(&r)));
        }
        let paid = paid_by(&l, event, BLOB, 0);
        l.w.node.s.lock().unwrap().spends = paid;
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
    let pool = scaas_ua::facade::pqz_pool::vectors_pqz_pool_sink_key(&token().chain_uid).unwrap();
    let sink = scaas_ua::pqz_pool_sink();
    op_one(amount, (&sink, &pool, &[], 0), (ua, pk, kem), seed)
}

/// Op 1's blob of `amount` for `to` (its UA, PQZ key, opening KEM key and their version; the sink has no opening), and the auditor's
/// copy. A payout of the pool has the same layout.
fn op_one(
    amount: u64,
    (to, pk_t, kem_t, version): (&W, &[u8], &[u8], u64),
    (ua, pk, kem): (&W, &[u8], &[u8]),
    seed: u8,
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
