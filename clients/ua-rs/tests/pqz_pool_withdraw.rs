// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 14 (PQP-0026, PQP-0027, PQP-0028, PQP-0032, PQP-0033, PQP-0064, PQP-0114): the public withdraw, step A, the
//! merged hidden withdraw and step B, proved from the seed and the words read; a pass only as it was confirmed; a step B's
//! amount held to its record's `cw` before anything is encrypted, in every token form and with nothing remembered. The rows of
//! `pqz-pool/<set>/{typed,notes}.json` under feature `vectors`. Task 15 (PQP-0030, PQP-0036): the ragequit, the cooperative
//! exit's owner proof and its handoff, the link with its `n` held to `linkCommit`. UNAUDITED.
// a build without a pool makes no withdraw: every command refuses there (controller call 8, Task 22's test)
#![cfg(not(feature = "pqz-set-n2816-kmax65536"))]
#[cfg(feature = "vectors")]
mod lock_during;
use pqz_ffi::pool::hash::{self as ph, PoolMatrix, PoolSet};
use pqz_ffi::pqzl::{keygen, PK_BYTES};
use pqz_ffi::stmt::pool::{
    decode_pool, op_tag, Amount, Body, Flags, Payout, PoolName, PoolStmt, PQZH_POOL_ID_MDS,
    PQZH_POOL_ID_P2,
};
use scaas_ua::facade::pqz_pack::unpack;
use scaas_ua::facade::pqz_pool::tree::{TreeFollow, TreePath, TreeState, Trees};
use scaas_ua::facade::pqz_pool::{
    pass_lines, pqz_key_hash, Elem, PqzPoolDeliveryAt, PqzPoolDomain, PqzPoolIssueRead,
    PqzPoolKeyRecord, PqzPoolNoteSpent, PqzPoolOpening, PqzPoolOutput, PqzPoolPass,
    PqzPoolPassLine, PqzPoolPassShown, PqzPoolPayTo, PqzPoolReaderKey, PqzPoolRequest,
    PqzPoolRequestOrigin, PqzPoolRules, PqzPoolSender, PqzPoolSpend, PqzPoolSpendArgs,
    PqzPoolStepARecord, PqzPoolStepBArgs, PqzPoolStepBTo, PqzPoolToken, PqzPoolWithdrawBuilt,
    POOL_NO_DEPOSIT,
};
use scaas_ua::keccak256;
use scaas_ua::wallet::{pqz_pool_typed_data, Error, PqzPoolPayee, Wallet};
use serde_json::{json, Value};

const WORDS: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const PAYEE: &str =
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
const UA: [u8; 32] = [0x51; 32];
const PAYEE_UA: [u8; 32] = [0x52; 32];
const AUD: [u8; 32] = [0xAD; 32];
const UID: [u8; 32] = [0xC1; 32];
const TOKEN: [u8; 20] = [0x11; 20];
const NO: u32 = 7;
const V: u64 = 10_000_000_000_007;
const W: u64 = 4_300_000_000_000;
const SALT: [u8; 16] = [0x5A; 16];
const DOMAIN: PqzPoolDomain = PqzPoolDomain {
    contract: TOKEN,
    chain_id: 22779,
    chain_uid: UID,
};
const SENDER: PqzPoolSender = PqzPoolSender {
    relayer: [0xAB; 20],
    fee_recipient: [0xFE; 32],
    valid_until_block: 900,
};
/// A token of the merged form, no auditor, `LINEAGE`.
const MERGED: PqzPoolRules = PqzPoolRules {
    creator: false,
    association: false,
    auditor_link: false,
    withdraw_form: 1,
    auditor: false,
    opening: false,
    key_scope: 1,
    reads_agreed: true,
};
const CREATOR: PqzPoolRules = PqzPoolRules {
    creator: true,
    ..MERGED
};
/// An `OFFCHAIN` token's: two steps, the auditor's copy, openings.
const OPENING: PqzPoolRules = PqzPoolRules {
    withdraw_form: 2,
    auditor: true,
    opening: true,
    key_scope: 3,
    ..MERGED
};
/// The same without openings.
const PLAIN: PqzPoolRules = PqzPoolRules {
    opening: false,
    ..OPENING
};

fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn elem(b: &[u8]) -> Elem {
    core::array::from_fn(|i| u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().unwrap()))
}
fn digest(v: &Value) -> Elem {
    elem(&[h(&v["w0"]), h(&v["w1"])].concat())
}
fn wallet(words: &str) -> Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    Wallet::from_mnemonic(words, "").unwrap()
}
fn set() -> PoolSet {
    PoolSet::from_name(pqz_ffi::stmt::SET).unwrap()
}
fn token(matrix: PoolMatrix) -> PqzPoolToken {
    PqzPoolToken {
        chain_uid: UID,
        token: TOKEN,
        set: set(),
        matrix,
        pool_psid: match matrix {
            PoolMatrix::Mds => PQZH_POOL_ID_MDS,
            PoolMatrix::P2 => PQZH_POOL_ID_P2,
        },
    }
}
/// This thread's `(derivations, pool proofs)`; zeros in a build that does not count them.
fn uses() -> (usize, usize) {
    #[cfg(feature = "vectors")]
    {
        use scaas_ua::facade::pqz_pool as p;
        (
            p::vectors_pqz_pool_derivations(),
            p::vectors_pqz_pool_proves(),
        )
    }
    #[cfg(not(feature = "vectors"))]
    (0, 0)
}
fn proves() -> usize {
    uses().1
}

/// A hash instance's calls, written here from PQP-0011's table.
#[derive(Clone, Copy)]
struct H(PqzPoolToken);
impl H {
    fn q(&self) -> u64 {
        ph::constants(self.0.set, self.0.matrix).q
    }
    fn pi(&self) -> [u64; 6] {
        let q = self.q();
        let mask = u64::MAX >> q.leading_zeros();
        let mut out = vec![];
        for ctr in 0u64.. {
            let d = [
                &b"SCAAS-POOL-DOM-V0"[..],
                &self.0.chain_uid,
                &self.0.token,
                &ctr.to_be_bytes(),
            ]
            .concat();
            for w in keccak256(&d).as_chunks::<8>().0 {
                let w = u64::from_be_bytes(*w) & mask;
                if w < q {
                    out.push(w);
                }
            }
            if out.len() >= 6 {
                break;
            }
        }
        out[..6].try_into().unwrap()
    }
    fn sponge(&self, tag: u64, add: &[u64], m: &[u64]) -> Elem {
        let mut o = [0; 8];
        ph::sponge(self.0.set, self.0.matrix, tag, &self.dom(add), m, &mut o).unwrap();
        o
    }
    fn two(&self, tag: u64, add: &[u64], x: &Elem, y: &Elem) -> Elem {
        let mut o = [0; 8];
        ph::tcompress(self.0.set, self.0.matrix, tag, &self.dom(add), x, y, &mut o).unwrap();
        o
    }
    fn dom(&self, add: &[u64]) -> [u64; 6] {
        let mut d = self.pi();
        for (w, a) in d.iter_mut().zip(add) {
            *w = (*w + a % self.q()) % self.q();
        }
        d
    }
    fn label(&self, no: u32) -> Elem {
        self.sponge(6, &[], &[no.into()])
    }
    fn leaf(&self, v: u64, beta: bool, no: u32, p: &Elem) -> Elem {
        let head = [v & 0xFFFF_FFFF, v >> 32, beta.into()];
        self.sponge(1, &[], &[&head[..], &self.label(no), p].concat())
    }
}

/// A leaf tree with `leaf` at index 3 and its path.
struct Tree {
    path: TreePath,
    roots: Vec<Elem>,
    count: u64,
}
fn tree(t: &PqzPoolToken, leaf: Elem) -> Tree {
    let trees = Trees::new(t.set, t.matrix, &t.chain_uid, &t.token);
    let leaves = [[1; 8], [2; 8], [3; 8], leaf, [5; 8]];
    let run = trees
        .leaf_run(&TreeState::empty(), &[&leaves], Some(&TreeFollow::new(3)))
        .unwrap();
    Tree {
        path: run.path.unwrap(),
        roots: vec![[9; 8], run.root],
        count: 5,
    }
}
/// The association tree with the label of `no` at its number, and its path.
fn association(t: &PqzPoolToken, no: u32) -> (TreePath, Vec<Elem>) {
    let trees = Trees::new(t.set, t.matrix, &t.chain_uid, &t.token);
    let mut leaves = vec![[4; 8]; no as usize];
    leaves.push(trees.association_leaf(&trees.label(no)).unwrap());
    let run = trees
        .leaf_run(&TreeState::empty(), &[&leaves], Some(&TreeFollow::new(no)))
        .unwrap();
    (run.path.unwrap(), vec![run.root])
}

/// The spender with a self-deposit of `V` in the tree, a payee, the payout's keys.
struct World {
    t: PqzPoolToken,
    w: Wallet,
    h: PqzPoolSpend,
    _p: Wallet,
    payee: PqzPoolSpend,
    tree: Tree,
    asp: (TreePath, Vec<Elem>),
    pk_r: Vec<u8>,
    pk_a: Vec<u8>,
    open_r: Vec<u8>,
    open_a: Vec<u8>,
}
fn pk(seed: u8) -> Vec<u8> {
    keygen(&[seed; 32]).unwrap().pk.to_vec()
}
fn open_seed(seed: u8, ua: &[u8; 32]) -> [u8; 96] {
    pqz_ffi::opening::open_kem_seed(&[seed; 64], ua, &UID, None, 3)
}
fn world(matrix: PoolMatrix) -> World {
    let (w, p) = (wallet(WORDS), wallet(PAYEE));
    let (h, payee) = (
        w.pqz_pool_spend(UA).unwrap(),
        p.pqz_pool_spend(PAYEE_UA).unwrap(),
    );
    let t = token(matrix);
    World {
        tree: tree(&t, own_leaf(&h, &t, &SALT)),
        asp: association(&t, NO),
        t,
        w,
        h,
        _p: p,
        payee,
        pk_r: pk(2),
        pk_a: pk(3),
        open_r: pqz_ffi::opening::open_kem_pk(&open_seed(0x42, &PAYEE_UA)),
        open_a: pqz_ffi::opening::open_kem_pk(&open_seed(0x43, &AUD)),
    }
}
/// The leaf of `h`'s public deposit `NO` of `V` for itself under `salt`: from the precommitment the deposit's own call gives.
fn own_leaf(h: &PqzPoolSpend, t: &PqzPoolToken, salt: &[u8; 16]) -> Elem {
    let a = h.address(t.set, t.matrix, 0, 0).unwrap();
    let rho = rho_of(h, t, salt);
    let hash = H(*t);
    hash.leaf(V, false, NO, &hash.two(7, &[], &a, &rho))
}
/// The deposit's `ρ` (PQP-0090): read from the handle under `vectors`; in the other cell from a second derivation here.
fn rho_of(h: &PqzPoolSpend, t: &PqzPoolToken, salt: &[u8; 16]) -> Elem {
    #[cfg(feature = "vectors")]
    {
        use scaas_ua::facade::pqz_pool::{Line, Out};
        let line = Line::Rho {
            chain_uid: t.chain_uid,
            token: t.token,
            salt: *salt,
        };
        match h.vectors_derive(t.set, &line).unwrap() {
            Out::W(w) => w,
            Out::Bytes(_) => panic!("an element"),
        }
    }
    #[cfg(not(feature = "vectors"))]
    {
        let seed = bip39::Mnemonic::parse_normalized(WORDS)
            .unwrap()
            .to_seed("");
        let hk = |ikm: &[u8], salt: &[u8], info: &[u8], n: usize| {
            let mut o = vec![0; n];
            hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), ikm)
                .expand(info, &mut o)
                .unwrap();
            o
        };
        let ps = hk(
            &seed,
            b"scaas.ua.pq.v1",
            &[&b"scaas.pqz-pool.v1"[..], &h.ua()].concat(),
            32,
        );
        let fvk = hk(&ps, &[], b"SCAAS-PQZ-POOL-FVK-V1", 32);
        let info = [&b"SCAAS-PQZ-POOL-RHO-V1"[..], &t.chain_uid, &t.token, salt].concat();
        let q = ph::constants(t.set, t.matrix).q;
        let mut out = vec![];
        for c in 0u32.. {
            for x in hk(&fvk, &[], &[&info[..], &c.to_be_bytes()].concat(), 64).chunks(8) {
                let w = u64::from_be_bytes(x.try_into().unwrap()) & (u64::MAX >> q.leading_zeros());
                if w < q {
                    out.push(w);
                }
            }
            if out.len() >= 8 {
                break;
            }
        }
        out[..8].try_into().unwrap()
    }
}
const OWN: PqzPoolOpening<'static> = PqzPoolOpening::PublicDeposit {
    deposit_no: NO,
    salt: SALT,
    denomination: V,
};

impl World {
    fn args<'a>(
        &'a self,
        rules: PqzPoolRules,
        tree: &'a Tree,
        opening: PqzPoolOpening<'a>,
        pass: Option<PqzPoolPass<'a>>,
    ) -> PqzPoolSpendArgs<'a> {
        PqzPoolSpendArgs {
            token: &self.t,
            domain: &DOMAIN,
            rules,
            note: PqzPoolNoteSpent {
                path: &tree.path,
                roots: &tree.roots,
                leaf_count: tree.count,
                opening,
                line: None,
                association: rules.association.then_some((&self.asp.0, &self.asp.1[..])),
            },
            sender: SENDER,
            fee: 11,
            fee_l: if rules.auditor_link { 5 } else { 0 },
            pass,
        }
    }
    fn own(&self, rules: PqzPoolRules) -> PqzPoolSpendArgs<'_> {
        self.args(rules, &self.tree, OWN, None)
    }
    /// The payee's request at `k`, with a payout bundle of `scope` (`None`: note-only), its opening key on scope 2 and 3.
    fn request(&self, k: u32, scope: Option<u8>) -> Req {
        self.request_of(k, scope, true)
    }
    /// The payee's request at `k` for a token of `rules`: a scope-3 bundle carries the opening key as the token's openings say.
    fn request_for(&self, k: u32, rules: &PqzPoolRules) -> Req {
        self.request_of(k, Some(rules.key_scope), rules.opening)
    }
    fn request_of(&self, k: u32, scope: Option<u8>, opening: bool) -> Req {
        let open = scope.is_some_and(|s| s == 2 || (s == 3 && opening));
        let read = PqzPoolIssueRead {
            kem_pk_hash: self.payee.payment_kem_key(1).unwrap().kem_pk_hash(),
            record: scope.map(|s| self.record_of(s, &self.pk_r, open.then_some(&self.open_r[..]))),
            reads_agreed: true,
        };
        let b = scope.map(|s| {
            let r = read.record.unwrap();
            let mut b = json!({"scope": hx(&[s]), "version": hx(&3u64.to_be_bytes()), "pqzKey": hx(&self.pk_r),
                "pqzKeyHash": hx(&r.pqz_key_hash)});
            if s != 1 {
                b["openKemHash"] = hx(&r.open_kem_hash).into();
            }
            if open {
                b["openKem"] = hx(&self.open_r).into();
            }
            b
        });
        Req::read(
            self.payee
                .issue_request(&self.t, 1, k, &read, b.as_ref())
                .unwrap(),
        )
    }
    fn record(&self, scope: u8, key: &[u8], open: &[u8]) -> PqzPoolKeyRecord {
        self.record_of(scope, key, (scope != 1).then_some(open))
    }
    fn record_of(&self, scope: u8, key: &[u8], open: Option<&[u8]>) -> PqzPoolKeyRecord {
        PqzPoolKeyRecord {
            scope,
            version: 3,
            pqz_key_hash: pqz_key_hash(key).unwrap(),
            open_kem_hash: open.map_or([0; 32], keccak256),
        }
    }
    fn auditor<'a>(
        &'a self,
        rules: &PqzPoolRules,
        r: &'a PqzPoolKeyRecord,
    ) -> Option<PqzPoolReaderKey<'a>> {
        rules.auditor.then_some(PqzPoolReaderKey {
            ua: AUD,
            key: &self.pk_a,
            open_kem: (r.open_kem_hash != [0; 32]).then_some(&self.open_a[..]),
            record: r,
        })
    }
    fn aud_record(&self, rules: &PqzPoolRules) -> PqzPoolKeyRecord {
        let open = rules.key_scope == 2 || (rules.key_scope == 3 && rules.opening);
        self.record_of(
            rules.key_scope,
            &self.pk_a,
            open.then_some(&self.open_a[..]),
        )
    }
    /// A step A of `W` to the payee, and its record as the token keeps it.
    fn step_a(&self, rules: PqzPoolRules, r: &Req) -> (PqzPoolWithdrawBuilt, PqzPoolStepARecord) {
        let b = self
            .h
            .prove_withdraw_step_a(&self.own(rules), &pay(r), W, 3)
            .unwrap();
        let rec = record_of(&b);
        (b, rec)
    }
    fn step_b<'a>(
        &'a self,
        rules: PqzPoolRules,
        record: &'a PqzPoolStepARecord,
        r: &'a Req,
        aud: &'a PqzPoolKeyRecord,
    ) -> PqzPoolStepBArgs<'a> {
        PqzPoolStepBArgs {
            token: &self.t,
            domain: &DOMAIN,
            rules,
            record,
            amount: None,
            to: PqzPoolStepBTo::Request(pay(r)),
            auditor: self.auditor(&rules, aud),
            sender: SENDER,
        }
    }
}
fn record_of(b: &PqzPoolWithdrawBuilt) -> PqzPoolStepARecord {
    PqzPoolStepARecord {
        nullifier: digest(&b.op["nullifier"]),
        salt: h(&b.op["salt"]).try_into().unwrap(),
        cw: digest(&b.op["cw"]),
        w_memo: h(&b.op["wMemo"]).try_into().unwrap(),
        recipient: h(&b.op["recipient"]).try_into().unwrap(),
    }
}
struct Req {
    f: Value,
    r: PqzPoolRequest,
}
impl Req {
    fn read(f: Value) -> Req {
        let r = PqzPoolRequest::read(&f, PqzPoolRequestOrigin::OffChain).unwrap();
        Req { f, r }
    }
    fn with(&self, k: &str, v: &[u8]) -> Req {
        let mut f = self.f.clone();
        f[k] = hx(v).into();
        Req::read(f)
    }
    fn terms(&self) -> PqzPoolPayee {
        let b = |k: &str| h(&self.f[k]);
        PqzPoolPayee {
            recipient: b("recipient").try_into().unwrap(),
            kem_version: u64::from_be_bytes(b("kemVersion").try_into().unwrap()),
            kem_pk_hash: b("kemPkHash").try_into().unwrap(),
            k: u32::from_be_bytes(b("k").try_into().unwrap()),
            a_k: elem(&b("aK")),
        }
    }
}
fn pay(r: &Req) -> PqzPoolPayTo<'_> {
    PqzPoolPayTo {
        request: &r.r,
        held: None,
    }
}
fn shown(r: &Req, change: u64) -> PqzPoolPassShown {
    PqzPoolPassShown {
        payee: r.terms(),
        change,
        lines: pass_lines(false, false),
    }
}
fn pass<'a>(r: &'a Req, shown: &'a PqzPoolPassShown) -> Option<PqzPoolPass<'a>> {
    Some(PqzPoolPass {
        request: &r.r,
        hidden_line: false,
        shown,
    })
}
fn verified(op: u8, b: &PqzPoolWithdrawBuilt) -> PoolStmt {
    proved(op, &b.stmt, &b.proof)
}
fn proved(op: u8, stmt: &[u8], proof: &[u8]) -> PoolStmt {
    #[cfg(feature = "vectors")]
    {
        pqz_ffi::pool::init().unwrap();
        assert_eq!(pqz_ffi::pool::verify(op, stmt, proof), Ok(true), "op {op}");
    }
    #[cfg(not(feature = "vectors"))]
    let _ = proof;
    decode_pool(op, stmt).unwrap()
}
/// The struct names the caller's sender, where it has one (LW-2).
fn sent(op: &Value) {
    if op.get("relayer").is_some() {
        assert_eq!(h(&op["relayer"]), SENDER.relayer);
        assert_eq!(h(&op["feeRecipient"]), SENDER.fee_recipient);
        assert_eq!(op["validUntilBlock"], SENDER.valid_until_block);
    }
}
/// The statement's `ctx` is the struct's hash, its header the token's, its tag the variant's.
fn headed(s: &PoolStmt, t: &PqzPoolToken, name: &str, tag: (PoolName, Flags), op: &Value) {
    let td = pqz_pool_typed_data(name, &TOKEN, DOMAIN.chain_id, &UID, op).unwrap();
    assert_eq!(s.header.ctx, td.struct_hash().unwrap(), "{name}: ctx");
    assert_eq!(s.header.op_tag, op_tag(tag.0, tag.1), "{name}: the variant");
    sent(op);
    assert_eq!(
        (s.header.psid, s.header.token, s.header.chain_uid),
        (t.pool_psid, TOKEN, UID)
    );
}
fn flags(r: &PqzPoolRules, hidden: bool) -> Flags {
    Flags {
        a: r.association && !hidden,
        c: r.creator,
        l: r.auditor_link && !hidden,
        u: r.auditor && hidden,
    }
}
fn lanes(x: &[u64]) -> Vec<u8> {
    x.iter().flat_map(|w| w.to_be_bytes()).collect()
}
/// The packed fields expand to the statement's coefficients, each of its stored length.
fn packed(o: &PqzPoolOutput, u: &[u64], v_r: &[u64], v_a: Option<&[u64]>) {
    assert_eq!(unpack(&o.u).unwrap(), lanes(u), "u");
    assert_eq!(unpack(&o.v_recipient).unwrap(), lanes(v_r), "vRecipient");
    assert_eq!(
        unpack(&o.v_auditor).unwrap(),
        v_a.map_or(vec![], lanes),
        "vAuditor"
    );
    assert!(o.u.len() < PK_BYTES, "the stored form, not the lanes");
}

// ------------------------------------------------------------------ step B: one record fixes one amount (first)

/// The right amount is accepted, a wrong one refused before anything is encrypted, sealed or proved, in a token with openings
/// and in one without; from `wMemo`, from the wallet's memory, and with the record's `wMemo` flipped.
#[test]
fn step_b_amount_is_the_record_s() {
    let w = world(PoolMatrix::Mds);
    for rules in [PLAIN, OPENING] {
        let what = format!("openings: {}", rules.opening);
        let r = w.request_for(1, &rules);
        let (_, rec) = w.step_a(rules, &r);
        let aud = w.aud_record(&rules);
        let refused = |why: &str, rec: &PqzPoolStepARecord, amount| {
            let mut a = w.step_b(rules, rec, &r, &aud);
            a.amount = amount;
            let before = payouts();
            let e = w.h.prove_withdraw_step_b(&a).err();
            assert_eq!(e, Some(Error::Argument), "{what}: {why}");
            assert_eq!(
                payouts(),
                before,
                "{what}: {why}: nothing encrypted or proved"
            );
        };
        // the wrong ones first: a wrong amount sealed first would block the right one
        for amount in [W + 1, W - 1, 0, u64::MAX] {
            refused("another amount", &rec, Some(amount));
        }
        for i in [0, 7] {
            let mut bad = rec;
            bad.w_memo[i] ^= 1;
            refused("a flipped wMemo", &bad, None);
        }
        let mut bad = rec;
        bad.cw[0] ^= 1;
        refused("another cw", &bad, None);
        let mut bad = rec;
        bad.salt[15] ^= 1;
        refused("another salt", &bad, Some(W));
        let mut bad = rec;
        bad.salt = [0; 16];
        refused("no salt", &bad, Some(W));
        let mut bad = rec;
        bad.nullifier[0] ^= 1;
        refused("another nullifier", &bad, Some(W));
        for amount in [None, Some(W)] {
            let mut a = w.step_b(rules, &rec, &r, &aud);
            a.amount = amount;
            let b =
                w.h.prove_withdraw_step_b(&a)
                    .unwrap_or_else(|e| panic!("{what}: control: {e:?}"));
            verified(11, &b);
        }
    }
}
/// `(payout encryptions, pool proofs)` of this thread.
fn payouts() -> (usize, usize) {
    #[cfg(feature = "vectors")]
    return (
        scaas_ua::facade::pqz_pool::vectors_pqz_pool_payouts(),
        proves(),
    );
    #[cfg(not(feature = "vectors"))]
    (0, 0)
}

/// After a restart nothing is remembered: another wallet object of the same seed, its first call the wrong amount. (The
/// process's sealer cannot be renewed inside a test; the token without openings never uses it, so there the check stands alone:
/// `step_b_check_does_not_lean_on_the_sealer`.)
#[test]
fn step_b_after_a_restart_checks_first() {
    for rules in [PLAIN, OPENING] {
        let w = world(PoolMatrix::Mds);
        let r = w.request_for(2, &rules);
        let (_, rec) = w.step_a(rules, &r);
        w.w.lock();
        let w = world(PoolMatrix::Mds);
        let aud = w.aud_record(&rules);
        let mut a = w.step_b(rules, &rec, &r, &aud);
        a.amount = Some(W + 5);
        let before = payouts();
        assert_eq!(
            w.h.prove_withdraw_step_b(&a).err(),
            Some(Error::Argument),
            "restarted"
        );
        assert_eq!(payouts(), before);
        a.amount = None;
        assert!(w.h.prove_withdraw_step_b(&a).is_ok(), "restarted: control");
    }
}

/// On a token without openings no sealer runs: two amounts in turn, the second refused by `cw` alone, whichever comes first.
#[test]
fn step_b_check_does_not_lean_on_the_sealer() {
    let w = world(PoolMatrix::Mds);
    let r = w.request_for(3, &PLAIN);
    let (_, rec) = w.step_a(PLAIN, &r);
    let aud = w.aud_record(&PLAIN);
    let run = |amount| {
        let mut a = w.step_b(PLAIN, &rec, &r, &aud);
        a.amount = Some(amount);
        w.h.prove_withdraw_step_b(&a).map(|b| b.out.unwrap())
    };
    let first = run(W).expect("control");
    let before = payouts();
    assert_eq!(
        run(W + 1).err(),
        Some(Error::Argument),
        "a second amount without openings"
    );
    assert_eq!(
        payouts(),
        before,
        "a second amount: nothing encrypted or proved"
    );
    assert_eq!(run(W), Ok(first), "the same amount: the same ciphertext");
}

/// The salt of a step B is its record's: two builds of it give one ciphertext, and the payee reads the record's amount.
#[test]
fn step_b_reads_salt_from_record() {
    let w = world(PoolMatrix::Mds);
    let r = w.request(4, Some(3));
    let (_, rec) = w.step_a(OPENING, &r);
    let aud = w.aud_record(&OPENING);
    let a = w.step_b(OPENING, &rec, &r, &aud);
    let (x, y) = (
        w.h.prove_withdraw_step_b(&a).unwrap(),
        w.h.prove_withdraw_step_b(&a).unwrap(),
    );
    assert_eq!(
        x.out, y.out,
        "the record's salt: one ciphertext and its openings"
    );
    assert_eq!(x.stmt, y.stmt);
    assert_ne!(x.proof, y.proof, "fresh proof randomness");
    assert_eq!(read_payout(&w, &x), W);
}
/// The amount the payee's opening key reads, the auditor's copy the same.
fn read_payout(w: &World, b: &PqzPoolWithdrawBuilt) -> u64 {
    use pqz_ffi::opening::{check_auditor, check_recipient, AuditorOutcome, Credit, Party};
    let o = b.out.as_ref().unwrap();
    let raw = |v: &Value| [h(&v["mlkemCt"]), h(&v["x25519Eph"]), h(&v["sealedSeed"])].concat();
    let part = |b: &[u8]| -> [u8; 128] { unpack(b).unwrap().try_into().unwrap() };
    let u: [u8; PK_BYTES] = unpack(&o.u).unwrap().try_into().unwrap();
    let (vr, va) = (part(&o.v_recipient), part(&o.v_auditor));
    let (or, oa) = (raw(&o.opening_to), raw(&o.opening_auditor));
    let key = |k: &[u8]| -> [u8; PK_BYTES] { k.try_into().unwrap() };
    let (pr, pa) = (key(&w.pk_r), key(&w.pk_a));
    let c = Credit {
        chain_uid: &UID,
        token: &TOKEN,
        u: &u,
        to: Party {
            ua: &PAYEE_UA,
            key_version: 3,
            pk: &pr,
            kem_pk: &w.open_r,
            v: &vr,
            opening: &or,
        },
        auditor: Some(Party {
            ua: &AUD,
            key_version: 3,
            pk: &pa,
            kem_pk: &w.open_a,
            v: &va,
            opening: &oa,
        }),
    };
    let d = check_recipient(&open_seed(0x42, &PAYEE_UA), &c)
        .unwrap()
        .unwrap();
    let a = check_auditor(&open_seed(0x43, &AUD), &c).unwrap();
    assert_eq!(a, AuditorOutcome::Read(d), "the auditor reads the same");
    d.iter().rev().fold(0, |x, d| 16 * x + u64::from(*d))
}

/// The recipient rotated between the steps: the same record, its current key from its registry record, another version in the
/// struct and another ciphertext; the old request still builds the old version.
#[test]
fn step_b_after_rotation_reproved_at_new_version() {
    let w = world(PoolMatrix::Mds);
    let r = w.request_for(5, &PLAIN);
    let (_, rec) = w.step_a(PLAIN, &r);
    let aud = w.aud_record(&PLAIN);
    let old =
        w.h.prove_withdraw_step_b(&w.step_b(PLAIN, &rec, &r, &aud))
            .unwrap();
    let (key, open) = (
        pk(9),
        pqz_ffi::opening::open_kem_pk(&open_seed(0x44, &PAYEE_UA)),
    );
    let now = PqzPoolKeyRecord {
        version: 4,
        ..w.record(3, &key, &open)
    };
    let to = |ua, key| {
        PqzPoolStepBTo::Registered(PqzPoolReaderKey {
            ua,
            key,
            open_kem: Some(&open),
            record: &now,
        })
    };
    let mut a = w.step_b(PLAIN, &rec, &r, &aud);
    a.to = to(PAYEE_UA, &key);
    let new = w.h.prove_withdraw_step_b(&a).unwrap();
    assert_eq!(
        (
            &old.op["recipientKeyVersion"],
            &new.op["recipientKeyVersion"]
        ),
        (&json!(3), &json!(4))
    );
    assert_ne!(old.out, new.out, "another key, other randomness");
    let Body::NoteOut(b) = verified(11, &new).body else {
        panic!("a step B")
    };
    assert_eq!((lanes(&b.pk_r), b.cw), (key.clone(), rec.cw));
    let before = payouts();
    for (what, to) in [
        ("another UA", to([1; 32], &key)),
        ("a key off its record", to(PAYEE_UA, &w.pk_r)),
    ] {
        a.to = to;
        assert_eq!(
            w.h.prove_withdraw_step_b(&a).err(),
            Some(Error::Argument),
            "{what}"
        );
        assert_eq!(payouts(), before, "{what}");
    }
}

/// An auditor-only rotation between two builds of one step B: the statements differ in the auditor's key and copy and in the
/// ciphertext made anew under it, never the same `u` under two key sets.
#[test]
fn two_step_b_builds_differ_only_in_auditor_key() {
    let w = world(PoolMatrix::Mds);
    let r = w.request_for(6, &PLAIN);
    let (_, rec) = w.step_a(PLAIN, &r);
    let aud = w.aud_record(&PLAIN);
    let body = |b: &PqzPoolWithdrawBuilt| match verified(11, b).body {
        Body::NoteOut(b) => b,
        _ => panic!("a step B"),
    };
    let x = body(
        &w.h.prove_withdraw_step_b(&w.step_b(PLAIN, &rec, &r, &aud))
            .unwrap(),
    );
    let key = pk(10);
    let now = PqzPoolKeyRecord {
        version: 4,
        ..w.record(3, &key, &w.open_a)
    };
    let mut a = w.step_b(PLAIN, &rec, &r, &aud);
    a.auditor = Some(PqzPoolReaderKey {
        ua: AUD,
        key: &key,
        open_kem: Some(&w.open_a),
        record: &now,
    });
    let y = body(&w.h.prove_withdraw_step_b(&a).unwrap());
    assert_eq!((x.pi, x.cw, &x.pk_r), (y.pi, y.cw, &y.pk_r));
    assert_ne!(x.pk_a, y.pk_a);
    assert_ne!(x.u, y.u, "no u under two key sets");
}

// ------------------------------------------------------------------ the withdraws

fn change_of(rules: &PqzPoolRules, w: u64, fee_b: u64) -> u64 {
    V - w - 11 - fee_b - if rules.auditor_link { 5 } else { 0 }
}

/// Every variant from the seed: the public withdraw and step A over the four options each, the merged form over its two; both
/// matrices; the proof verifies, the statement is the struct's and holds the conservation's own words.
#[test]
fn proofs_verify() {
    for (i, bits) in (0..8u8).enumerate() {
        let matrix = if i % 2 == 0 {
            PoolMatrix::Mds
        } else {
            PoolMatrix::P2
        };
        let w = world(matrix);
        let rules = PqzPoolRules {
            association: bits & 1 != 0,
            creator: bits & 2 != 0,
            auditor_link: bits & 4 != 0,
            withdraw_form: 2,
            auditor: true,
            ..MERGED
        };
        let b = w.h.prove_withdraw(&w.own(rules), [0xEE; 32], W).unwrap();
        let s = verified(9, &b);
        headed(
            &s,
            &w.t,
            "PqzPoolWithdraw",
            (PoolName::Withdraw, flags(&rules, false)),
            &b.op,
        );
        let Body::Withdraw(x) = s.body else {
            panic!("a withdraw")
        };
        assert_eq!((&x.amount, x.fee), (&Amount::Public(W), 11));
        assert_eq!(x.link.map(|l| l.1), rules.auditor_link.then_some(5));
        assert_eq!(x.root, w.tree.roots[1]);
        assert_eq!(
            b.op["delivery"]["kemScheme"], 0,
            "a kept change delivers nothing"
        );
        assert!(b.out.is_none());

        let r = w.request(1, Some(1));
        let b =
            w.h.prove_withdraw_step_a(&w.own(rules), &pay(&r), W, 3)
                .unwrap();
        let s = verified(9, &b);
        let tag = (PoolName::WithdrawCommit, flags(&rules, false));
        headed(&s, &w.t, "PqzPoolWithdrawStepA", tag, &b.op);
        assert_eq!(h(&b.op["recipient"]), PAYEE_UA);
        let Body::Withdraw(x) = s.body else {
            panic!("a step A")
        };
        assert!(matches!(x.amount, Amount::Commit { fee_b: 3, .. }));
    }
    for (creator, auditor) in [(false, false), (true, true), (true, false), (false, true)] {
        let w = world(PoolMatrix::Mds);
        let rules = PqzPoolRules {
            creator,
            auditor,
            ..MERGED
        };
        let (r, rec) = (w.request(1, Some(1)), w.aud_record(&rules));
        let aud = w.auditor(&rules, &rec);
        let b =
            w.h.prove_withdraw_hidden(&w.own(rules), &pay(&r), aud.as_ref(), W)
                .unwrap();
        let s = verified(10, &b);
        let tag = (PoolName::WithdrawHidden, flags(&rules, true));
        headed(&s, &w.t, "PqzPoolWithdrawHidden", tag, &b.op);
        let Body::WithdrawHidden(x) = s.body else {
            panic!("merged")
        };
        assert_eq!(
            (lanes(&x.pk_r), x.pk_a.as_deref().map(lanes)),
            (w.pk_r.clone(), auditor.then(|| w.pk_a.clone()))
        );
        packed(
            b.out.as_ref().unwrap(),
            &x.u,
            &x.v_r,
            x.v_a.as_ref().map(|v| &v[..]),
        );
        assert_eq!(h(&b.op["openingsHash"]), [0; 32], "no openings");
    }
}

/// The openings' hash binds both openings (`keccak256(abi.encode(..))` written out here); without openings it is zero.
#[test]
fn step_b_openings_hash_binds_both() {
    let w = world(PoolMatrix::Mds);
    let r = w.request(7, Some(3));
    let (_, rec) = w.step_a(OPENING, &r);
    let aud = w.aud_record(&OPENING);
    let b =
        w.h.prove_withdraw_step_b(&w.step_b(OPENING, &rec, &r, &aud))
            .unwrap();
    let o = b.out.as_ref().unwrap();
    let word = |n: usize| {
        let mut x = [0u8; 32];
        x[24..].copy_from_slice(&(n as u64).to_be_bytes());
        x.to_vec()
    };
    let bytes = |b: Vec<u8>| {
        let mut x = word(b.len());
        x.extend(&b);
        x.resize(x.len().next_multiple_of(32), 0);
        x
    };
    let one = |v: &Value| {
        let (ct, sealed) = (bytes(h(&v["mlkemCt"])), bytes(h(&v["sealedSeed"])));
        [
            word(96),
            h(&v["x25519Eph"]),
            word(96 + ct.len()),
            ct,
            sealed,
        ]
        .concat()
    };
    let (x, y) = (one(&o.opening_to), one(&o.opening_auditor));
    let want = keccak256(&[word(64), word(64 + x.len()), x, y].concat());
    assert_eq!(h(&b.op["openingsHash"]), want);
    verified(11, &b);
}

/// `wMemo` gives `w` back to the seed alone: a step B with nothing but the record pays `W`.
#[test]
fn wmemo_inverts_to_w() {
    let w = world(PoolMatrix::Mds);
    let r = w.request(8, Some(3));
    let (_, rec) = w.step_a(OPENING, &r);
    assert_ne!(rec.w_memo, W.to_be_bytes(), "not in clear");
    let aud = w.aud_record(&OPENING);
    let b =
        w.h.prove_withdraw_step_b(&w.step_b(OPENING, &rec, &r, &aud));
    assert_eq!(read_payout(&w, &b.expect("wMemo inverts to w")), W);
}

/// Every build draws its salt: two of one withdraw have two salts, change leaves and, passed, two creator memos (single use).
#[test]
fn every_withdraw_draws_its_salt() {
    let w = world(PoolMatrix::Mds);
    let r = w.request(1, Some(1));
    let show = shown(&r, change_of(&CREATOR, W, 0));
    let public = || {
        let a = w.args(CREATOR, &w.tree, OWN, pass(&r, &show));
        w.h.prove_withdraw(&a, [0xEE; 32], W).unwrap().op
    };
    let (a, b) = (public(), public());
    assert_ne!(a["salt"], b["salt"], "public: a fresh salt a build");
    assert_ne!(a["changeLeaf"], b["changeLeaf"]);
    assert_ne!(a["delivery"]["creatorMemo"], b["delivery"]["creatorMemo"]);
    assert_eq!(a["nullifier"], b["nullifier"], "one note, one nullifier");
    let two = PqzPoolRules {
        withdraw_form: 2,
        ..MERGED
    };
    let step = || {
        w.h.prove_withdraw_step_a(&w.own(two), &pay(&r), W, 3)
            .unwrap()
            .op
    };
    let (a, b) = (step(), step());
    assert_ne!(a["salt"], b["salt"], "step A: a fresh salt a build");
    assert!(a["cw"] != b["cw"] && a["wMemo"] != b["wMemo"]);
    let merged = || {
        w.h.prove_withdraw_hidden(&w.own(MERGED), &pay(&r), None, W)
            .unwrap()
    };
    let (a, b) = (merged(), merged());
    assert_ne!(a.op["salt"], b.op["salt"], "merged: a fresh salt a build");
    assert_ne!(a.out, b.out);
}

// ------------------------------------------------------------------ the pass

/// The pass as confirmed: the change is the payee's, delivered with β 1 under the change leaf, its creator memo the payer's.
/// The payee then spends it, its change again β 1 by `H_8` under bare `π`.
#[test]
fn pass_as_confirmed() {
    let w = world(PoolMatrix::Mds);
    let r = w.request(3, None);
    let change = change_of(&CREATOR, W, 0);
    let show = shown(&r, change);
    let a = w.args(CREATOR, &w.tree, OWN, pass(&r, &show));
    let b = w.h.prove_withdraw(&a, [0xEE; 32], W).unwrap();
    verified(9, &b);
    let (note, t2) = passed_note(&w, &b);
    #[cfg(feature = "vectors")]
    {
        let o = w.payee.vectors_open_delivery(&note).unwrap();
        assert_eq!(
            (o.v, o.beta, o.k, o.deposit_no),
            (change, true, 3, NO.into())
        );
    }
    let a = w.args(CREATOR, &t2, PqzPoolOpening::Delivered(&note), None);
    let b2 = w.payee.prove_withdraw(&a, [0xEE; 32], 5).unwrap();
    verified(9, &b2);
    assert!(
        w.h.prove_withdraw(&a, [0xEE; 32], 5).is_err(),
        "not the payer's note"
    );
}
/// PQP-0026's change secret, from the test's own hash: `ρ′ = H_8(ρ; π + salt)` at the pass that sets `β`, `H_8(ρ′; π)` at every
/// change after it.
#[test]
fn change_rho_is_h8_of_rho_with_first_pass_domain() {
    let w = world(PoolMatrix::Mds);
    let r = w.request(3, None);
    let (hash, a_k, v) = (H(w.t), r.terms().a_k, change_of(&CREATOR, W, 0));
    let show = shown(&r, v);
    let a = w.args(CREATOR, &w.tree, OWN, pass(&r, &show));
    let b = w.h.prove_withdraw(&a, [0xEE; 32], W).unwrap();
    let leaf = |v, rho: &Elem| hash.leaf(v, true, NO, &hash.two(7, &[], &a_k, rho));
    let words: Vec<u64> = h(&b.op["salt"])
        .chunks(8)
        .map(|x| u64::from_be_bytes(x.try_into().unwrap()))
        .collect();
    let rho = rho_of(&w.h, &w.t, &SALT);
    let first = hash.sponge(8, &words, &rho);
    assert_eq!(digest(&b.op["changeLeaf"]), leaf(v, &first), "the pass");
    let (note, t2) = passed_note(&w, &b);
    let a = w.args(CREATOR, &t2, PqzPoolOpening::Delivered(&note), None);
    let b2 = w.payee.prove_withdraw(&a, [0xEE; 32], 5).unwrap();
    let next = hash.sponge(8, &[], &first);
    assert_eq!(
        digest(&b2.op["changeLeaf"]),
        leaf(v - 5 - 11, &next),
        "after it"
    );
}

/// The passed change's delivery opens for the payee alone as the note that landed, its creator memo for the depositor alone as
/// the new owner `a′` with `β` 1, under this spend's nullifier and salt; a kept change delivers nothing.
#[cfg(feature = "vectors")]
#[test]
fn passed_change_delivers_and_carries_creator_memo() {
    use scaas_ua::facade::pqz_pool::MemoId;
    let w = world(PoolMatrix::Mds);
    let r = w.request(3, None);
    let v = change_of(&CREATOR, W, 0);
    let show = shown(&r, v);
    let a = w.args(CREATOR, &w.tree, OWN, pass(&r, &show));
    let b = w.h.prove_withdraw(&a, [0xEE; 32], W).unwrap();
    let (note, _) = passed_note(&w, &b);
    let o = w.payee.vectors_open_delivery(&note).unwrap();
    let got = (o.v, o.beta, o.k, o.deposit_no);
    assert_eq!(got, (v, true, 3, NO.into()));
    assert!(w.h.vectors_open_delivery(&note).is_err(), "not the payer's");
    let memo = h(&b.op["delivery"]["creatorMemo"]);
    let salt: [u8; 16] = h(&b.op["salt"]).try_into().unwrap();
    let id = |salt| MemoId::Passed {
        nf: digest(&b.op["nullifier"]),
        salt,
    };
    let open = |by: &PqzPoolSpend, id| by.vectors_memo_open(&UID, &TOKEN, &id, &memo).ok();
    assert_eq!(open(&w.h, id(salt)), Some((r.terms().a_k, true)));
    assert_eq!(open(&w.h, id([1; 16])), None, "another salt");
    assert_eq!(open(&w.payee, id(salt)), None, "not the payee's");
    let kept = w.h.prove_withdraw(&w.own(CREATOR), [0xEE; 32], W).unwrap();
    for k in ["kemCt", "sealedNote", "creatorMemo"] {
        assert!(h(&kept.op["delivery"][k]).is_empty(), "a kept change: {k}");
    }
}

/// The passed change of `b` as its payee reads it: the delivery record and the tree that holds its leaf.
fn passed_note(w: &World, b: &PqzPoolWithdrawBuilt) -> (PqzPoolDeliveryAt, Tree) {
    let leaf = digest(&b.op["changeLeaf"]);
    let d = &b.op["delivery"];
    let at = PqzPoolDeliveryAt {
        chain_uid: UID,
        token: TOKEN,
        deposit_no: POOL_NO_DEPOSIT,
        kem_version: 1,
        kem_ct: h(&d["kemCt"]),
        sealed_note: h(&d["sealedNote"]),
        commitment: None,
        leaf: Some(leaf),
    };
    (at, tree(&w.t, leaf))
}

/// P-3: the request replaced after the confirmation, each of the payee's terms by itself: `Argument` before any key use.
#[test]
fn pass_refused_on_replaced_payee() {
    let w = world(PoolMatrix::Mds);
    let r = w.request(3, None);
    let show = shown(&r, change_of(&CREATOR, W, 0));
    let other = w.h.payment_kem_key(1).unwrap();
    let mut key = r.f.clone();
    key["kemPk"] = hx(&other.kem_pk()).into();
    key["kemPkHash"] = hx(&other.kem_pk_hash()).into();
    let mut a_k = h(&r.f["aK"]);
    a_k[63] ^= 1;
    let run = |r: &Req| {
        let a = w.args(CREATOR, &w.tree, OWN, pass(r, &show));
        w.h.prove_withdraw(&a, [0xEE; 32], W).err()
    };
    let before = uses();
    for (what, bad) in [
        ("the UA", r.with("recipient", &[1; 32])),
        ("the KEM version", r.with("kemVersion", &2u64.to_be_bytes())),
        ("kemPkHash with its kemPk", Req::read(key)),
        ("k", r.with("k", &4u32.to_be_bytes())),
        ("a_k", r.with("aK", &a_k)),
    ] {
        assert_eq!(run(&bad), Some(Error::Argument), "replaced: {what}");
        assert_eq!(uses(), before, "{what}: no key used, no proof");
    }
    assert_eq!(run(&r), None, "control");
}

/// P-3: the change shown is the change built, of a note whose value is public (before any key) and of one that must be opened
/// (no proof); the lines too.
#[test]
fn pass_refused_on_other_change_value() {
    let w = world(PoolMatrix::Mds);
    let r = w.request(3, None);
    let change = change_of(&CREATOR, W, 0);
    let run = |s: &PqzPoolPassShown| {
        let a = w.args(CREATOR, &w.tree, OWN, pass(&r, s));
        w.h.prove_withdraw(&a, [0xEE; 32], W).err()
    };
    let before = uses();
    for c in [change + 1, change - 1, V, 0] {
        assert_eq!(run(&shown(&r, c)), Some(Error::Argument), "shown {c}");
        assert_eq!(uses(), before, "no key used, no proof");
    }
    let mut s = shown(&r, change);
    s.lines = vec![];
    assert_eq!(
        run(&s),
        Some(Error::Argument),
        "the delivery's line not shown"
    );
    s.lines = pass_lines(true, true);
    assert_eq!(run(&s), Some(Error::Argument), "a line more");
    assert_eq!(uses(), before);
    assert_eq!(run(&shown(&r, change)), None, "control");
    // a delivered note of β 0: a deposit of the payee's own for this UA would be; its value is known once opened
    let note = received(&w, false);
    let run = |c| {
        let s = shown(&r, c);
        let a = w.args(
            CREATOR,
            &note.1,
            PqzPoolOpening::Delivered(&note.0),
            pass(&r, &s),
        );
        w.h.prove_withdraw(&a, [0xEE; 32], W).err()
    };
    let before = proves();
    assert_eq!(
        run(change + 1),
        Some(Error::Argument),
        "an opened note's change"
    );
    assert_eq!(proves(), before, "no proof");
    assert_eq!(run(change), None, "control: an opened note");
}
/// A note of `V` delivered to this UA by the payee's wallet (its public deposit `NO`), β as given.
fn received(w: &World, beta: bool) -> (PqzPoolDeliveryAt, Tree) {
    use scaas_ua::facade::pqz_pool::{deposit_lines, PqzPoolModes, PqzPoolPublicArgs};
    use scaas_ua::wallet::Expect;
    let read = PqzPoolIssueRead {
        kem_pk_hash: w.h.payment_kem_key(1).unwrap().kem_pk_hash(),
        record: None,
        reads_agreed: true,
    };
    let q = Req::read(w.h.issue_request(&w.t, 1, 9, &read, None).unwrap());
    let modes = PqzPoolModes {
        creator: beta,
        named_asp: false,
        reads_agreed: true,
    };
    let a = PqzPoolPublicArgs {
        token: &w.t,
        domain: &DOMAIN,
        modes,
        denomination: V,
        payee: Some(&q.r),
        batch: "0",
        nonce: "1",
        valid_until_block: 900,
    };
    let e = Expect::PqzPoolPublicDeposit {
        token: TOKEN,
        chain_id: DOMAIN.chain_id,
        chain_uid: UID,
        depositor: PAYEE_UA,
        denomination: V,
        creator: beta,
        payee: Some(q.terms()),
        batch: "0".into(),
        nonce: "1".into(),
        valid_until_block: 900,
    };
    let l = deposit_lines(modes, true, false, false, None, None, None);
    let d = w
        .payee
        .seal_and_sign_public_deposit(&a, &e, &l, None)
        .unwrap()
        .deposit;
    let p = digest(&d["precommitment"]);
    let at = PqzPoolDeliveryAt {
        chain_uid: UID,
        token: TOKEN,
        deposit_no: NO.into(),
        kem_version: 1,
        kem_ct: h(&d["delivery"]["kemCt"]),
        sealed_note: h(&d["delivery"]["sealedNote"]),
        commitment: Some(p),
        leaf: None,
    };
    (at, tree(&w.t, H(w.t).leaf(V, beta, NO, &p)))
}

/// A note passed once is not passed again, nor is any note passed under `LINEAGE`; its owner spends it, the change kept.
#[test]
fn note_passed_twice_refused() {
    let w = world(PoolMatrix::Mds);
    let r = w.request(3, None);
    let show = shown(&r, change_of(&CREATOR, W, 0));
    let note = received(&w, true);
    let run = |rules, pass| {
        let a = w.args(rules, &note.1, PqzPoolOpening::Delivered(&note.0), pass);
        w.h.prove_withdraw(&a, [0xEE; 32], W)
    };
    let before = proves();
    assert_eq!(
        run(CREATOR, pass(&r, &show)).err(),
        Some(Error::Argument),
        "a second pass"
    );
    assert_eq!(
        run(MERGED, None).err(),
        Some(Error::Argument),
        "beta 1 under LINEAGE"
    );
    assert_eq!(proves(), before, "no proof");
    verified(
        9,
        &run(CREATOR, None).expect("control: its owner keeps the change"),
    );
    let a = w.args(MERGED, &w.tree, OWN, pass(&r, &show));
    let before = uses();
    assert_eq!(
        w.h.prove_withdraw(&a, [0xEE; 32], W).err(),
        Some(Error::Argument),
        "LINEAGE passes none"
    );
    assert_eq!(uses(), before);
}

/// PQP-0114, pinned: the line that the payee learns the deposit is of a hidden line on an opening token alone; and the call
/// refuses a pass on an opening token whose note cannot give the payee the seed the line speaks of.
#[test]
fn pass_line_of_the_learned_deposit() {
    use PqzPoolPassLine::*;
    for (opening, hidden, want) in [
        (true, true, vec![PublishesDelivery, LearnsDeposit]),
        (true, false, vec![PublishesDelivery]),
        (false, true, vec![PublishesDelivery]),
        (false, false, vec![PublishesDelivery]),
    ] {
        assert_eq!(pass_lines(opening, hidden), want, "{opening} {hidden}");
    }
    let w = world(PoolMatrix::Mds);
    let r = w.request(3, None);
    let rules = PqzPoolRules {
        creator: true,
        ..OPENING
    };
    let run = |hidden_line, lines| {
        let s = PqzPoolPassShown {
            lines,
            ..shown(&r, change_of(&rules, W, 0))
        };
        let p = PqzPoolPass {
            request: &r.r,
            hidden_line,
            shown: &s,
        };
        w.h.prove_withdraw(&w.args(rules, &w.tree, OWN, Some(p)), [0xEE; 32], W)
            .err()
    };
    let before = proves();
    assert_eq!(
        run(true, pass_lines(true, false)),
        Some(Error::Argument),
        "the line not shown"
    );
    assert_eq!(
        run(true, pass_lines(true, true)),
        Some(Error::Argument),
        "no seedLeg to give"
    );
    assert_eq!(proves(), before);
    assert_eq!(
        run(false, pass_lines(true, false)),
        None,
        "control: a public line"
    );
}

// ------------------------------------------------------------------ the refusals

/// The merged form is refused by the token's own word, not by the set: a two-step token at a set whose merged relation exists;
/// step A and step B are refused on a merged token; a form word with options PQP-0003 does not give it.
#[test]
fn merged_form_refused_where_set_has_none() {
    let w = world(PoolMatrix::Mds);
    let r = w.request(1, Some(1));
    let two = PqzPoolRules {
        withdraw_form: 2,
        ..MERGED
    };
    let merged = |rules| {
        w.h.prove_withdraw_hidden(&w.own(rules), &pay(&r), None, W)
            .err()
    };
    let before = uses();
    assert_eq!(
        merged(two),
        Some(Error::Argument),
        "the token's form is two steps"
    );
    for bad in [0, 3] {
        let rules = PqzPoolRules {
            withdraw_form: bad,
            ..MERGED
        };
        assert_eq!(merged(rules), Some(Error::Argument), "form word {bad}");
    }
    let rules = PqzPoolRules {
        association: true,
        ..MERGED
    };
    assert_eq!(
        merged(rules),
        Some(Error::Argument),
        "merged with an association"
    );
    let step = |rules| {
        w.h.prove_withdraw_step_a(&w.own(rules), &pay(&r), W, 3)
            .err()
    };
    assert_eq!(
        step(MERGED),
        Some(Error::Argument),
        "step A on a merged token"
    );
    assert_eq!(uses(), before, "no key used");
    assert_eq!((merged(MERGED), step(two)), (None, None), "controls");
}

/// Task 6's guard reached from here: a note-only request, a bundle of another scope, a held key that is not the bundle's, for
/// step A, the merged form and step B; before the note is spent, no key used.
#[test]
fn hidden_payout_to_note_only_request_refused() {
    let w = world(PoolMatrix::Mds);
    let (note_only, ok) = (w.request(1, None), w.request(1, Some(1)));
    let two = PqzPoolRules {
        withdraw_form: 2,
        ..MERGED
    };
    let (_, rec) = w.step_a(two, &ok);
    let aud = w.aud_record(&two);
    let run = |r: &Req, held: Option<&[u8]>, scope| {
        let to = || PqzPoolPayTo {
            request: &r.r,
            held,
        };
        let of = |x: PqzPoolRules| PqzPoolRules {
            key_scope: scope,
            ..x
        };
        let mut b = w.step_b(of(two), &rec, r, &aud);
        b.to = PqzPoolStepBTo::Request(to());
        [
            w.h.prove_withdraw_step_a(&w.own(of(two)), &to(), W, 3)
                .err(),
            w.h.prove_withdraw_hidden(&w.own(of(MERGED)), &to(), None, W)
                .err(),
            w.h.prove_withdraw_step_b(&b).err(),
        ]
    };
    let no = [
        Some(Error::Argument),
        Some(Error::Argument),
        Some(Error::Argument),
    ];
    let before = uses();
    assert_eq!(run(&note_only, None, 1), no, "a note-only request");
    assert_eq!(run(&ok, None, 3), no, "another scope");
    assert_eq!(run(&ok, Some(&w.pk_a), 1), no, "another held key");
    assert_eq!(uses(), before, "no key used");
    assert_eq!(run(&ok, Some(&w.pk_r), 1), [None, None, None], "control");
}

/// The auditor's key and opening key are its registry record's, and the auditor is there exactly when the token has one: else
/// refused before anything is sealed, so the right ones still build.
#[test]
fn auditor_keys_held_to_their_record() {
    let w = world(PoolMatrix::Mds);
    let r = w.request(9, Some(3));
    let (_, rec) = w.step_a(OPENING, &r);
    let good = w.aud_record(&OPENING);
    let before = payouts();
    let refused = |what: &str, aud: Option<PqzPoolReaderKey>| {
        let mut a = w.step_b(OPENING, &rec, &r, &good);
        a.auditor = aud;
        assert_eq!(
            w.h.prove_withdraw_step_b(&a).err(),
            Some(Error::Argument),
            "{what}"
        );
        assert_eq!(payouts(), before, "{what}: nothing encrypted");
    };
    let with = |ua, key, open_kem, record| {
        Some(PqzPoolReaderKey {
            ua,
            key,
            open_kem,
            record,
        })
    };
    let other = PqzPoolKeyRecord { scope: 2, ..good };
    refused("no auditor", None);
    refused("another key", with(AUD, &w.pk_r, Some(&w.open_a), &good));
    // well formed, and not the auditor's: sealed, it would block the retry
    refused(
        "another opening key",
        with(AUD, &w.pk_a, Some(&w.open_r), &good),
    );
    refused("no opening key", with(AUD, &w.pk_a, None, &good));
    refused("another scope", with(AUD, &w.pk_a, Some(&w.open_a), &other));
    refused(
        "the recipient itself",
        with(PAYEE_UA, &w.pk_a, Some(&w.open_a), &good),
    );
    let a = w.step_b(OPENING, &rec, &r, &good);
    assert!(
        w.h.prove_withdraw_step_b(&a).is_ok(),
        "control: the right keys after the refusals"
    );
}

/// What a withdraw refuses with its public inputs, no key used; each beside the genuine call.
#[test]
fn withdraw_refusal_before_key() {
    let w = world(PoolMatrix::Mds);
    let before = uses();
    let bad = |what: &str, a: &PqzPoolSpendArgs, amount| {
        let e = w.h.prove_withdraw(a, [0xEE; 32], amount).err();
        assert_eq!(e, Some(Error::Argument), "{what}");
        assert_eq!(uses(), before, "{what}: no key used");
    };
    bad(
        "reads not agreed",
        &w.own(PqzPoolRules {
            reads_agreed: false,
            ..MERGED
        }),
        W,
    );
    let other = PqzPoolDomain {
        contract: [0x12; 20],
        ..DOMAIN
    };
    let mut a = w.own(MERGED);
    a.domain = &other;
    bad("another token", &a, W);
    // X5-3: the count decides, the leaf's own word handed or not
    for count in [3, 0] {
        let mut a = w.own(MERGED);
        a.note.leaf_count = count;
        bad("a position at or above the leaf count", &a, W);
    }
    let mut a = w.own(MERGED);
    a.note.roots = &w.tree.roots[..1];
    bad("a root that is not the token's", &a, W);
    let mut a = w.own(MERGED);
    a.fee_l = 1;
    bad("a link fee without the link", &a, W);
    let mut a = w.own(MERGED);
    a.note.association = Some((&w.asp.0, &w.asp.1));
    bad("an association path under ALL", &a, W);
    let asp = PqzPoolRules {
        association: true,
        withdraw_form: 2,
        ..MERGED
    };
    let mut a = w.own(asp);
    a.note.association = None;
    bad("no association path", &a, W);
    let mut a = w.own(asp);
    a.note.association = Some((&w.asp.0, &w.tree.roots));
    bad("an association root that is not the token's", &a, W);
    bad("more than the note", &w.own(MERGED), V - 10);
    bad("a sum over 2^64", &w.own(MERGED), u64::MAX);
    let mut a = w.own(MERGED);
    a.note.opening = PqzPoolOpening::Kept("{}");
    bad("an entry of another length", &a, W);
    let (mut at, t2) = received(&w, false);
    at.token = [0x12; 20];
    let before = uses();
    let a = w.args(MERGED, &t2, PqzPoolOpening::Delivered(&at), None);
    assert_eq!(
        w.h.prove_withdraw(&a, [0xEE; 32], W).err(),
        Some(Error::Argument)
    );
    assert_eq!(uses(), before, "another token's delivery: no key used");
    assert!(
        w.h.prove_withdraw(&w.own(MERGED), [0xEE; 32], V - 11)
            .is_ok(),
        "control: the whole note"
    );
}

/// A note its source does not open at that leaf gives no proof: another salt, value or number, the association path of another
/// label, a delivery that is not this UA's.
#[test]
fn withdraw_of_a_note_that_does_not_rebuild() {
    let w = world(PoolMatrix::Mds);
    let before = proves();
    let own = |deposit_no, salt, denomination| PqzPoolOpening::PublicDeposit {
        deposit_no,
        salt,
        denomination,
    };
    for (what, o) in [
        ("another salt", own(NO, [1; 16], V)),
        ("another value", own(NO, SALT, V + 1)),
        ("another number", own(NO + 1, SALT, V)),
    ] {
        let a = w.args(MERGED, &w.tree, o, None);
        assert_eq!(
            w.h.prove_withdraw(&a, [0xEE; 32], W).err(),
            Some(Error::Argument),
            "{what}"
        );
    }
    let asp = PqzPoolRules {
        association: true,
        withdraw_form: 2,
        ..MERGED
    };
    let theirs = association(&w.t, NO + 1);
    let mut a = w.own(asp);
    a.note.association = Some((&theirs.0, &theirs.1));
    assert_eq!(
        w.h.prove_withdraw(&a, [0xEE; 32], W).err(),
        Some(Error::Argument),
        "another label"
    );
    let a = w.own(MERGED);
    assert_eq!(
        w.payee.prove_withdraw(&a, [0xEE; 32], W).err(),
        Some(Error::Argument),
        "another UA"
    );
    assert_eq!(proves(), before, "no proof");
}

#[test]
fn withdraw_other_set_psid() {
    let mut w = world(PoolMatrix::Mds);
    let r = w.request(1, Some(1));
    let two = PqzPoolRules {
        withdraw_form: 2,
        ..MERGED
    };
    let (_, rec) = w.step_a(two, &r);
    let aud = w.aud_record(&two);
    w.t.pool_psid = [9; 32];
    let before = uses();
    let e = [
        w.h.prove_withdraw(&w.own(MERGED), [0xEE; 32], W).err(),
        w.h.prove_withdraw_step_a(&w.own(two), &pay(&r), W, 3).err(),
        w.h.prove_withdraw_hidden(&w.own(MERGED), &pay(&r), None, W)
            .err(),
        w.h.prove_withdraw_step_b(&w.step_b(two, &rec, &r, &aud))
            .err(),
    ];
    assert_eq!(e, [(); 4].map(|()| Some(Error::PqzSetMismatch)));
    assert_eq!(uses(), before);
}

/// The four answers' fields, all of them, and none holds a secret of the spend: no key, no `ρ`, no `ρ′`, no `ρ_w`, no pad, no
/// seed, and a hidden amount in no field.
#[test]
fn withdraw_answers_hold_no_secret() {
    let w = world(PoolMatrix::Mds);
    let r = w.request(1, Some(3));
    let creator = PqzPoolRules {
        creator: true,
        ..OPENING
    };
    let show = PqzPoolPassShown {
        lines: pass_lines(true, false),
        ..shown(&r, change_of(&creator, W, 0))
    };
    let a = w.args(creator, &w.tree, OWN, pass(&r, &show));
    let public = w.h.prove_withdraw(&a, [0xEE; 32], W).unwrap();
    let (step_a, rec) = w.step_a(OPENING, &r);
    let aud = w.aud_record(&OPENING);
    let step_b =
        w.h.prove_withdraw_step_b(&w.step_b(OPENING, &rec, &r, &aud))
            .unwrap();
    let one = w.request(1, Some(1));
    let merged =
        w.h.prove_withdraw_hidden(&w.own(MERGED), &pay(&one), None, W)
            .unwrap();
    for (hidden, b) in [
        (false, public),
        (true, step_a),
        (true, step_b),
        (true, merged),
    ] {
        let PqzPoolWithdrawBuilt {
            op,
            stmt,
            proof,
            out,
            second,
        } = b;
        assert_eq!(second, None);
        let mut all = [op.to_string().as_bytes(), &stmt, &proof].concat();
        if let Some(PqzPoolOutput {
            u,
            v_recipient,
            v_auditor,
            opening_to,
            opening_auditor,
        }) = out
        {
            all.extend([u, v_recipient, v_auditor].concat());
            all.extend(opening_to.to_string().into_bytes());
            all.extend(opening_auditor.to_string().into_bytes());
        }
        if hidden {
            assert!(op.get("amount").is_none());
            assert!(
                !op.to_string().contains(&W.to_string()),
                "the amount in clear"
            );
        }
        no_secret(&w, &op, &all);
    }
}
#[cfg_attr(not(feature = "vectors"), allow(unused_variables))]
fn no_secret(w: &World, op: &Value, bytes: &[u8]) {
    #[cfg(feature = "vectors")]
    {
        use scaas_ua::facade::pqz_pool::{Line, Out, Spent};
        let id = |salt: &Value| Spent {
            chain_uid: UID,
            token: TOKEN,
            nf: digest(&op["nullifier"]),
            salt: h(salt).try_into().unwrap(),
        };
        let mut lines = vec![
            Line::Ask,
            Line::Nk,
            Line::D0,
            Line::Rho {
                chain_uid: UID,
                token: TOKEN,
                salt: SALT,
            },
        ];
        if let Some(s) = op.get("salt") {
            lines.extend([
                Line::RhoChange(id(s)),
                Line::RhoW(id(s)),
                Line::RhoL(id(s)),
                Line::WMemoPad(id(s)),
            ]);
        }
        let mut secret: Vec<Vec<u8>> = vec![];
        for l in &lines {
            match w.h.vectors_derive(w.t.set, l).unwrap() {
                Out::W(e) => secret.extend(e.map(|x| x.to_be_bytes().to_vec())),
                Out::Bytes(b) => secret.push(b),
            }
        }
        secret.extend(w.h.vectors_slot().unwrap().chunks(32).map(<[u8]>::to_vec));
        let has = |x: &[u8]| bytes.windows(x.len()).any(|b| b == x);
        let nf = digest(&op["nullifier"])[0].to_be_bytes();
        assert!(
            has(hex::encode(nf).as_bytes()),
            "control: the nullifier is found"
        );
        for s in secret {
            assert!(
                !has(&s) && !has(hex::encode(&s).as_bytes()),
                "a secret word in the answer"
            );
        }
    }
}

// ------------------------------------------------------------------ the store's lease

/// `lock()` waits for a withdraw to its proof and for a step B to its payout and its proof; then refused.
#[cfg(feature = "vectors")]
#[test]
fn lock_waits_withdraw() {
    use scaas_ua::facade::pqz_pool::PqzPoolUse;
    for p in [PqzPoolUse::Copy, PqzPoolUse::Prove] {
        let w = world(PoolMatrix::Mds);
        let run = || {
            w.h.prove_withdraw(&w.own(MERGED), [0xEE; 32], W)
                .map(|b| b.stmt)
        };
        let r = lock_during::lock_during(p, &w.w, run);
        assert!(r.is_ok(), "{p:?}: whole: {:?}", r.err());
        assert_eq!(run().err(), Some(Error::KeyRevoked), "{p:?}: after lock()");
    }
    for p in [PqzPoolUse::Payout, PqzPoolUse::Prove] {
        let w = world(PoolMatrix::Mds);
        let r = w.request_for(10, &OPENING);
        let (_, rec) = w.step_a(OPENING, &r);
        let aud = w.aud_record(&OPENING);
        let run = || {
            w.h.prove_withdraw_step_b(&w.step_b(OPENING, &rec, &r, &aud))
                .map(|b| b.stmt)
        };
        let got = lock_during::lock_during(p, &w.w, run);
        assert!(got.is_ok(), "{p:?}: step B whole: {:?}", got.err());
        assert_eq!(
            run().err(),
            Some(Error::KeyRevoked),
            "{p:?}: step B after lock()"
        );
    }
}

// ------------------------------------------------------------------ Task 15: the ragequit

use scaas_ua::facade::pqz_pool::{
    check_ragequit_handoff, pqz_pool_call, sign_ragequit_handoff, PqzPoolHandles,
    PqzPoolHandoffArgs, PqzPoolLinkArgs, PqzPoolLinkFor, PqzPoolLinkRecord, PqzPoolRagequitArgs,
    PqzPoolRagequitTo, PqzPoolSignature, PqzPoolSigner,
};
use scaas_ua::wallet::{Expect, KeyRef, PqzPoolRagequitPayout, SignRequest, Signer, UaKey};
use std::sync::Mutex;

impl World {
    fn ragequit<'a>(
        &'a self,
        rules: PqzPoolRules,
        depositor: [u8; 32],
        to: PqzPoolRagequitTo<'a>,
    ) -> PqzPoolRagequitArgs<'a> {
        PqzPoolRagequitArgs {
            token: &self.t,
            domain: &DOMAIN,
            rules,
            depositor,
            deposit_no: NO,
            leaf: self.tree.path.leaf,
            leaf_index: self.tree.path.index,
            leaf_count: self.tree.count,
            opening: OWN,
            line: None,
            to,
            valid_until_block: 900,
        }
    }
}

/// Payout 1 under `C0` and `C1`, payout 2 with and without the auditor's copy and openings: each proof verifies, its statement
/// is the struct's and pays the note's value or encrypts it to the depositor's key.
#[test]
fn ragequit_proofs_verify() {
    let w = world(PoolMatrix::Mds);
    for rules in [MERGED, CREATOR] {
        let b =
            w.h.prove_ragequit(&w.ragequit(rules, UA, PqzPoolRagequitTo::Public))
                .unwrap();
        let s = verified(12, &b);
        let f = Flags {
            c: rules.creator,
            ..flags(&MERGED, false)
        };
        headed(
            &s,
            &w.t,
            "PqzPoolRagequit",
            (PoolName::RagequitPub, f),
            &b.op,
        );
        let Body::Ragequit(x) = s.body else {
            panic!("a ragequit")
        };
        assert_eq!(
            (x.payout, x.depositor, x.cm),
            (Payout::Public(V), UA, w.tree.path.leaf)
        );
        assert_eq!((&b.op["payout"], &b.op["amount"]), (&json!(1), &json!(V)));
        assert!(b.out.is_none());
    }
    for rules in [PLAIN, OPENING, MERGED] {
        let rec = w.record_of(
            rules.key_scope,
            &w.pk_r,
            (rules.opening).then_some(&w.open_r[..]),
        );
        let aud = w.aud_record(&rules);
        let to = PqzPoolRagequitTo::Credit {
            value: V,
            key: PqzPoolReaderKey {
                ua: UA,
                key: &w.pk_r,
                open_kem: rules.opening.then_some(&w.open_r[..]),
                record: &rec,
            },
            auditor: w.auditor(&rules, &aud),
        };
        let b = w.h.prove_ragequit(&w.ragequit(rules, UA, to)).unwrap();
        let s = verified(12, &b);
        let f = Flags {
            a: false,
            c: false,
            l: false,
            u: rules.auditor,
        };
        headed(
            &s,
            &w.t,
            "PqzPoolRagequit",
            (PoolName::RagequitHid, f),
            &b.op,
        );
        let Body::Ragequit(x) = s.body else {
            panic!("a ragequit")
        };
        let Payout::Hidden {
            pk_d,
            pk_a,
            u,
            v_d,
            v_a,
        } = x.payout
        else {
            panic!("a credit")
        };
        assert_eq!(
            (lanes(&pk_d), pk_a.as_deref().map(lanes)),
            (w.pk_r.clone(), rules.auditor.then(|| w.pk_a.clone()))
        );
        packed(
            b.out.as_ref().unwrap(),
            &u,
            &v_d,
            v_a.as_ref().map(|v| &v[..]),
        );
        assert_eq!(
            (&b.op["payout"], &b.op["amount"], &b.op["keyVersion"]),
            (&json!(2), &json!(0), &json!(3))
        );
        assert_eq!(
            h(&b.op["openingsHash"]) != [0; 32],
            rules.opening,
            "openings: {}",
            rules.opening
        );
    }
}

/// The ragequit's refusals before any key: reads not agreed, another token, a position at or above the leaf count, a payout
/// not by the depositor, a credit to another UA; and once opened, another deposit number: no proof.
#[test]
fn ragequit_refusal_before_key() {
    let w = world(PoolMatrix::Mds);
    let before = uses();
    let bad = |what: &str, a: &PqzPoolRagequitArgs| {
        assert_eq!(w.h.prove_ragequit(a).err(), Some(Error::Argument), "{what}");
        assert_eq!(uses(), before, "{what}: no key used");
    };
    bad(
        "reads not agreed",
        &w.ragequit(
            PqzPoolRules {
                reads_agreed: false,
                ..MERGED
            },
            UA,
            PqzPoolRagequitTo::Public,
        ),
    );
    let other = PqzPoolDomain {
        contract: [0x12; 20],
        ..DOMAIN
    };
    let mut a = w.ragequit(MERGED, UA, PqzPoolRagequitTo::Public);
    a.domain = &other;
    bad("another token", &a);
    let mut a = w.ragequit(MERGED, UA, PqzPoolRagequitTo::Public);
    a.leaf_count = 3;
    bad("at the leaf count", &a);
    bad(
        "payout 1 not by the depositor",
        &w.ragequit(MERGED, PAYEE_UA, PqzPoolRagequitTo::Public),
    );
    let rec = w.record(1, &w.pk_r, &[]);
    let key = PqzPoolReaderKey {
        ua: PAYEE_UA,
        key: &w.pk_r,
        open_kem: None,
        record: &rec,
    };
    bad(
        "a credit to another UA",
        &w.ragequit(
            MERGED,
            UA,
            PqzPoolRagequitTo::Credit {
                value: V,
                key,
                auditor: None,
            },
        ),
    );
    let mut a = w.ragequit(MERGED, UA, PqzPoolRagequitTo::Public);
    a.deposit_no = NO + 1;
    let p = proves();
    assert_eq!(
        w.h.prove_ragequit(&a).err(),
        Some(Error::Argument),
        "another deposit number"
    );
    assert_eq!(proves(), p);
    let mut t = w.t;
    t.pool_psid = [9; 32];
    let mut a = w.ragequit(MERGED, UA, PqzPoolRagequitTo::Public);
    a.token = &t;
    assert_eq!(w.h.prove_ragequit(&a).err(), Some(Error::PqzSetMismatch));
    assert!(
        w.h.prove_ragequit(&w.ragequit(MERGED, UA, PqzPoolRagequitTo::Public))
            .is_ok(),
        "control"
    );
}

/// PQP-0114: a credit's operation states no amount, so the value the depositor was shown is held to the note's by the proving
/// call: another one is refused with no proof, and the command door asks for it by name.
#[test]
fn credit_ragequit_refused_on_other_value() {
    let w = world(PoolMatrix::Mds);
    let rec = w.record_of(MERGED.key_scope, &w.pk_r, None);
    let to = |value| PqzPoolRagequitTo::Credit {
        value,
        key: PqzPoolReaderKey {
            ua: UA,
            key: &w.pk_r,
            open_kem: None,
            record: &rec,
        },
        auditor: None,
    };
    let el = |e: &Elem| hx(&e.map(u64::to_be_bytes).concat());
    let body = |credit: Value| {
        json!({
            "token": {"chainUid": hx(&w.t.chain_uid), "token": hx(&w.t.token), "set": pqz_ffi::stmt::SET,
                "hashMatrix": 0, "poolPsid": hx(&w.t.pool_psid)},
            "domain": {"contract": hx(&TOKEN), "chainId": DOMAIN.chain_id, "chainUid": hx(&UID)},
            "rules": {"creator": false, "association": false, "auditorLink": false, "withdrawForm": 1,
                "auditor": false, "opening": false, "keyScope": 1, "readsAgreed": true},
            "depositor": hx(&UA), "depositNo": NO, "leaf": el(&w.tree.path.leaf),
            "leafIndex": w.tree.path.index, "leafCount": w.tree.count,
            "opening": {"publicDeposit": {"depositNo": NO, "salt": hx(&SALT), "denomination": V}},
            "to": {"credit": credit}, "validUntilBlock": 900,
        })
        .to_string()
    };
    let credit = |value: Option<u64>| {
        let mut c = json!({"reader": {"ua": hx(&UA), "pqzKey": hx(&w.pk_r), "record": {"scope": 1,
            "version": rec.version, "pqzKeyHash": hx(&rec.pqz_key_hash), "openKemHash": hx(&[0; 32])}}});
        if let Some(v) = value {
            c["value"] = json!(v);
        }
        body(c)
    };
    let none = PqzPoolHandles::default();
    let door = |value| {
        let b = credit(value);
        w.h.pool_call("poolRagequit", b.as_bytes(), &none).err()
    };
    let before = proves();
    for v in [V - 1, V + 1, 0] {
        let a = w.ragequit(MERGED, UA, to(v));
        let e = w.h.prove_ragequit(&a).err();
        assert_eq!(e, Some(Error::Argument), "shown {v}");
        assert_eq!(door(Some(v)), Some(Error::Argument), "the door, shown {v}");
    }
    assert_eq!(door(None), Some(Error::Argument), "the door, no value");
    assert_eq!(proves(), before, "no proof");
    assert!(
        w.h.prove_ragequit(&w.ragequit(MERGED, UA, to(V))).is_ok(),
        "control"
    );
    assert_eq!(door(Some(V)), None, "control, the door");
}

/// PQP-0030's cooperative exit: the owner proves payout 1 to the record's depositor only as shown; another depositor shown is
/// refused before any key, another value once the note is opened, with no proof.
#[test]
fn cooperative_proof_refused_on_other_depositor() {
    let w = world(PoolMatrix::Mds);
    let coop = |depositor, value| PqzPoolRagequitTo::Cooperative { depositor, value };
    let before = uses();
    let a = w.ragequit(MERGED, PAYEE_UA, coop([1; 32], V));
    assert_eq!(
        w.h.prove_ragequit(&a).err(),
        Some(Error::Argument),
        "another depositor shown"
    );
    assert_eq!(uses(), before, "no key used, no proof");
    let b =
        w.h.prove_ragequit(&w.ragequit(MERGED, PAYEE_UA, coop(PAYEE_UA, V)))
            .expect("control");
    let Body::Ragequit(x) = verified(12, &b).body else {
        panic!("a ragequit")
    };
    assert_eq!(
        (x.depositor, x.payout),
        (PAYEE_UA, Payout::Public(V)),
        "the depositor's payout 1"
    );
}

#[test]
fn cooperative_proof_refused_on_other_value() {
    let w = world(PoolMatrix::Mds);
    let coop = |value| PqzPoolRagequitTo::Cooperative {
        depositor: PAYEE_UA,
        value,
    };
    let before = proves();
    for v in [V - 1, V + 1, 0] {
        let a = w.ragequit(MERGED, PAYEE_UA, coop(v));
        assert_eq!(
            w.h.prove_ragequit(&a).err(),
            Some(Error::Argument),
            "shown {v}"
        );
        assert_eq!(proves(), before, "shown {v}: no proof");
    }
    assert!(
        w.h.prove_ragequit(&w.ragequit(MERGED, PAYEE_UA, coop(V)))
            .is_ok(),
        "control"
    );
}

/// The depositor's key, its UA and the expected terms of a payout 1 of `V`.
fn depositor() -> (Wallet, UaKey, [u8; 32]) {
    let p = wallet(PAYEE);
    let k = p.ua_key(0x0131, 0, 0).unwrap();
    let ua = scaas_ua::derive_ua(k.kind(), &k.key_data(), false).unwrap();
    (p, k, ua)
}
fn ragequit_shown(depositor: [u8; 32]) -> Expect {
    Expect::PqzPoolRagequit {
        token: TOKEN,
        chain_id: DOMAIN.chain_id,
        chain_uid: UID,
        depositor,
        deposit_no: NO.into(),
        payout: PqzPoolRagequitPayout::Public { value: V },
        valid_until_block: 900,
    }
}
/// The digest a `UASig` of an `mldsa65` key is over under the pool's purpose.
fn signed_over(k: &UaKey, s: &PqzPoolSignature, op: &Value, proof: &[u8]) -> bool {
    let PqzPoolSignature::Ua(s) = s else {
        panic!("a single key's UASig")
    };
    let m = json!({"op": op, "proofHash": hx(&keccak256(proof))});
    let td = pqz_pool_typed_data("PqzPoolRagequitAuth", &TOKEN, DOMAIN.chain_id, &UID, &m).unwrap();
    let msg = scaas_ua::ua_message(
        0x0131,
        &keccak256(b"scaas.ua.purpose.pqz-pool.v1"),
        &td.digest().unwrap(),
    )
    .unwrap();
    scaas_ua::verify::verify(0x0131, &k.key_data(), &msg, &s.signature, false, false)
}

/// The owner's handoff as the depositor of `w`'s deposit checks it, over its own reads.
fn handoff<'a>(w: &'a World, op: &'a Value, proof: &'a [u8]) -> PqzPoolHandoffArgs<'a> {
    PqzPoolHandoffArgs {
        token: &w.t,
        domain: &DOMAIN,
        creator: false,
        leaf: w.tree.path.leaf,
        reads_agreed: true,
        op,
        proof,
    }
}
/// A key whose requests are kept: "nothing signed" is a list that did not grow. `None`: a key with no secret, its signature zeros.
struct Asked<'a> {
    key: Option<&'a UaKey>,
    key_data: Vec<u8>,
    msgs: Mutex<Vec<[u8; 32]>>,
}
impl<'a> Asked<'a> {
    fn of(key: &'a UaKey) -> Self {
        Asked {
            key: Some(key),
            key_data: key.key_data(),
            msgs: Mutex::default(),
        }
    }
    fn n(&self) -> usize {
        self.msgs.lock().unwrap().len()
    }
}
impl Signer for Asked<'_> {
    fn wallet_store(&self) -> Option<scaas_ua::wallet::StoreId> {
        self.key.and_then(|k| k.wallet_store())
    }
    fn key_ref(&self) -> KeyRef {
        KeyRef::Ua {
            kind: 0x0131,
            key_data: self.key_data.clone(),
        }
    }
    fn sign_request(&self, r: &SignRequest) -> scaas_ua::wallet::Result<Vec<u8>> {
        let SignRequest::UaMsg { ua_msg, .. } = r else {
            panic!("a uaMessage")
        };
        self.msgs.lock().unwrap().push(*ua_msg);
        self.key.map_or(Ok(vec![0; 3309]), |k| k.sign_request(r))
    }
}

/// The cooperative exit's handoff: the depositor signs `PqzPoolRagequitAuth(op, keccak256(proof))` over the owner's `op` and
/// proof, nothing else.
#[test]
fn depositor_signs_handoff_op_and_proof_only() {
    let w = world(PoolMatrix::Mds);
    let (_p, k, d) = depositor();
    let coop = PqzPoolRagequitTo::Cooperative {
        depositor: d,
        value: V,
    };
    let b = w.h.prove_ragequit(&w.ragequit(MERGED, d, coop)).unwrap();
    let a = handoff(&w, &b.op, &b.proof);
    // the prepare's check (OPL-0001): no signer, and the statement a verifier's request carries
    assert_eq!(check_ragequit_handoff(&a), Ok(b.stmt.clone()));
    let s = sign_ragequit_handoff(&a, &ragequit_shown(d), &PqzPoolSigner::Ua(&k)).unwrap();
    assert!(
        signed_over(&k, &s, &b.op, &b.proof),
        "over op and the proof's hash"
    );
    assert!(
        !signed_over(&k, &s, &b.op, &b.stmt),
        "not over another proof"
    );
}

/// The cooperative exit between two wallets that share no private state (PQP-0116): the depositor writes the operation and the
/// statement itself, from its deposit's public record and terms, with the nullifier and the salt alone from the handoff: the
/// owner's, byte for byte.
#[test]
fn two_wallets_encode_equal_ragequit_and_statement() {
    use pqz_ffi::stmt::pool::{Header, Ragequit};
    use pqz_ffi::stmt::u64_word;
    let w = world(PoolMatrix::Mds);
    let (_p, _, d) = depositor();
    let coop = PqzPoolRagequitTo::Cooperative {
        depositor: d,
        value: V,
    };
    let b = w.h.prove_ragequit(&w.ragequit(MERGED, d, coop)).unwrap();
    // the owner's side ends here: what the depositor receives, as text
    let handoff: Value = serde_json::from_str(&b.op.to_string()).unwrap();
    let (cm, nf) = (w.tree.path.leaf, digest(&handoff["nullifier"]));
    let op = json!({"chainUid": hx(&UID), "token": hx(&TOKEN), "depositor": hx(&d), "depositNo": NO,
        "leafIndex": 3, "nullifier": handoff["nullifier"], "payout": 1, "amount": V, "keyVersion": 0,
        "salt": handoff["salt"], "openingsHash": hx(&[0; 32]), "validUntilBlock": 900});
    assert_eq!(op.to_string(), handoff.to_string(), "the operation");
    let td = pqz_pool_typed_data("PqzPoolRagequit", &TOKEN, DOMAIN.chain_id, &UID, &op).unwrap();
    let stmt = PoolStmt {
        header: Header {
            op_tag: op_tag(PoolName::RagequitPub, flags(&MERGED, false)),
            psid: w.t.pool_psid,
            chain_id: u64_word(DOMAIN.chain_id),
            token: TOKEN,
            chain_uid: UID,
            ctx: td.struct_hash().unwrap(),
        },
        body: Body::Ragequit(Ragequit {
            depositor: d,
            pi: H(w.t).pi(),
            idx: 3,
            cm,
            label: H(w.t).label(NO),
            nf,
            payout: Payout::Public(V),
        }),
    };
    assert_eq!(stmt.encode().unwrap(), b.stmt, "the statement");
}

/// PQP-0116's `HandoffMismatch`, the proof's part: one change at a time to the operation, the leaf, the mode, the matrix or the
/// proof, the shown terms following it, so that nothing but the proof's own check can see it: `Argument`, nothing signed.
#[test]
fn handoff_with_other_keyversion_or_openingshash_refused() {
    let w = world(PoolMatrix::Mds);
    let (_p, k, d) = depositor();
    let k = Asked::of(&k);
    let by = PqzPoolSigner::Ua(&k);
    let coop = || PqzPoolRagequitTo::Cooperative {
        depositor: d,
        value: V,
    };
    let b = w.h.prove_ragequit(&w.ragequit(MERGED, d, coop())).unwrap();
    let no = |what: &str, a: &PqzPoolHandoffArgs, shown: &Expect| {
        let r = check_ragequit_handoff(a);
        assert_eq!(r, Err(Error::Argument), "{what}: at the prepare");
        let r = sign_ragequit_handoff(a, shown, &by);
        assert_eq!(r.err(), Some(Error::Argument), "{what}");
        assert_eq!(k.n(), 0, "{what}: nothing signed");
    };
    let shown = ragequit_shown(d);
    let mut nf = b.op["nullifier"].clone();
    nf["w1"] = hx(&[0; 32]).into();
    for (field, to) in [
        ("keyVersion", json!(5)),
        ("openingsHash", hx(&[0x11; 32]).into()),
        ("salt", hx(&[0x11; 16]).into()),
        ("leafIndex", json!(2)),
        ("nullifier", nf),
    ] {
        let mut op = b.op.clone();
        op[field] = to;
        no(field, &handoff(&w, &op, &b.proof), &shown);
    }
    for field in ["depositNo", "amount", "validUntilBlock"] {
        let (mut op, mut shown) = (b.op.clone(), shown.clone());
        let Expect::PqzPoolRagequit {
            deposit_no,
            payout,
            valid_until_block,
            ..
        } = &mut shown
        else {
            panic!("a ragequit's terms")
        };
        op[field] = match field {
            "depositNo" => {
                *deposit_no += 1;
                (*deposit_no).into()
            }
            "amount" => {
                *payout = PqzPoolRagequitPayout::Public { value: V + 1 };
                (V + 1).into()
            }
            _ => {
                *valid_until_block += 1;
                (*valid_until_block).into()
            }
        };
        no(field, &handoff(&w, &op, &b.proof), &shown);
    }

    let mut a = handoff(&w, &b.op, &b.proof);
    a.leaf[7] ^= 1;
    no("another stored leaf", &a, &shown);
    let mut a = handoff(&w, &b.op, &b.proof);
    a.creator = true;
    no("the other ragequitMode", &a, &shown);
    let p2 = token(PoolMatrix::P2);
    let mut a = handoff(&w, &b.op, &b.proof);
    a.token = &p2;
    no("the other matrix", &a, &shown);
    let mut proof = b.proof.clone();
    *proof.last_mut().unwrap() ^= 1;
    no("a changed proof", &handoff(&w, &b.op, &proof), &shown);
    let other = w.h.prove_ragequit(&w.ragequit(MERGED, d, coop())).unwrap();
    assert_ne!(other.op["salt"], b.op["salt"]);
    let a = handoff(&w, &b.op, &other.proof);
    no("the proof of another handoff", &a, &shown);

    // what needs no proof: the reads, another token's domain, a hidden payout
    let mut a = handoff(&w, &b.op, &b.proof);
    a.reads_agreed = false;
    no("reads not agreed", &a, &shown);
    let elsewhere = PqzPoolDomain {
        contract: [0x12; 20],
        ..DOMAIN
    };
    let mut a = handoff(&w, &b.op, &b.proof);
    a.domain = &elsewhere;
    no("another token", &a, &shown);
    let mut op = b.op.clone();
    (op["payout"], op["amount"]) = (json!(2), json!(0));
    no("payout 2", &handoff(&w, &op, &b.proof), &shown);

    // a term that is not the one shown: `sign_ragequit`'s
    let a = handoff(&w, &b.op, &b.proof);
    let mut less = shown.clone();
    if let Expect::PqzPoolRagequit { payout, .. } = &mut less {
        *payout = PqzPoolRagequitPayout::Public { value: V - 1 };
    }
    let r = sign_ragequit_handoff(&a, &less, &by).err();
    assert_eq!((r, k.n()), (Some(Error::PolicyRefused), 0), "another value");
    assert!(sign_ragequit_handoff(&a, &shown, &by).is_ok(), "control");
    assert_eq!(k.n(), 1);
}

/// Another UA's deposit is not this signer's to exit, whatever its proof.
#[test]
fn handoff_signed_by_the_record_s_depositor_alone() {
    let w = world(PoolMatrix::Mds);
    let (_p, k, d) = depositor();
    let k = Asked::of(&k);
    let coop = PqzPoolRagequitTo::Cooperative {
        depositor: PAYEE_UA,
        value: V,
    };
    let b =
        w.h.prove_ragequit(&w.ragequit(MERGED, PAYEE_UA, coop))
            .unwrap();
    assert_ne!(d, PAYEE_UA);
    let a = handoff(&w, &b.op, &b.proof);
    let r = sign_ragequit_handoff(&a, &ragequit_shown(PAYEE_UA), &PqzPoolSigner::Ua(&k));
    assert_eq!((r.err(), k.n()), (Some(Error::Argument), 0));
}

/// The bound comes before the verifier, whose fault is the process's and never a refusal of the handoff.
#[cfg(feature = "vectors")]
#[test]
fn handoff_proof_bounded_before_verify_and_a_fault_signs_nothing() {
    use scaas_ua::facade::pqz_pool::{
        vectors_pqz_pool_verifier as fail, PqzPoolVerifierFault as F,
    };
    let w = world(PoolMatrix::Mds);
    let (_p, k, d) = depositor();
    let k = Asked::of(&k);
    let coop = PqzPoolRagequitTo::Cooperative {
        depositor: d,
        value: V,
    };
    let b = w.h.prove_ragequit(&w.ragequit(MERGED, d, coop)).unwrap();
    let sign = |proof: &[u8]| {
        let a = handoff(&w, &b.op, proof);
        sign_ragequit_handoff(&a, &ragequit_shown(d), &PqzPoolSigner::Ua(&k)).err()
    };
    let tag = op_tag(PoolName::RagequitPub, flags(&MERGED, false));
    let max = pqz_ffi::pool::max_proof_len(12, &tag, &w.t.pool_psid).unwrap();
    for f in [F::NotReady, F::SelfTest, F::Verify] {
        fail(Some(f));
        assert_eq!(sign(&b.proof), Some(Error::InternalFault), "{f:?}");
        let r = check_ragequit_handoff(&handoff(&w, &b.op, &b.proof));
        assert_eq!(r, Err(Error::InternalFault), "{f:?}: at the prepare");
        assert_eq!(
            sign(&vec![1; max]),
            Some(Error::InternalFault),
            "at the bound"
        );
        assert_eq!(sign(&vec![1; max + 1]), Some(Error::Argument), "over it");
        assert_eq!(sign(&[]), Some(Error::Argument), "no proof");
        // a hidden payout is no handoff, with a proof over its struct too
        let mut op = b.op.clone();
        (op["payout"], op["amount"]) = (json!(2), json!(0));
        let a = handoff(&w, &op, &b.proof);
        let r = sign_ragequit_handoff(&a, &ragequit_shown(d), &PqzPoolSigner::Ua(&k));
        assert_eq!(r.err(), Some(Error::Argument), "payout 2");
        // a deposit number past the pool's 2^32 is no other deposit's: refused before the verifier
        let mut op = b.op.clone();
        op["depositNo"] = json!((1u64 << 32) + u64::from(NO));
        let r = check_ragequit_handoff(&handoff(&w, &op, &b.proof));
        assert_eq!(r, Err(Error::Argument), "depositNo 2^32 + n");
        fail(None);
    }
    assert_eq!(k.n(), 0, "nothing signed");
    assert_eq!((sign(&b.proof), k.n()), (None, 1), "control");
}

/// `entries.json`'s public ragequits through the command door: the token's own operation, stored leaf and proof, one row per
/// matrix, signed over `PqzPoolRagequitAuth(op, keccak256(proof))` once the statement rebuilt from
/// them verifies; under another leaf, mode or token id nothing is. The depositor's key is the fixture's filler, no key of ours.
#[test]
fn handoff_entries_rows_through_the_door() {
    let load = |f: &str| -> Value {
        let (root, set) = (env!("CARGO_MANIFEST_DIR"), pqz_ffi::stmt::SET);
        let p = format!("{root}/../../smartcontracts/vectors/pqz-pool/{set}/{f}");
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    };
    let (e, fx) = (load("entries.json"), load("entries-fixture.json"));
    let mut filler = vec![0; 1952];
    filler[0] = 1; // alice, "mldsa65 filler seed 1"
    let alice = Asked {
        key: None,
        key_data: filler,
        msgs: Mutex::default(),
    };
    let ua = scaas_ua::derive_ua(0x0131, &alice.key_data, false).unwrap();
    let signers: [&dyn Signer; 1] = [&alice];
    let handles = PqzPoolHandles {
        signers: &signers,
        ..PqzPoolHandles::default()
    };
    let call = |body: &Value| {
        pqz_pool_call(
            "poolSignRagequitHandoff",
            body.to_string().as_bytes(),
            &handles,
        )
    };
    let (chain, uid) = (fx["chainId"].as_u64().unwrap(), &fx["chainUid"]);
    let mut met = vec![];
    for tk in e["tokens"].as_array().unwrap() {
        let rows = tk["rows"].as_array().unwrap();
        let Some(r) = rows.iter().find(|r| r["relation"] == "RAGEQUIT-PUB") else {
            continue;
        };
        let f = fx["tokens"].as_array().unwrap();
        let f = f.iter().find(|f| f["variant"] == tk["variant"]).unwrap();
        let (c, op) = (&f["poolConfig"], &r["args"]);
        assert_eq!(h(&op["depositor"]), ua, "the fixture's depositor");
        let step2 = rows.iter().find(|r| r["entry"] == "mtxPoolDepositComplete");
        let step2 = step2.unwrap();
        assert_eq!(step2["leafIndex"], op["leafIndex"]);
        let leaf = &step2["args"]["leaf"];
        let leaf = [h(&leaf["w0"]), h(&leaf["w1"])].concat();
        let proof = load(r["rowFile"].as_str().unwrap())["proof"].clone();
        let creator = c["ragequitMode"] == 1;
        let body = json!({
            "token": {"chainUid": uid, "token": tk["address"], "set": pqz_ffi::stmt::SET,
                "hashMatrix": c["hashMatrix"], "poolPsid": f["poolPsid"]},
            "domain": {"contract": tk["address"], "chainId": chain, "chainUid": uid},
            "creator": creator, "leaf": hx(&leaf), "readsAgreed": true, "op": op, "proof": proof,
            "shown": {"token": tk["address"], "chainId": chain, "chainUid": uid, "depositor": op["depositor"],
                "depositNo": op["depositNo"], "payout": {"public": {"value": op["amount"]}},
                "validUntilBlock": op["validUntilBlock"]},
            "by": {"ua": 0}});
        let n = alice.n();
        let mut other = leaf.clone();
        other[63] ^= 1;
        for (k, to) in [
            ("leaf", json!(hx(&other))),
            ("creator", json!(!creator)),
            ("readsAgreed", json!(false)),
            // the owner's statement is no field: the handoff has none
            ("stmt", json!("0x")),
        ] {
            let mut bad = body.clone();
            bad[k] = to;
            assert_eq!(call(&bad).err(), Some(Error::Argument), "{k}");
        }
        assert_eq!(alice.n(), n, "nothing signed");
        assert!(call(&body).is_ok(), "{}", tk["variant"]);
        let m = json!({"op": op, "proofHash": hx(&keccak256(&h(&proof)))});
        let at = h(&tk["address"]).try_into().unwrap();
        let uid = h(uid).try_into().unwrap();
        let td = pqz_pool_typed_data("PqzPoolRagequitAuth", &at, chain, &uid, &m).unwrap();
        let purpose = keccak256(b"scaas.ua.purpose.pqz-pool.v1");
        let msg = scaas_ua::ua_message(0x0131, &purpose, &td.digest().unwrap()).unwrap();
        assert_eq!(alice.msgs.lock().unwrap()[n..], [msg], "what is signed");
        met.push(c["hashMatrix"].as_u64().unwrap());
    }
    met.sort_unstable();
    assert_eq!(met, [0, 1], "a row per matrix");
}

// ------------------------------------------------------------------ Task 15: the link

/// A public withdraw with the link on, its link record, the rules and the auditor's key record.
fn linked(w: &World) -> (PqzPoolLinkRecord, PqzPoolRules, PqzPoolKeyRecord) {
    let rules = PqzPoolRules {
        auditor_link: true,
        auditor: true,
        withdraw_form: 2,
        ..MERGED
    };
    let b = w.h.prove_withdraw(&w.own(rules), [0xEE; 32], W).unwrap();
    let rec = PqzPoolLinkRecord {
        nullifier: digest(&b.op["nullifier"]),
        salt: h(&b.op["salt"]).try_into().unwrap(),
        link_commit: digest(&b.op["linkCommit"]),
    };
    (rec, rules, w.aud_record(&rules))
}
impl World {
    fn link<'a>(
        &'a self,
        rules: PqzPoolRules,
        rec: &'a PqzPoolLinkRecord,
        key: &'a [u8],
        aud: &'a PqzPoolKeyRecord,
    ) -> PqzPoolLinkArgs<'a> {
        PqzPoolLinkArgs {
            token: &self.t,
            domain: &DOMAIN,
            rules,
            record: rec,
            deposit_no: NO,
            auditor: PqzPoolReaderKey {
                ua: AUD,
                key,
                open_kem: None,
                record: aud,
            },
            made_for: PqzPoolLinkFor::Landing(SENDER),
        }
    }
}

/// The link proves `n` to the auditor's key; another `n` than the record's is refused before anything is encrypted or proved,
/// and the same with another wallet object of the seed (a restart: nothing remembered).
#[test]
fn link_n_is_the_record_s() {
    let w = world(PoolMatrix::Mds);
    let (rec, rules, aud) = linked(&w);
    let before = payouts();
    for n in [NO + 1, NO - 1, 0] {
        let mut a = w.link(rules, &rec, &w.pk_a, &aud);
        a.deposit_no = n;
        assert_eq!(w.h.prove_link(&a).err(), Some(Error::Argument), "n = {n}");
        assert_eq!(payouts(), before, "n = {n}: nothing encrypted or proved");
    }
    let mut bad = rec;
    bad.link_commit[0] ^= 1;
    assert_eq!(
        w.h.prove_link(&w.link(rules, &bad, &w.pk_a, &aud)).err(),
        Some(Error::Argument),
        "another linkCommit"
    );
    let mut bad = rec;
    bad.salt[0] ^= 1;
    assert_eq!(
        w.h.prove_link(&w.link(rules, &bad, &w.pk_a, &aud)).err(),
        Some(Error::Argument),
        "another salt"
    );
    assert_eq!(payouts(), before);
    let again = world(PoolMatrix::Mds);
    let mut a = again.link(rules, &rec, &again.pk_a, &aud);
    a.deposit_no = NO + 1;
    assert_eq!(
        again.h.prove_link(&a).err(),
        Some(Error::Argument),
        "restarted"
    );
    assert_eq!(payouts(), before, "restarted: nothing encrypted");
    let b =
        w.h.prove_link(&w.link(rules, &rec, &w.pk_a, &aud))
            .expect("control");
    let s = proved(14, &b.stmt, &b.proof);
    headed(
        &s,
        &w.t,
        "PqzPoolLinkOpen",
        (PoolName::Link, flags(&MERGED, true)),
        &b.op,
    );
    let Body::Link(x) = s.body else {
        panic!("a link")
    };
    assert_eq!(
        (x.link_commit, lanes(&x.pk_a)),
        (rec.link_commit, w.pk_a.clone())
    );
    assert_eq!(unpack(&b.u).unwrap(), lanes(&x.u_l));
    assert_eq!(unpack(&b.v).unwrap(), lanes(&x.v_l));
    // refusals of the public inputs, no key used
    let k = uses();
    let off = PqzPoolRules {
        auditor_link: false,
        ..rules
    };
    assert_eq!(
        w.h.prove_link(&w.link(off, &rec, &w.pk_a, &aud)).err(),
        Some(Error::Argument),
        "no link"
    );
    assert_eq!(
        w.h.prove_link(&w.link(rules, &rec, &w.pk_r, &aud)).err(),
        Some(Error::Argument),
        "a key off its record"
    );
    let no = PqzPoolRules {
        reads_agreed: false,
        ..rules
    };
    assert_eq!(
        w.h.prove_link(&w.link(no, &rec, &w.pk_a, &aud)).err(),
        Some(Error::Argument),
        "reads not agreed"
    );
    assert_eq!(uses(), k);
}

/// A landed link proved again (PFS-0030): its ciphertext in state is the one made again, else nothing is proved.
#[test]
fn a_landed_link_is_proved_over_its_stored_ciphertext_alone() {
    let w = world(PoolMatrix::Mds);
    let (rec, rules, aud) = linked(&w);
    let b = w.h.prove_link(&w.link(rules, &rec, &w.pk_a, &aud)).unwrap();
    let stored = [&b.u[..], &b.v].concat();
    let mut last = stored.clone();
    *last.last_mut().unwrap() ^= 1;
    let again = |c: &[u8]| {
        let mut a = w.link(rules, &rec, &w.pk_a, &aud);
        a.made_for = PqzPoolLinkFor::Evidence { stored: c };
        w.h.prove_link(&a)
    };
    let before = proves();
    for c in [&last[..], &b.u, &[]] {
        assert_eq!(again(c).err(), Some(Error::Argument));
        assert_eq!(proves(), before, "nothing proved");
    }
    let x = again(&stored).expect("control");
    assert_eq!((&x.u, &x.v), (&b.u, &b.v));
    assert_ne!(x.proof, b.proof, "fresh randomness");
    let mut op = b.op.clone();
    op["relayer"] = hx(&[0; 20]).into();
    op["feeRecipient"] = hx(&[0; 32]).into();
    op["validUntilBlock"] = 0.into();
    assert_eq!(
        x.op, op,
        "the landed link's words, no sender, no last block"
    );
    let s = proved(14, &x.stmt, &x.proof);
    let Body::Link(l) = s.body else {
        panic!("a link")
    };
    assert_eq!(
        lanes(&l.pk_a),
        w.pk_a,
        "for the auditor's key it landed with"
    );
}

/// The link group's seed takes the auditor's key: one key, one ciphertext again; a rotated key, another `u`.
#[test]
fn link_seed_binds_auditor_key() {
    let w = world(PoolMatrix::Mds);
    let (rec, rules, aud) = linked(&w);
    let u =
        |key: &[u8], r: &PqzPoolKeyRecord| w.h.prove_link(&w.link(rules, &rec, key, r)).unwrap().u;
    let x = u(&w.pk_a, &aud);
    assert_eq!(u(&w.pk_a, &aud), x, "one key: the same randomness");
    let key = pk(11);
    let now = PqzPoolKeyRecord {
        version: 4,
        ..w.record(1, &key, &[])
    };
    assert_ne!(u(&key, &now), x, "a rotated key: other randomness");
}

/// `linkHash` over the stored form of `notes.json`'s LINK fixture is `typed.json`'s.
#[cfg(feature = "vectors")]
#[test]
fn link_hash_rows() {
    let read = |f: &str| -> Value {
        let p = format!(
            "{}/../../smartcontracts/vectors/pqz-pool/{}/{f}",
            env!("CARGO_MANIFEST_DIR"),
            pqz_ffi::stmt::SET
        );
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    };
    let (notes, typed) = (read("notes.json"), read("typed.json"));
    let mut n = 0;
    for f in notes["fixtures"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["relation"] == "LINK")
    {
        let row = typed["ctx"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["relation"] == "LINK" && r["matrix"] == f["matrix"])
            .unwrap();
        let got = scaas_ua::facade::pqz_pool::vectors_pqz_pool_link_hash(
            &h(&f["linkU"]),
            &h(&f["linkV"]),
        )
        .unwrap();
        assert_eq!(
            hx(&got),
            row["value"]["linkHash"].as_str().unwrap(),
            "{}",
            f["matrix"]
        );
        n += 1;
    }
    assert_eq!(n, 2);
}

/// The statements of ops 9 to 12 and 14 byte for byte over L0's fixture words, which no mnemonic derives (P-26): given to the
/// product's builders in the place of the seed's, everything else computed by them. The struct's caller-chosen terms and the
/// ciphertexts are the row's public words. The proofs over these builders: `proofs_verify`, `ragequit_proofs_verify`.
#[cfg(feature = "vectors")]
mod rows {
    use super::*;
    use pqz_ffi::stmt::{u64_word, Q};
    use scaas_ua::facade::pqz_pack::pack;
    use scaas_ua::facade::pqz_pool::{
        vectors_pqz_pool_chain, vectors_pqz_pool_link_hash, vectors_pqz_pool_link_statement,
        vectors_pqz_pool_ragequit_statement, vectors_pqz_pool_spend_statement,
        vectors_pqz_pool_step_b_statement, PqzPoolDrawn, PqzPoolDrawnCt, PqzPoolDrawnPay,
    };
    use std::collections::BTreeMap;

    // pqz-core's fixture (pool/fixture.rs)
    const IDX: u32 = 0x0123_4567;
    const N_DEP: u32 = 0x0abc_def1;
    const PAID: u64 = 0x0012_3456_789a;
    const FEES: [u64; 3] = [12_345, 777, 99]; // fee, feeB (step A's), feeL (the link's)
    const CHANGE: u64 = 600_000_123_456;

    fn file(f: &str) -> Value {
        let p = format!(
            "{}/../../smartcontracts/vectors/pqz-pool/{}/{f}",
            env!("CARGO_MANIFEST_DIR"),
            pqz_ffi::stmt::SET
        );
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }
    /// The fixture's element of that name: its first 8 words below `q`, by PQP-0011's `expand`.
    fn w8(name: &str) -> Elem {
        let q = ph::constants(set(), PoolMatrix::Mds).q;
        let mask = u64::MAX >> q.leading_zeros();
        let blocks = (0u64..).flat_map(|c| {
            let b = keccak256(&[name.as_bytes(), &c.to_be_bytes()].concat());
            let w: [u64; 4] = core::array::from_fn(|i| {
                u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().unwrap())
            });
            w
        });
        let w: Vec<u64> = blocks
            .map(|w| w & mask)
            .filter(|w| *w < q)
            .take(8)
            .collect();
        w.try_into().unwrap()
    }
    /// The fixture's note at leaf `idx` of the deposit `no`, its value `v`.
    fn drawn(t: &PqzPoolToken, (idx, no): (u32, u32), v: u64) -> PqzPoolDrawn {
        let (ask, nk, d_k) = (w8("ask"), w8("nk"), w8("d_k"));
        PqzPoolDrawn {
            v,
            rho: w8("rho"),
            a: vectors_pqz_pool_chain(t.set, t.matrix, &ask, &nk, &d_k)
                .unwrap()
                .2,
            ask,
            nk,
            d_k,
            deposit_no: no,
            idx,
            rho2: w8("rho2"),
            rho_l: w8("rho_l"),
            rho_w: w8("rho_w"),
        }
    }
    /// A ciphertext part as the entry takes it (`P`): of its stored length, every coefficient below `q`, and expanded again the
    /// statement's lanes.
    fn stored(part: &[u64]) -> Vec<u8> {
        let be = lanes(part);
        let p = pack(&be).unwrap();
        let bits = 64 - (Q - 1).leading_zeros() as usize;
        assert_eq!(p.len(), part.len() * bits / 8, "its stored length");
        assert!(part.iter().all(|c| *c < Q), "canonical");
        assert_eq!(unpack(&p).unwrap(), be, "expanded again");
        p
    }
    fn ct(
        pk_r: &[u64],
        pk_a: &Option<Vec<u64>>,
        u: &[u64],
        v: (&[u64], Option<&[u64]>),
    ) -> PqzPoolDrawnCt {
        for part in [Some(u), Some(v.0), v.1].into_iter().flatten() {
            stored(part);
        }
        assert_eq!(pk_a.is_some(), v.1.is_some());
        PqzPoolDrawnCt {
            pk_r: lanes(pk_r),
            pk_a: pk_a.as_deref().map(lanes),
            u: lanes(u),
            v_r: lanes(v.0),
            v_a: v.1.map(lanes),
        }
    }

    /// The statement `want` of relation `rel` over the struct `a`, built again: `Err` when the token's rules refuse it.
    fn built(
        t: &PqzPoolToken,
        rules: &PqzPoolRules,
        rel: &str,
        a: &Value,
        want: &[u8],
        at: (u32, u32),
    ) -> Result<Vec<u8>, Error> {
        let chain: [u8; 32] = want[64..96].try_into().unwrap();
        let op = match rel {
            "WITHDRAW" | "WITHDRAW-COMMIT" => 9,
            "WITHDRAW-HIDDEN" => 10,
            "NOTE-OUT" => 11,
            "RAGEQUIT-PUB" | "RAGEQUIT-HID" => 12,
            "LINK" => 14,
            _ => panic!("{rel}"),
        };
        let fee_b = if rel == "WITHDRAW-COMMIT" { FEES[1] } else { 0 };
        let fee_l = if rules.auditor_link { FEES[2] } else { 0 };
        let spent = drawn(t, at, PAID + FEES[0] + fee_b + fee_l + CHANGE);
        let spend = |pay: PqzPoolDrawnPay| {
            vectors_pqz_pool_spend_statement(t, chain, rules, &spent, a, &pay)
        };
        match (decode_pool(op, want).unwrap().body, rel) {
            (Body::Withdraw(_), "WITHDRAW") => spend(PqzPoolDrawnPay::Public(PAID)),
            (Body::Withdraw(_), "WITHDRAW-COMMIT") => spend(PqzPoolDrawnPay::StepA(PAID)),
            (Body::WithdrawHidden(b), _) => {
                let c = ct(
                    &b.pk_r,
                    &b.pk_a,
                    &b.u,
                    (&b.v_r, b.v_a.as_ref().map(|v| &v[..])),
                );
                spend(PqzPoolDrawnPay::Hidden(PAID, &c))
            }
            (Body::NoteOut(b), _) => {
                let c = ct(
                    &b.pk_r,
                    &b.pk_a,
                    &b.u,
                    (&b.v_r, b.v_a.as_ref().map(|v| &v[..])),
                );
                vectors_pqz_pool_step_b_statement(t, chain, &spent, a, PAID, &c)
            }
            (Body::Ragequit(b), _) => {
                let mut n = drawn(t, at, PAID);
                if rules.creator {
                    n.a = w8("an address"); // the relation takes any owner's
                }
                let c = match &b.payout {
                    Payout::Public(_) => None,
                    Payout::Hidden {
                        pk_d,
                        pk_a,
                        u,
                        v_d,
                        v_a,
                    } => Some(ct(pk_d, pk_a, u, (v_d, v_a.as_ref().map(|v| &v[..])))),
                };
                vectors_pqz_pool_ragequit_statement(t, chain, rules.creator, &n, a, c.as_ref())
            }
            (Body::Link(b), _) => {
                let (u, v) = (lanes(&b.u_l), lanes(&b.v_l));
                stored(&b.u_l);
                stored(&b.v_l);
                let hash = vectors_pqz_pool_link_hash(&u, &v).unwrap();
                assert_eq!(
                    hx(&hash),
                    a["linkHash"].as_str().unwrap(),
                    "over the stored form"
                );
                let ct = [u, v].concat();
                vectors_pqz_pool_link_statement(t, chain, &spent, a, &lanes(&b.pk_a), &ct)
            }
            _ => panic!("{rel}: another body"),
        }
    }
    fn matrix(p2: bool) -> PoolMatrix {
        if p2 {
            PoolMatrix::P2
        } else {
            PoolMatrix::Mds
        }
    }

    /// `stmts.json`'s rows of the relations named, `(relation, rows)`.
    fn statement_rows(want: &[(&str, usize)]) {
        let (stmts, typed) = (file("stmts.json"), file("typed.json"));
        for (rel, count) in want {
            let all = stmts["rows"].as_array().unwrap();
            let all: Vec<_> = all.iter().filter(|r| r["relation"] == *rel).collect();
            assert_eq!(all.len(), *count, "{rel}");
            for r in all {
                let ctx = typed["ctx"].as_array().unwrap().iter().find(|x| {
                    ["relation", "flags", "matrix"]
                        .iter()
                        .all(|k| x[*k] == r[*k])
                });
                let f = r["flags"].as_str().unwrap();
                let rules = PqzPoolRules {
                    creator: f.contains("C1"),
                    association: f.contains("A1"),
                    auditor_link: f.contains("L1"),
                    withdraw_form: if *rel == "WITHDRAW-HIDDEN" { 1 } else { 2 },
                    // a public withdraw's letters have no auditor: the link's condition is the token's
                    auditor: f.contains("U1") || f.contains("L1"),
                    ..MERGED
                };
                let t = PqzPoolToken {
                    chain_uid: [7; 32],
                    ..token(matrix(r["matrix"] == "p2"))
                };
                let stmt = h(&r["stmt"]);
                let got = built(&t, &rules, rel, &ctx.unwrap()["value"], &stmt, (IDX, N_DEP));
                assert!(got.unwrap() == stmt, "{rel} {f} {}", r["matrix"]);
            }
        }
    }

    #[test]
    fn withdraw_statement_rows() {
        statement_rows(&[
            ("WITHDRAW", 16),
            ("WITHDRAW-COMMIT", 16),
            ("WITHDRAW-HIDDEN", 8),
            ("NOTE-OUT", 4),
        ]);
    }

    #[test]
    fn ragequit_statement_rows() {
        statement_rows(&[("RAGEQUIT-PUB", 4), ("RAGEQUIT-HID", 8)]);
    }

    #[test]
    fn link_statement_rows() {
        statement_rows(&[("LINK", 2)]);
    }

    /// `entries.json`'s rows of the entries named, over each fixture token's deployed words: the statement built equals the row's;
    /// a row the token's form refuses is refused here too, and built once the form alone is the other. The rows met, `(built, refused)`
    /// per entry.
    fn entry_rows(entries: &[&str]) -> BTreeMap<String, (usize, usize)> {
        let (e, fx) = (file("entries.json"), file("entries-fixture.json"));
        let uid: [u8; 32] = h(&fx["chainUid"]).try_into().unwrap();
        let chain = u64_word(fx["chainId"].as_u64().unwrap());
        let mut n = BTreeMap::<String, (usize, usize)>::new();
        for tk in e["tokens"].as_array().unwrap() {
            let name = tk["variant"].as_str().unwrap();
            let f = fx["tokens"].as_array().unwrap();
            let f = f.iter().find(|f| f["variant"] == tk["variant"]).unwrap();
            let c = &f["poolConfig"];
            let rules = PqzPoolRules {
                creator: c["ragequitMode"] == 1,
                association: c["associationMode"] != 0,
                auditor_link: c["auditorLink"] == true,
                withdraw_form: f["withdrawForm"].as_u64().unwrap() as u8,
                auditor: f["auditorMode"] != 0,
                opening: f["opening"] == true,
                ..MERGED
            };
            let t = PqzPoolToken {
                chain_uid: uid,
                token: h(&tk["address"]).try_into().unwrap(),
                ..token(matrix(c["hashMatrix"] == 1))
            };
            assert_eq!(h(&f["poolPsid"]), t.pool_psid);
            let all = tk["rows"].as_array().unwrap();
            // the one spend's note: the token's one hidden deposit; a taxed token's script has a public one alone
            let row = |x: &str| all.iter().find(|r| r["entry"] == x);
            let word = |v: &Value| u32::try_from(v.as_u64().unwrap()).unwrap();
            let (leaf, at) = if name.contains("-TAX") {
                assert!(row("mtxPoolDepositComplete").is_none(), "{name}");
                let d = row("mtxPoolDepositPublic").unwrap();
                (&d["leaf"], (word(&d["leafIndex"]), word(&d["depositNo"])))
            } else {
                let d = row("mtxPoolDepositComplete").unwrap();
                let a = &d["args"];
                (&a["leaf"], (word(&d["leafIndex"]), word(&a["depositNo"])))
            };
            for r in all
                .iter()
                .filter(|r| entries.iter().any(|x| r["entry"] == *x))
            {
                let (entry, rel) = (
                    r["entry"].as_str().unwrap(),
                    r["relation"].as_str().unwrap(),
                );
                let count = n.entry(entry.to_string()).or_default();
                if r.get("refusal").is_some() {
                    assert!(r["args"].is_null());
                    // any spend of the token's gives the terms; the one thing refused is the form
                    let mut a = json!({"root": leaf, "aspRoot": leaf, "fee": 1, "feeB": 1, "feeL": 1,
                        "salt": hx(&SALT), "recipient": hx(&UA), "relayer": hx(&[0; 20]), "feeRecipient": hx(&UA),
                        "wMemo": hx(&[0; 8]), "validUntilBlock": 1, "recipientKeyVersion": 0, "openingsHash": hx(&[0; 32])});
                    a["delivery"] = json!({"kemScheme": 0, "kemCt": "0x", "sealedNote": "0x", "creatorMemo": "0x"});
                    let part = |n: usize| vec![0u8; 8 * n];
                    let c = PqzPoolDrawnCt {
                        pk_r: part(PK_BYTES / 8),
                        pk_a: rules.auditor.then(|| part(PK_BYTES / 8)),
                        u: part(PK_BYTES / 8),
                        v_r: part(16),
                        v_a: rules.auditor.then(|| part(16)),
                    };
                    let hidden = entry == "mtxPoolWithdrawHidden";
                    let build = |rules: &PqzPoolRules| {
                        let pay = if hidden {
                            PqzPoolDrawnPay::Hidden(1, &c)
                        } else {
                            PqzPoolDrawnPay::StepA(1)
                        };
                        vectors_pqz_pool_spend_statement(
                            &t,
                            chain,
                            rules,
                            &drawn(&t, at, 9),
                            &a,
                            &pay,
                        )
                    };
                    let form = rules.withdraw_form;
                    assert_eq!(r["refusal"], format!("PoolWithdrawForm({form})"), "{name}");
                    assert_eq!(build(&rules).err(), Some(Error::Argument), "{name} {entry}");
                    // the merged form has neither an association nor a link
                    let other = PqzPoolRules {
                        withdraw_form: 3 - form,
                        association: rules.association && !hidden,
                        auditor_link: rules.auditor_link && !hidden,
                        ..rules
                    };
                    assert!(build(&other).is_ok(), "{name} {entry}: control");
                    count.1 += 1;
                    continue;
                }
                let want = h(&file(r["rowFile"].as_str().unwrap())["stmt"]);
                assert_eq!(want[64..96], chain, "{name}: the row's chain");
                assert_eq!(hx(&keccak256(&want)), r["stmtKeccak"].as_str().unwrap());
                let got = built(&t, &rules, rel, &r["args"], &want, at);
                assert!(got.unwrap() == want, "{name}: {entry}");
                count.0 += 1;
            }
        }
        n
    }

    #[test]
    fn withdraw_statements_equal_entries_rows() {
        let n = entry_rows(&[
            "mtxPoolWithdraw",
            "mtxPoolWithdrawStepA",
            "mtxPoolWithdrawStepB",
            "mtxPoolWithdrawHidden",
        ]);
        // public, step A, step B, hidden
        let want = match set().name() {
            "n2048-kmax1024" => [(2, 0), (1, 2), (1, 0), (1, 6)],
            // six of the step A and six of the refused hidden rows: the taxed tokens'
            "n2304-kmax4096" => [(2, 0), (15, 4), (9, 0), (1, 18)],
            "n2560-kmax16384" => [(2, 0), (2, 0), (2, 0), (0, 8)],
            s => panic!("{s}"),
        };
        let names = ["", "StepA", "StepB", "Hidden"].map(|x| format!("mtxPoolWithdraw{x}"));
        assert_eq!(n, names.into_iter().zip(want).collect());
    }

    #[test]
    fn exit_statements_equal_entries_rows() {
        let n = entry_rows(&["mtxPoolRagequit", "mtxPoolLink"]);
        let links = if set().name() == "n2304-kmax4096" {
            5
        } else {
            3
        };
        let want = [("mtxPoolLink", (links, 0)), ("mtxPoolRagequit", (4, 0))];
        assert_eq!(n, want.map(|(k, v)| (k.to_string(), v)).into());
    }
}

// ------------------------------------------------------------------ Task 17: a recovery's heads

/// A read of the pool after the withdraw `b` of the note at leaf 3: its change at leaf 5.
#[cfg(feature = "vectors")]
mod recovered {
    use super::*;
    use scaas_ua::facade::pqz_pool::{
        PqzPoolDeliveryWords, PqzPoolDepositWords, PqzPoolEntry, PqzPoolLineEnd, PqzPoolOwnDeposit,
        PqzPoolPaidWords, PqzPoolPayoutKeys, PqzPoolRecoverRead, PqzPoolRecovered,
        PqzPoolSpendWords, PqzPoolWaits, POOL_ENTRY_HEAD, POOL_ENTRY_HEAD_UNKNOWN,
    };

    fn key_of(b: &PqzPoolWithdrawBuilt) -> [u8; 32] {
        let n = &b.op["nullifier"];
        keccak256(&[h(&n["w0"]), h(&n["w1"])].concat())
    }
    type Call<'a> = &'a dyn Fn(&PqzPoolRecoverRead) -> Result<PqzPoolRecovered, Error>;
    fn recover(
        w: &World,
        b: &PqzPoolWithdrawBuilt,
        creator: bool,
        paid: Option<PqzPoolPaidWords>,
    ) -> PqzPoolRecovered {
        let r = recover_by(&|p| w.h.pool_recover(p), w, b, creator, paid, false, None);
        let full = w.h.full_view().unwrap();
        let f = recover_by(&|p| full.pool_recover(p), w, b, creator, paid, false, None);
        assert_eq!(r.lines[0].notes, f.lines[0].notes, "the full handle's");
        r
    }
    /// [`recover`] by one handle; `unknown`: the note's deposit was a hidden one, its value in no word handed; `from`: an earlier
    /// call's entry in the place of the root.
    fn recover_by(
        on: Call,
        w: &World,
        b: &PqzPoolWithdrawBuilt,
        creator: bool,
        paid: Option<PqzPoolPaidWords>,
        unknown: bool,
        from: Option<&str>,
    ) -> PqzPoolRecovered {
        let change = digest(&b.op["changeLeaf"]);
        let leaves = [[1; 8], [2; 8], [3; 8], w.tree.path.leaf, [5; 8], change];
        let rho = rho_of(&w.h, &w.t, &SALT);
        let a = w.h.address(w.t.set, w.t.matrix, 0, 0).unwrap();
        let pre = H(w.t).two(7, &[], &a, &rho);
        let rec = PqzPoolDepositWords {
            commitment: if unknown {
                H(w.t).two(11, &[], &pre, &[0; 8])
            } else {
                pre
            },
            leaf_index: 3,
            source: if unknown { 1 } else { 2 },
            status: 2,
        };
        let deposits = [(u64::from(NO), rec)];
        let from: Vec<&str> = from.into_iter().collect();
        let own = [PqzPoolOwnDeposit {
            deposit_no: NO.into(),
            salt: SALT,
            denomination: V,
            credit: None,
            creator_memo: None,
        }];
        let memo = &b.op["vMemo"];
        let v_memo = digest(memo);
        let spends = [PqzPoolSpendWords {
            key: key_of(b),
            kind: 1,
            change_index: 5,
            w: b.op.get("amount").and_then(Value::as_u64).unwrap_or(0),
            fee: 11,
            fee_b: 0,
            fee_l: 0,
            salt: h(&b.op["salt"]).try_into().unwrap(),
            v_memo: [v_memo[0], v_memo[1]],
            cw: [0; 8],
            w_memo: [0; 8],
            hidden: b.out.is_some(),
            paid,
        }];
        let d = &b.op["delivery"];
        let delivery = [PqzPoolDeliveryWords {
            leaf_index: 5,
            deposit_no: POOL_NO_DEPOSIT,
            kem_scheme: 1,
            kem_ct: h(&d["kemCt"]),
            sealed_note: h(&d["sealedNote"]),
            creator_memo: h(&d["creatorMemo"]),
        }];
        let n = usize::from(!delivery[0].kem_ct.is_empty());
        let read = PqzPoolRecoverRead {
            token: &w.t,
            creator,
            opening: false,
            reads_agreed: true,
            next_index: Some(6),
            deposit_count: Some(u64::from(NO) + 1),
            leaf_page: (0, &leaves),
            leaves: &[],
            deposits: &deposits,
            sinks: &[],
            own: if from.is_empty() { &own } else { &[] },
            spends: &spends,
            deliveries: &delivery[..n],
            first_delivery: Some(0),
            delivery_count: Some(n as u64),
            carries: &[],
            entries: &from,
        };
        on(&read).unwrap()
    }
    /// The tree after `b`, the path of its change.
    fn change_tree(w: &World, b: &PqzPoolWithdrawBuilt) -> Tree {
        let trees = Trees::new(w.t.set, w.t.matrix, &w.t.chain_uid, &w.t.token);
        let leaf = digest(&b.op["changeLeaf"]);
        let leaves = [[1; 8], [2; 8], [3; 8], w.tree.path.leaf, [5; 8], leaf];
        let run = trees
            .leaf_run(&TreeState::empty(), &[&leaves], Some(&TreeFollow::new(5)))
            .unwrap();
        Tree {
            path: run.path.unwrap(),
            roots: vec![run.root],
            count: 6,
        }
    }

    /// The product's own withdraw found by the recovery; its change spent from the head; the head of unknown value of the same
    /// note refused by the same call, and the head at or above the leaf count (X5-3): no proof.
    #[test]
    fn change_spent_from_its_head_and_never_from_an_unknown_one() {
        let w = world(PoolMatrix::Mds);
        let b = w.h.prove_withdraw(&w.own(MERGED), [0xEE; 32], W).unwrap();
        let l = recover(&w, &b, false, None).lines.remove(0);
        assert_eq!(
            (l.end, l.notes[1].v),
            (PqzPoolLineEnd::Live, Some(V - W - 11))
        );
        let head = l.entry.unwrap();
        let t2 = change_tree(&w, &b);
        let run = |s: &str, count| {
            let mut a = w.args(MERGED, &t2, PqzPoolOpening::Kept(s), None);
            a.note.leaf_count = count;
            w.h.prove_withdraw(&a, [0xEE; 32], 5)
        };
        let e = w.h.vectors_entry_fields(&w.t, &head.entry).unwrap();
        assert_eq!(e.mark, POOL_ENTRY_HEAD);
        let unknown = PqzPoolEntry {
            mark: POOL_ENTRY_HEAD_UNKNOWN,
            ..e
        };
        let unknown = w.h.vectors_keep_entry(&w.t, &unknown).unwrap();
        let before = proves();
        assert_eq!(
            run(&unknown, 6).err(),
            Some(Error::Argument),
            "unknown value"
        );
        assert_eq!(
            run(&head.entry, 5).err(),
            Some(Error::Argument),
            "the count at it"
        );
        assert_eq!(proves(), before, "no proof");
        let b2 = run(&head.entry, 6).unwrap();
        verified(9, &b2);
        let nf = l.nullifier.unwrap();
        assert_eq!(digest(&b2.op["nullifier"]), nf, "the live nullifier");
    }

    /// A merged hidden withdraw's `w` by re-encryption under the keys at its versions; another key, or a byte of the
    /// ciphertext, is no payout of this seed; without the words the line waits.
    #[test]
    fn merged_hidden_w_read_from_its_payout() {
        let w = world(PoolMatrix::Mds);
        let r = w.request(3, Some(1));
        let b =
            w.h.prove_withdraw_hidden(&w.own(MERGED), &pay(&r), None, W)
                .unwrap();
        let o = b.out.as_ref().unwrap();
        let keys = |key: &[u8]| {
            PqzPoolPayoutKeys::read(&json!({"recipient": hx(&PAYEE_UA),
                "keyVersion": hx(&3u64.to_be_bytes()), "pqzKey": hx(key)}))
            .unwrap()
        };
        let (good, other) = (keys(&w.pk_r), keys(&w.pk_a));
        let mut u = o.u.clone();
        u[0] ^= 1;
        let paid = |keys, u| {
            Some(PqzPoolPaidWords {
                keys,
                u,
                v_recipient: &o.v_recipient,
            })
        };
        let l = recover(&w, &b, false, paid(&good, &o.u)).lines.remove(0);
        assert_eq!(l.end, PqzPoolLineEnd::Live);
        let s = l.notes[0].spent.unwrap();
        assert_eq!((s.w, s.w_verified), (Some(W), true));
        for (what, p) in [
            ("another key", paid(&other, &o.u)),
            ("a byte of u", paid(&good, &u)),
        ] {
            let l = recover(&w, &b, false, p).lines.remove(0);
            assert_eq!(l.end, PqzPoolLineEnd::Dropped, "{what}");
        }
        let l = recover(&w, &b, false, None).lines.remove(0);
        assert!(
            matches!(l.end, PqzPoolLineEnd::Waiting { position: 5, .. }),
            "no words: waiting"
        );
    }

    /// The hidden withdraw of the note under `rules`, and the keys of its payout.
    fn merged_hidden(w: &World, rules: PqzPoolRules) -> (PqzPoolWithdrawBuilt, PqzPoolPayoutKeys) {
        let r = w.request(3, Some(1));
        let b =
            w.h.prove_withdraw_hidden(&w.own(rules), &pay(&r), None, W)
                .unwrap();
        let keys = json!({"recipient": hx(&PAYEE_UA), "keyVersion": hx(&3u64.to_be_bytes()), "pqzKey": hx(&w.pk_r)});
        (b, PqzPoolPayoutKeys::read(&keys).unwrap())
    }
    fn paid_of<'a>(
        b: &'a PqzPoolWithdrawBuilt,
        keys: &'a PqzPoolPayoutKeys,
    ) -> Option<PqzPoolPaidWords<'a>> {
        let o = b.out.as_ref().unwrap();
        Some(PqzPoolPaidWords {
            keys,
            u: &o.u,
            v_recipient: &o.v_recipient,
        })
    }

    /// The overview's "known disclosures" (3): a payout's `w` on a line of unknown value is unverified, on every handle; on a line of
    /// known value it is verified (the control).
    #[test]
    fn merged_hidden_w_unverified_on_a_line_of_unknown_value() {
        let w = world(PoolMatrix::Mds);
        let full = w.h.full_view().unwrap();
        let (b, keys) = merged_hidden(&w, MERGED);
        let by: [(&str, Call); 2] = [
            ("spend", &|p| w.h.pool_recover(p)),
            ("full", &|p| full.pool_recover(p)),
        ];
        for (tier, on) in by {
            for unknown in [false, true] {
                let paid = paid_of(&b, &keys);
                let l = recover_by(on, &w, &b, false, paid, unknown, None)
                    .lines
                    .remove(0);
                let s = l.notes[0].spent.unwrap();
                assert_eq!(l.notes[0].v, (!unknown).then_some(V), "{tier}");
                assert_eq!(
                    (s.w, s.w_verified),
                    (Some(W), !unknown),
                    "{tier}, unknown {unknown}: the flag"
                );
            }
        }
    }

    /// PQP-0112's Change of 2026-12-22 (5): an own merged hidden spend whose payout words are not given is waited for, whatever the
    /// note's value and the association rule; a second call with them, from the first one's entry, answers what one whole call does.
    #[test]
    fn merged_hidden_payout_without_its_words_waited_for() {
        let w = world(PoolMatrix::Mds);
        let full = w.h.full_view().unwrap();
        let by: [(&str, Call); 2] = [
            ("spend", &|p| w.h.pool_recover(p)),
            ("full", &|p| full.pool_recover(p)),
        ];
        for rules in [MERGED, CREATOR] {
            let (b, keys) = merged_hidden(&w, rules);
            for ((tier, on), unknown) in by.iter().flat_map(|x| [(x, false), (x, true)]) {
                let ctx = format!("creator {}, {tier}, unknown {unknown}", rules.creator);
                let run = |paid, from: Option<&str>| {
                    let mut r = recover_by(on, &w, &b, rules.creator, paid, unknown, from);
                    assert_eq!((r.lines.len(), r.unmatched.len()), (1, 0), "{ctx}");
                    r.lines.remove(0)
                };
                let first = run(None, None);
                let waits = PqzPoolLineEnd::Waiting {
                    position: 5,
                    on: PqzPoolWaits::Payout,
                };
                assert_eq!(first.end, waits, "{ctx}: no words");
                assert!(first.notes.len() == 1 && first.notes[0].spent.is_none());
                let whole = run(paid_of(&b, &keys), None);
                assert_eq!(
                    (whole.end, whole.notes[0].spent.unwrap().w),
                    (PqzPoolLineEnd::Live, Some(W)),
                    "{ctx}: one call"
                );
                let head = first.entry.expect("the note's entry").entry;
                let second = run(paid_of(&b, &keys), Some(&head));
                assert_eq!(
                    (second.notes, second.end, second.nullifier),
                    (whole.notes, whole.end, whole.nullifier),
                    "{ctx}: two calls"
                );
            }
        }
    }

    /// The depositor's ragequit under `CREATOR` of the note it passed to another owner, from the head its recovery gave (PQP-0033;
    /// carried from Task 15): the owner is the creator memo's. No other handle call spends that head.
    #[test]
    fn creator_ragequits_a_passed_note() {
        let w = world(PoolMatrix::Mds);
        let r = w.request(3, None);
        let show = shown(&r, change_of(&CREATOR, W, 0));
        let a = w.args(CREATOR, &w.tree, OWN, pass(&r, &show));
        let b = w.h.prove_withdraw(&a, [0xEE; 32], W).unwrap();
        let l = recover(&w, &b, true, None).lines.remove(0);
        assert_eq!((l.end, l.notes[1].passed), (PqzPoolLineEnd::Live, true));
        let head = l.entry.unwrap();
        let t2 = change_tree(&w, &b);
        let rq = |rules, depositor, to| PqzPoolRagequitArgs {
            leaf: t2.path.leaf,
            leaf_index: 5,
            leaf_count: 6,
            opening: PqzPoolOpening::Kept(&head.entry),
            ..w.ragequit(rules, depositor, to)
        };
        let before = proves();
        let coop = PqzPoolRagequitTo::Cooperative {
            depositor: PAYEE_UA,
            value: V - W - 11,
        };
        for (what, a) in [
            ("as its owner", rq(CREATOR, PAYEE_UA, coop)),
            ("LINEAGE", rq(MERGED, UA, PqzPoolRagequitTo::Public)),
        ] {
            assert_eq!(
                w.h.prove_ragequit(&a).err(),
                Some(Error::Argument),
                "{what}"
            );
        }
        let a = w.args(CREATOR, &t2, PqzPoolOpening::Kept(&head.entry), None);
        let got = w.h.prove_withdraw(&a, [0xEE; 32], 5).err();
        assert_eq!(got, Some(Error::Argument), "not its note to withdraw");
        assert_eq!(proves(), before, "no proof");
        let q =
            w.h.prove_ragequit(&rq(CREATOR, UA, PqzPoolRagequitTo::Public))
                .unwrap();
        verified(12, &q);
        assert_eq!(digest(&q.op["nullifier"]), l.nullifier.unwrap());
    }

    /// Task 16: a received pass and a received deposit found by one scan, then their records withheld for good: each spent from the
    /// entry the scan kept, by its own live nullifier; the same entry refused at another leaf.
    #[test]
    fn scanned_entry_used_from_the_box() {
        use scaas_ua::facade::pqz_pool::{PqzPoolPages, POOL_CREATOR_MEMO, POOL_ENTRY_REOPENABLE};
        let w = world(PoolMatrix::Mds);
        let r = w.request(3, None);
        let show = shown(&r, change_of(&CREATOR, W, 0));
        let a = w.args(CREATOR, &w.tree, OWN, pass(&r, &show));
        let b = w.h.prove_withdraw(&a, [0xEE; 32], W).unwrap();
        let (passed, given) = (passed_note(&w, &b), received(&w, false));
        for (by, rules, (at, tree), v) in [
            (&w.payee, CREATOR, &passed, show.change),
            (&w.h, MERGED, &given, V),
        ] {
            let leaf_index = tree.path.index;
            let record = [PqzPoolDeliveryWords {
                leaf_index,
                deposit_no: at.deposit_no,
                kem_scheme: 1,
                kem_ct: at.kem_ct.clone(),
                sealed_note: at.sealed_note.clone(),
                creator_memo: vec![0; POOL_CREATOR_MEMO],
            }];
            let leaves = [(leaf_index, tree.path.leaf)];
            let deposits = [(
                u64::from(NO),
                PqzPoolDepositWords {
                    commitment: at.commitment.unwrap_or_default(),
                    leaf_index,
                    source: 2,
                    status: 2,
                },
            )];
            let versions = [(1, by.payment_kem_key(1).unwrap().kem_pk_hash())];
            let pages = PqzPoolPages {
                token: &w.t,
                creator: rules.creator,
                opening: false,
                reads_agreed: true,
                next_index: Some(tree.count),
                deposit_count: Some(u64::from(NO) + 1),
                delivery_count: 1,
                first_delivery: 0,
                deliveries: &record,
                leaves: &leaves,
                deposits: &deposits,
                sinks: &[],
                versions: &versions,
                kept: &[],
            };
            let got = by.pool_scan(&pages).unwrap();
            let (n, k) = (got.notes[0], &got.kept[0]);
            assert_eq!((n.v, k.mark), (v, POOL_ENTRY_REOPENABLE));
            let mut a = w.args(rules, tree, PqzPoolOpening::Kept(&k.entry), None);
            let q = by.prove_withdraw(&a, [0xEE; 32], 5).unwrap();
            verified(9, &q);
            assert_eq!(Some(digest(&q.op["nullifier"])), n.nullifier);
            a.note.path = &w.tree.path;
            let before = proves();
            let got = by.prove_withdraw(&a, [0xEE; 32], 5).err();
            assert_eq!(got, Some(Error::Argument), "another leaf's path");
            assert_eq!(proves(), before, "no proof");
        }
    }

    /// Task 18: the payee's import of that pass from the payer's resend, its record withheld, spent from the entry alone; the same
    /// entry refused at another leaf.
    #[test]
    fn imported_entry_used_from_the_box() {
        use scaas_ua::facade::pqz_pool::{PqzPoolPages, PqzPoolResend, POOL_ENTRY_IMPORTED};
        let w = world(PoolMatrix::Mds);
        let r = w.request(3, None);
        let show = shown(&r, change_of(&CREATOR, W, 0));
        let a = w.args(CREATOR, &w.tree, OWN, pass(&r, &show));
        let b = w.h.prove_withdraw(&a, [0xEE; 32], W).unwrap();
        let (t2, d) = (change_tree(&w, &b), &b.op["delivery"]);
        let resend = json!({"chainUid": hx(&w.t.chain_uid), "token": hx(&w.t.token),
            "depositNo": hx(&POOL_NO_DEPOSIT.to_be_bytes()), "leafIndex": hx(&5u32.to_be_bytes()),
            "kemVersion": hx(&r.r.kem_version().to_be_bytes()), "kemCt": d["kemCt"],
            "sealedNote": d["sealedNote"]});
        let leaves = [(5, t2.path.leaf)];
        let pages = PqzPoolPages {
            token: &w.t,
            creator: true,
            opening: false,
            reads_agreed: true,
            next_index: Some(6),
            deposit_count: Some(u64::from(NO) + 1),
            delivery_count: 0,
            first_delivery: 0,
            deliveries: &[],
            leaves: &leaves,
            deposits: &[],
            sinks: &[],
            versions: &[],
            kept: &[],
        };
        let resend = PqzPoolResend::read(&resend).unwrap();
        let got = w.payee.pool_import(&resend, &pages).unwrap();
        let (n, k) = (got.notes[0], &got.kept[0]);
        assert_eq!((n.v, n.beta), (V - W - 11, true));
        assert_eq!(k.mark, POOL_ENTRY_IMPORTED);
        let mut a = w.args(CREATOR, &t2, PqzPoolOpening::Kept(&k.entry), None);
        let q = w.payee.prove_withdraw(&a, [0xEE; 32], 5).unwrap();
        verified(9, &q);
        assert_eq!(Some(digest(&q.op["nullifier"])), n.nullifier);
        a.note.path = &w.tree.path;
        let got = w.payee.prove_withdraw(&a, [0xEE; 32], 5).err();
        assert_eq!(got, Some(Error::Argument), "another leaf's path");
    }
}
