// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The reading calls' payer and payee (pqz-pool L3 Tasks 16, 18; `include!`d after `support/pool_history.rs`): the payee's
// requests, the payer's public deposits to them landed on the replayed history, and a call over the whole read. UNAUDITED.
//
// Needs in scope, beside the history's: `scaas_ua::facade::pqz_pool::{deposit_lines, PqzPoolDomain, PqzPoolIssueRead,
// PqzPoolModes, PqzPoolPublicArgs, PqzPoolRequest, PqzPoolRequestOrigin, PqzPoolScanned, PqzPoolSpend}`,
// `scaas_ua::wallet::{Expect, PqzPoolPayee, Wallet}`, `serde_json::Value`.

const PAYER: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const PAYEE: &str =
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
const PAYER_UA: [u8; 32] = [0x51; 32];
const PAYEE_UA: [u8; 32] = [0x52; 32];
const VARIANT: &str = "k4-precompile-mds-all-A0C0L0U1";
const V: u64 = 10_000_000_000_007;

fn wallet(words: &str) -> Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    Wallet::from_mnemonic(words, "").unwrap()
}
fn elem(b: &[u8]) -> Elem {
    core::array::from_fn(|i| u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().unwrap()))
}

/// The payer, the payee and the replayed history.
struct World {
    _w: (Wallet, Wallet),
    payer: PqzPoolSpend,
    payee: PqzPoolSpend,
    hist: History,
}
fn world() -> World {
    let (a, b) = (wallet(PAYER), wallet(PAYEE));
    World {
        payer: a.pqz_pool_spend(PAYER_UA).unwrap(),
        payee: b.pqz_pool_spend(PAYEE_UA).unwrap(),
        _w: (a, b),
        hist: History::entries(VARIANT),
    }
}

/// A request the payee issued, read as the payer reads it.
struct Req(Value, PqzPoolRequest);
impl Req {
    fn terms(&self) -> PqzPoolPayee {
        let b = |k: &str| history_hex(&self.0[k]);
        PqzPoolPayee {
            recipient: b("recipient").try_into().unwrap(),
            kem_version: u64::from_be_bytes(b("kemVersion").try_into().unwrap()),
            kem_pk_hash: b("kemPkHash").try_into().unwrap(),
            k: u32::from_be_bytes(b("k").try_into().unwrap()),
            a_k: elem(&b("aK")),
        }
    }
}

#[allow(dead_code)]
impl World {
    fn t(&self) -> PqzPoolToken {
        self.hist.token
    }
    fn hash(&self, version: u64) -> [u8; 32] {
        self.payee.payment_kem_key(version).unwrap().kem_pk_hash()
    }
    fn request(&self, version: u64, k: u32) -> Req {
        let read = PqzPoolIssueRead {
            kem_pk_hash: self.hash(version),
            record: None,
            reads_agreed: true,
        };
        let f = self
            .payee
            .issue_request(&self.t(), version, k, &read, None)
            .unwrap();
        let r = PqzPoolRequest::read(&f, PqzPoolRequestOrigin::OffChain).unwrap();
        Req(f, r)
    }
    /// The payer's public deposit of `V` to the request `(version, k)`, landed on the history: its `(depositNo, leafIndex)`.
    fn pay(&mut self, version: u64, k: u32, creator: bool) -> (u64, u32) {
        let (no, i, _) = self.pay_salted(version, k, creator);
        (no, i)
    }
    /// [`World::pay`], with the salt of the deposit's record.
    fn pay_salted(&mut self, version: u64, k: u32, creator: bool) -> (u64, u32, [u8; 16]) {
        let q = self.request(version, k);
        let t = self.t();
        let domain = PqzPoolDomain {
            contract: t.token,
            chain_id: 22779,
            chain_uid: t.chain_uid,
        };
        let modes = PqzPoolModes {
            creator,
            named_asp: false,
            reads_agreed: true,
        };
        let a = PqzPoolPublicArgs {
            token: &t,
            domain: &domain,
            modes,
            denomination: V,
            payee: Some(&q.1),
            batch: "0",
            nonce: "1",
            valid_until_block: 900,
        };
        let e = Expect::PqzPoolPublicDeposit {
            token: t.token,
            chain_id: 22779,
            chain_uid: t.chain_uid,
            depositor: PAYER_UA,
            denomination: V,
            creator,
            payee: Some(q.terms()),
            batch: "0".into(),
            nonce: "1".into(),
            valid_until_block: 900,
        };
        let l = deposit_lines(modes, true, false, false, None, None, None);
        let d = self
            .payer
            .seal_and_sign_public_deposit(&a, &e, &l, None)
            .unwrap()
            .deposit;
        let x = |k: &str| history_hex(&d["delivery"][k]);
        let p = history_digest(&d["precommitment"]);
        let (no, i) = self.hist.public_deposit(
            p,
            V,
            creator,
            Some((x("kemCt"), x("sealedNote"), x("creatorMemo"))),
        );
        (no, i, history_hex(&d["salt"]).try_into().unwrap())
    }
    fn versions(&self) -> Vec<(u64, [u8; 32])> {
        vec![(1, self.hash(1)), (2, self.hash(2))]
    }
}

/// A scan of `h`'s read by `f(handle)`: every word of the history given.
#[allow(dead_code)]
fn scan_all(
    w: &World,
    hist: &History,
    kept: &[&str],
    f: impl Fn(&PqzPoolPages) -> scaas_ua::wallet::Result<PqzPoolScanned>,
) -> scaas_ua::wallet::Result<PqzPoolScanned> {
    let (l, d, v) = (hist.leaves(), hist.deposits(), w.versions());
    f(&hist.pages(&l, &d, &v, kept, false))
}
