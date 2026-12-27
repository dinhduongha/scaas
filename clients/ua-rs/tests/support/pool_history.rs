// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ pool's reading support (pqz-pool L3 Part D; `include!`d by the reading calls' tests): a token's scripted history of
// `smartcontracts/vectors/pqz-pool/<set>/entries.json` replayed into the words its pages give (`poolLeaves`, `poolDeposits`,
// `poolNextIndex`, `poolDepositCount()`, `poolDeliveries`, `poolDeliveryCount()`), then extended by the entries a test lands
// on it (a public deposit whose delivery the product's payer sealed, a change delivered at the next leaf), and cut back
// (the last insert or the last deposit gone, as after a reorganisation). The leaf and commitment words are computed here
// from PQP-0011's table, as the contract computes them, never by the code under test. UNAUDITED.
//
// Needs in scope: `scaas_ua::facade::pqz_pool::{Elem, PqzPoolToken, PqzPoolDepositWords, PqzPoolDeliveryWords, PqzPoolPages}`,
// `pqz_ffi::pool::hash as ph`, `serde_json::Value`.

/// A deposit still in the sink, as a hidden deposit's delivery record names it for ever. Its deposit record holds `leafIndex` 0
/// and `status` 1 (`PqzPoolDepositLib._record` writes no leaf index).
pub const HISTORY_PENDING: u32 = u32::MAX;

pub fn history_hex(v: &serde_json::Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
/// A `{w0, w1}` digest of a row.
pub fn history_digest(v: &serde_json::Value) -> Elem {
    let b = [history_hex(&v["w0"]), history_hex(&v["w1"])].concat();
    core::array::from_fn(|i| u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().unwrap()))
}

/// PQP-0011's calls of one hash instance, written here from its table.
#[derive(Clone, Copy)]
pub struct PoolHash(PqzPoolToken);
#[allow(dead_code)]
impl PoolHash {
    pub fn q(&self) -> u64 {
        ph::constants(self.0.set, self.0.matrix).q
    }
    pub fn pi(&self) -> [u64; 6] {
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
            for w in scaas_ua::keccak256(&d).as_chunks::<8>().0 {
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
    pub fn dom(&self, add: &[u64]) -> [u64; 6] {
        let mut d = self.pi();
        for (w, a) in d.iter_mut().zip(add) {
            *w = (*w + a % self.q()) % self.q();
        }
        d
    }
    pub fn sponge(&self, tag: u64, add: &[u64], m: &[u64]) -> Elem {
        let mut o = [0; 8];
        ph::sponge(self.0.set, self.0.matrix, tag, &self.dom(add), m, &mut o).unwrap();
        o
    }
    pub fn two(&self, tag: u64, add: &[u64], x: &Elem, y: &Elem) -> Elem {
        let mut o = [0; 8];
        ph::tcompress(self.0.set, self.0.matrix, tag, &self.dom(add), x, y, &mut o).unwrap();
        o
    }
    pub fn label(&self, no: u32) -> Elem {
        self.sponge(6, &[], &[no.into()])
    }
    /// `p = C_7(a, ρ)`.
    pub fn pre(&self, a: &Elem, rho: &Elem) -> Elem {
        self.two(7, &[], a, rho)
    }
    /// Step 1's `c = C_11(p, (β, 0^7))`.
    pub fn commit(&self, p: &Elem, beta: bool) -> Elem {
        self.two(11, &[], p, &[beta.into(), 0, 0, 0, 0, 0, 0, 0])
    }
    pub fn leaf(&self, v: u64, beta: bool, no: u32, p: &Elem) -> Elem {
        let head = [v & 0xFFFF_FFFF, v >> 32, beta.into()];
        self.sponge(1, &[], &[&head[..], &self.label(no), p].concat())
    }
}

/// One read of a pool's pages, as a history leaves them.
#[derive(Clone)]
pub struct History {
    pub token: PqzPoolToken,
    pub leaves: std::collections::BTreeMap<u32, Elem>,
    pub deposits: std::collections::BTreeMap<u64, PqzPoolDepositWords>,
    pub next_index: u64,
    pub deposit_count: u64,
    pub deliveries: Vec<PqzPoolDeliveryWords>,
}

#[allow(dead_code)]
impl History {
    /// An empty pool of `token`.
    pub fn empty(token: PqzPoolToken) -> History {
        History {
            token,
            leaves: Default::default(),
            deposits: Default::default(),
            next_index: 0,
            deposit_count: 0,
            deliveries: vec![],
        }
    }

    /// The scripted history of `entries.json`'s token `variant` at the build's set, its rows replayed in their `order`: a hidden
    /// deposit's step 1 (a pending record), its step 2 (the leaf, the record's leaf index), a public deposit, a withdraw's change.
    /// A row the token's form refuses lands nothing. Its token is the row's (`chainUid`, `address`, the variant's matrix).
    pub fn entries(variant: &str) -> History {
        use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
        use pqz_ffi::stmt::pool::{PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2};
        let set = PoolSet::from_name(pqz_ffi::stmt::SET).unwrap();
        let p = format!(
            "{}/../../smartcontracts/vectors/pqz-pool/{}/entries.json",
            env!("CARGO_MANIFEST_DIR"),
            set.name()
        );
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        let tok = doc["tokens"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["variant"] == variant)
            .unwrap();
        let matrix = if variant.contains("-p2-") {
            PoolMatrix::P2
        } else {
            PoolMatrix::Mds
        };
        let rows = tok["rows"].as_array().unwrap();
        let chain_uid = rows
            .iter()
            .find_map(|r| r["args"].get("chainUid"))
            .map(|v| history_hex(v).try_into().unwrap())
            .unwrap();
        let mut h = History::empty(PqzPoolToken {
            chain_uid,
            token: history_hex(&tok["address"]).try_into().unwrap(),
            set,
            matrix,
            pool_psid: match matrix {
                PoolMatrix::Mds => PQZH_POOL_ID_MDS,
                PoolMatrix::P2 => PQZH_POOL_ID_P2,
            },
        });
        for k in tok["order"].as_array().unwrap() {
            let r = rows.iter().find(|r| &r["k"] == k).unwrap();
            if r.get("refusal").is_some() {
                continue;
            }
            let a = &r["args"];
            match r["entry"].as_str().unwrap() {
                "mtxPoolDepositHidden" => {
                    assert_eq!(r["depositNo"].as_u64().unwrap(), h.deposit_count);
                    h.deposit(history_digest(&a["commitment"]), HISTORY_PENDING, 1);
                }
                "mtxPoolDepositComplete" => {
                    let i = h.push_leaf(history_digest(&a["leaf"]));
                    assert_eq!(u64::from(i), r["leafIndex"].as_u64().unwrap());
                    h.land(a["depositNo"].as_u64().unwrap(), i);
                }
                "mtxPoolDepositPublic" => {
                    let i = h.push_leaf(history_digest(&r["leaf"]));
                    assert_eq!(u64::from(i), r["leafIndex"].as_u64().unwrap());
                    h.deposit(history_digest(&a["precommitment"]), i, 2);
                }
                "mtxPoolWithdraw" | "mtxPoolWithdrawHidden" => {
                    let i = h.push_leaf(history_digest(&a["changeLeaf"]));
                    assert_eq!(u64::from(i), r["changeIndex"].as_u64().unwrap());
                }
                _ => {}
            }
        }
        h
    }

    pub fn hash(&self) -> PoolHash {
        PoolHash(self.token)
    }

    pub fn push_leaf(&mut self, leaf: Elem) -> u32 {
        let i = u32::try_from(self.next_index).unwrap();
        self.leaves.insert(i, leaf);
        self.next_index += 1;
        i
    }

    /// A deposit's record as the contract stores it, at the leaf `at` or in the sink ([`HISTORY_PENDING`]). Its number.
    pub fn deposit(&mut self, commitment: Elem, at: u32, source: u8) -> u64 {
        let n = self.deposit_count;
        let pending = at == HISTORY_PENDING;
        self.deposits.insert(
            n,
            PqzPoolDepositWords {
                commitment,
                leaf_index: if pending { 0 } else { at },
                source,
                status: if pending { 1 } else { 2 },
            },
        );
        self.deposit_count += 1;
        n
    }

    /// Step 2 of the deposit `no` landed at the leaf `i`.
    pub fn land(&mut self, no: u64, i: u32) {
        let d = self.deposits.get_mut(&no).unwrap();
        (d.leaf_index, d.status) = (i, 2);
    }

    pub fn deliver(
        &mut self,
        leaf_index: u32,
        deposit_no: u64,
        kem_ct: Vec<u8>,
        sealed_note: Vec<u8>,
        memo: Vec<u8>,
    ) {
        self.deliveries.push(PqzPoolDeliveryWords {
            leaf_index,
            deposit_no,
            kem_scheme: 1,
            kem_ct,
            sealed_note,
            creator_memo: memo,
        });
    }

    /// A public deposit of `v` (`β`) under the precommitment `p` lands: its record, its leaf, and its delivery's record when the
    /// payer sealed one (`kemCt`, `sealedNote`, `creatorMemo`). Its `(depositNo, leafIndex)`.
    pub fn public_deposit(
        &mut self,
        p: Elem,
        v: u64,
        beta: bool,
        delivery: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    ) -> (u64, u32) {
        let no = self.deposit_count;
        let leaf = self.hash().leaf(v, beta, u32::try_from(no).unwrap(), &p);
        let i = self.push_leaf(leaf);
        self.deposit(p, i, 2);
        if let Some((ct, sealed, memo)) = delivery {
            self.deliver(i, no, ct, sealed, memo);
        }
        (no, i)
    }

    /// A change `leaf` lands at the next leaf with its delivery's record (`depositNo` 2^64 − 1). Its leaf index.
    pub fn change(&mut self, leaf: Elem, delivery: (Vec<u8>, Vec<u8>, Vec<u8>)) -> u32 {
        let i = self.push_leaf(leaf);
        self.deliver(i, u64::MAX, delivery.0, delivery.1, delivery.2);
        i
    }

    /// The same history without its last insert: the leaf count one less, that leaf's word and record gone.
    pub fn without_last_insert(&self) -> History {
        let mut h = self.clone();
        h.next_index -= 1;
        let i = u32::try_from(h.next_index).unwrap();
        h.leaves.remove(&i);
        h.deliveries.retain(|d| d.leaf_index != i);
        h
    }

    /// The same history without its last deposit: the deposit count one less, its record and its delivery's gone.
    pub fn without_last_deposit(&self) -> History {
        let mut h = self.clone();
        h.deposit_count -= 1;
        let n = h.deposit_count;
        h.deposits.remove(&n);
        h.deliveries.retain(|d| d.deposit_no != n);
        h
    }

    pub fn leaves(&self) -> Vec<(u32, Elem)> {
        self.leaves.iter().map(|(i, e)| (*i, *e)).collect()
    }
    pub fn deposits(&self) -> Vec<(u64, PqzPoolDepositWords)> {
        self.deposits.iter().map(|(n, d)| (*n, *d)).collect()
    }

    /// The pages of this read: every delivery record from ordinal 0, the counts, the words in `leaves` and `deposits` (the
    /// caller's selection), the versions and the entries handed.
    #[allow(clippy::too_many_arguments)]
    pub fn pages<'a>(
        &'a self,
        leaves: &'a [(u32, Elem)],
        deposits: &'a [(u64, PqzPoolDepositWords)],
        versions: &'a [(u64, [u8; 32])],
        kept: &'a [&'a str],
        creator: bool,
    ) -> PqzPoolPages<'a> {
        PqzPoolPages {
            token: &self.token,
            creator,
            opening: false,
            reads_agreed: true,
            next_index: Some(self.next_index),
            deposit_count: Some(self.deposit_count),
            delivery_count: self.deliveries.len() as u64,
            first_delivery: 0,
            deliveries: &self.deliveries,
            leaves,
            deposits,
            sinks: &[],
            versions,
            kept,
        }
    }
}
