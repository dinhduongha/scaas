// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What the account of a holder takes on a token with the opening beside the fixed set of [`super::pqz`] (CTR-PQZ-0037, CTR-PQZ-0040;
//! K3-0007): the last debit's record and blob, and every credit since it with the public words its check needs, the blob, its
//! auditor's key and, of a taxed payment, its record and the other party's key. `scaas-ua` checks each credit before it sums one;
//! nothing here opens anything. Every word is of the one block and by the one rule the fixed set is read by. UNAUDITED.
use super::pqz::{field, low_addr, ns, open_kem_slot, u64_at};
use super::pqz_tax_sent::Place;
use super::words::{be, map_slot, W};
use crate::line::malformed;
use crate::op::hex;
use scaas_rpc::pool::ReadError;
use scaas_ua::facade::pqz::{FeeBlob, MainBlob, TaxedBlob};
use scaas_ua::facade::pqz_pack::{PKP, VP};
use scaas_ua::facade::pqz_path::tail;
use serde_json::{json, Value};

/// The most credits of one account a read takes.
// ponytail: past it the account's balance and its debit end at the last one read; a debit or a refresh moves the start, so page the
// reads when a holder lets this many arrive between two debits
const WINDOW_MAX: u64 = 256;
/// `entryAuditorUA`'s place in the token's namespace (held to `layout/namespaces.json` below).
const ENTRY_AUDITOR_UA: u64 = 34;

/// A registered key: its record's word, the code at its pointer, its opening KEM key on a token with the opening.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Registered {
    pub record: W,
    pub code: Vec<u8>,
    pub open_kem: Vec<u8>,
}

// CLI-SDK-0002: which blobs and keys an account's credits lead to shows in no log line
crate::text::name_only!(Entry, Opening);

impl Registered {
    pub(super) fn pk(&self) -> &[u8] {
        self.code.get(1..).unwrap_or_default()
    }

    fn words(&self, version: u64) -> Value {
        json!({"version": version, "pqzKey": hex(self.pk()), "openKem": hex(&self.open_kem)})
    }
}

/// The auditor of a credit: its landing's epoch, who it is and its key at the version the blob names.
#[derive(Clone, Debug, PartialEq)]
struct Auditor {
    epoch: u64,
    ua: W,
    version: u64,
    key: Registered,
}

/// A pending entry with what its check needs.
#[derive(Clone, PartialEq)]
pub(super) struct Entry {
    index: u64,
    slot: W,
    /// empty: a shield's
    code: Vec<u8>,
    auditor: Option<Auditor>,
    /// of a taxed payment, with the other party's key in the payment group at the version the blob names
    tax: Option<(TaxedBlob, Option<(u64, Registered)>)>,
}

/// The account's words of an opening token beside the fixed set.
#[derive(Clone, PartialEq)]
pub(super) struct Opening {
    /// the cut of the last debit, 0 without one
    p_last: u64,
    /// the code of the last debit's blob
    own: Option<Vec<u8>>,
    window: Vec<Entry>,
    /// the opening KEM keys of the holder and of the second set, in their order
    pub kems: Vec<Vec<u8>>,
}

impl Place<'_> {
    /// The opening KEM key `ua` registered at `version`, in the registry's stored form; empty: none.
    pub(super) async fn open_kem(
        &self,
        home: alloy::primitives::Address,
        ua: &W,
        version: u64,
    ) -> Result<Vec<u8>, ReadError> {
        let slot = open_kem_slot(&self.slot0, &self.token, ua, version);
        let at = super::words::word(self.pool, self.at, home, &slot).await?;
        let code = match low_addr(&at, 0) {
            a if a == [0; 20] => vec![],
            a => self.code(a).await?,
        };
        Ok(code.get(1..).unwrap_or_default().to_vec())
    }

    /// The account of `ua` with the words `account`, its credits from its last debit's cut (`rolling`: from its own `rolled`) up to
    /// `end`, on the chain `(chain_id, chain_uid)`.
    pub(super) async fn opening(
        &self,
        (chain_id, chain_uid): (u64, &W),
        ua: &W,
        (account, pending): (&[W], &W),
        (rolling, end): (bool, u64),
    ) -> Result<Opening, ReadError> {
        let w = |i: usize| account.get(i).copied().unwrap_or_default();
        let last = field(&w(2), "acct[U][7].lastDebit");
        let (mut p_last, mut own) = (0, None);
        if let Some(k) = last.checked_sub(1) {
            let of = map_slot(&be(k), &map_slot(ua, &ns("debitRec[U][7].w0")));
            // `prevBlob(160) ‖ p(64) ‖ Δp(16) ‖ proofStore(8) ‖ flags(8)`
            p_last = u64_at(&self.word(&of).await?, 4);
            // a roll-over changes neither the pointer nor its offsets
            own = Some(self.code(low_addr(&w(1), 0)).await?);
        }
        let from = match rolling {
            true => field(&w(0), "acct[U][7].rolled"),
            false => p_last,
        };
        let mut window = vec![];
        for index in from..end.min(from.saturating_add(WINDOW_MAX)) {
            let slot = self.word(&map_slot(&be(index), pending)).await?;
            window.push(match slot[22..24] == [0, 0] {
                true => Entry {
                    index,
                    slot,
                    code: vec![],
                    auditor: None,
                    tax: None,
                },
                false => {
                    let code = self.code(low_addr(&slot, 12)).await?;
                    self.credit((chain_id, chain_uid), ua, (index, slot), code)
                        .await?
                }
            });
        }
        Ok(Opening {
            p_last,
            own,
            window,
            kems: vec![],
        })
    }

    /// The credit of `ua` at `index`, whose word is `slot`, of the blob whose code is `code`.
    pub(super) async fn credit(
        &self,
        (chain_id, chain_uid): (u64, &W),
        ua: &W,
        (index, slot): (u64, W),
        code: Vec<u8>,
    ) -> Result<Entry, ReadError> {
        let bad = |what| malformed(self.at, what);
        let blob = low_addr(&slot, 12);
        let t = tail(code.get(1..).unwrap_or_default());
        let t = t.map_err(|_| bad("a credit whose blob has no tail"))?;
        let record = self.record_line(blob).await?.map(|(r, _)| r);
        // the parties beside the holder: the auditor's version, the other leg of a payment group
        let (audited, other) = match &record {
            None => (t.kv.len() == 2, None),
            Some(r) if r.part == 2 => {
                FeeBlob::parse(&code, r).map_err(|_| bad("not the fee blob its record says"))?;
                (r.auditor_on, None)
            }
            Some(r) => {
                let b = MainBlob::parse(&code, r);
                let b = b.map_err(|_| bad("not the blob its record says"))?;
                let i = usize::from(b.payee == *ua);
                let of = [b.payee, b.tax_account].get(i).copied().unwrap_or_default();
                let kv = b.tail.kv.get(i).copied().unwrap_or_default();
                (r.auditor_on, Some((kv, self.registered(&of, kv).await?)))
            }
        };
        let auditor = match t.kv.last().filter(|_| audited) {
            None => None,
            Some(version) => {
                let (epoch, of) = match &record {
                    Some(r) => (r.auditor_epoch.into(), r.auditor_ua),
                    None => {
                        let origin = t.origin.ok_or_else(|| bad("a credit of no origin"))?;
                        let token = self.token.into_array();
                        self.auditor_of(&origin.entry_ref(chain_id, chain_uid, &token))
                            .await?
                    }
                };
                Some(Auditor {
                    epoch,
                    ua: of,
                    version: *version,
                    key: self.registered(&of, *version).await?,
                })
            }
        };
        Ok(Entry {
            index,
            slot,
            code,
            auditor,
            tax: record.map(|r| (r, other)),
        })
    }

    /// The epoch and the auditor the entry `key` was recorded to (`PqzCore.auditorUAOf`): one of its own, else its epoch's.
    async fn auditor_of(&self, key: &W) -> Result<(u64, W), ReadError> {
        let own = super::words::add(&super::pqz::root(), ENTRY_AUDITOR_UA);
        let own = self.word(&map_slot(key, &own)).await?;
        if own != [0; 32] {
            return Ok((0, own));
        }
        let meta = self
            .word(&map_slot(key, &ns("entryAuditorMeta[V].epoch")))
            .await?;
        let epoch = field(&meta, "entryAuditorMeta[V].epoch");
        let slot = match epoch == field(&self.slot0, "auditorEpoch") {
            true => ns("auditorUA"),
            false => map_slot(&be(epoch), &ns("auditorUAs[E]")),
        };
        Ok((epoch, self.word(&slot).await?))
    }
}

impl Opening {
    /// The credits it holds.
    pub(super) fn len(&self) -> u64 {
        self.window.len() as u64
    }

    /// Sets the account's own words in `v`, the account as `scaas-ua` takes it. `account`: the account's words. `None`: a last debit's
    /// blob without the own part it must hold.
    pub(super) fn words(&self, v: &mut Value, account: &[W], agreed: bool) -> Option<()> {
        let w = |i: usize| account.get(i).copied().unwrap_or_default();
        let window: Vec<Value> = self.window.iter().map(Entry::words).collect();
        let o = v.as_object_mut()?;
        for (k, x) in [
            ("lastDebit", json!(field(&w(2), "acct[U][7].lastDebit"))),
            ("pLast", json!(self.p_last)),
            ("window", json!(window)),
            ("finalized", json!(true)),
            ("strictMajority", json!(agreed)),
        ] {
            o.insert(k.into(), x);
        }
        if let Some(code) = &self.own {
            let data = code.get(1..)?;
            let at = |k: &str| usize::try_from(field(&w(1), k)).ok();
            let part = |from: usize, n: usize| data.get(from..from.checked_add(n)?).map(hex);
            let own = json!({"u": part(at("acct[U][7].accU")?, PKP)?, "vFrom": part(at("acct[U][7].accV")?, VP)?,
                "ownTag": hex(&tail(data).ok()?.own_tag)});
            o.insert("own".into(), own);
        }
        Some(())
    }
}

impl Entry {
    /// An account that holds this one entry, beside the words that place it.
    pub(super) fn alone(&self) -> [(&'static str, Value); 5] {
        [
            ("lastDebit", json!(0)),
            ("pLast", json!(self.index)),
            ("window", json!([self.words()])),
            ("finalized", json!(true)),
            ("strictMajority", json!(false)),
        ]
    }

    fn words(&self) -> Value {
        let mut v = json!({"index": self.index, "slot": hex(&self.slot)});
        let more = [
            (
                "code",
                (!self.code.is_empty()).then(|| json!(hex(&self.code))),
            ),
            ("auditor", self.auditor.as_ref().map(Auditor::words)),
            (
                "tax",
                self.tax.as_ref().map(|(r, other)| {
                    let mut t = json!({"record": r.words()});
                    if let (Some(o), Some((version, k))) = (t.as_object_mut(), other) {
                        o.insert("other".into(), k.words(*version));
                    }
                    t
                }),
            ),
        ];
        if let Some(o) = v.as_object_mut() {
            o.extend(
                more.into_iter()
                    .filter_map(|(k, x)| Some((k.to_owned(), x?))),
            );
        }
        v
    }
}

impl Auditor {
    fn words(&self) -> Value {
        json!({"epoch": self.epoch, "current": hex(&self.ua), "version": self.version, "ua": hex(&self.ua),
            "pqzKey": hex(self.key.pk()), "openKem": hex(&self.key.open_kem)})
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    /// `entryAuditorUA` is where the contracts' layout pin has it.
    #[test]
    fn entry_auditor_ua_is_the_pinned_slot() {
        let pin = include_str!("../../../../smartcontracts/evm/test/v2/layout/namespaces.json");
        let pin: serde_json::Value = serde_json::from_str(pin).unwrap();
        let labels = pin["pqz"]["labels"].as_array().unwrap();
        let i = labels
            .iter()
            .position(|l| l == "entryAuditorUA[V]")
            .unwrap();
        assert_eq!(pin["pqz"]["slots"][i], super::ENTRY_AUDITOR_UA);
    }
}
