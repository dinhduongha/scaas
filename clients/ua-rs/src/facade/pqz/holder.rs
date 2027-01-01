// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The holder's PQZ key of a token, one kind of key for the three classes of CTR-PQZ-0037 (PQP-0142): the registry key
//! (`PRECOMPILE`), the token's own key (`OFFCHAIN`, the opening off or on) and the key shared by a chain's shared-key tokens
//! (`OFFCHAIN`, always with the opening). An operation takes a [`PqzHolderKey`] and the token's own words, and asks
//! [`PqzHolderKey::serves`] before any secret is used; it branches on the class only where the relation differs. UNAUDITED.
use super::*;
use crate::pqz3k::{
    Accepted, AuditorKeys, Checked, Credit, Debit, EntryAuditor, LandingAuditor, LegKeys, Own,
    PqzKeyHandle, RollEntry, TaxCredit, VersionedKeys,
};
use crate::pqz3k::{DebitProof, Reads, Refused, WindowEntry, NOT_CHECKED};

/// The holder's PQZ key of one class (module doc). Its class, chain, token and version were fixed when the handle was made.
#[derive(Clone, Copy)]
pub enum PqzHolderKey<'a> {
    /// The registry's PQZ key: one key of the UA on every chain, at every `PRECOMPILE` token.
    Registry(&'a PqzKey),
    /// A token's own key, on a token without the opening.
    OwnKey(&'a PqzTokenKey),
    /// A key with the opening: a token's own, or the one shared on its chain.
    Opening(&'a PqzKeyHandle),
}

impl<'a> From<&'a PqzKey> for PqzHolderKey<'a> {
    fn from(k: &'a PqzKey) -> Self {
        Self::Registry(k)
    }
}
impl<'a> From<&'a PqzTokenKey> for PqzHolderKey<'a> {
    fn from(k: &'a PqzTokenKey) -> Self {
        Self::OwnKey(k)
    }
}
impl<'a> From<&'a PqzKeyHandle> for PqzHolderKey<'a> {
    fn from(k: &'a PqzKeyHandle) -> Self {
        Self::Opening(k)
    }
}

/// Its class alone.
impl core::fmt::Debug for PqzHolderKey<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Registry(_) => "Registry",
            Self::OwnKey(_) => "OwnKey",
            Self::Opening(_) => "Opening",
        })
    }
}

impl PqzHolderKey<'_> {
    /// `pk = A·s + e`, `PK` bytes of this build's set.
    pub fn pk(&self) -> Vec<u8> {
        match self {
            Self::Registry(k) => k.pk(),
            Self::OwnKey(k) => k.pk(),
            Self::Opening(k) => k.pk(),
        }
    }

    /// The key version; `None` for a registry key rebuilt from a k-of-n backup, whose record names it.
    pub fn version(&self) -> Option<u64> {
        match self {
            Self::Registry(k) => k.version(),
            Self::OwnKey(k) => k.version(),
            Self::Opening(k) => Some(k.version()),
        }
    }

    /// The key's store, as an identity.
    pub(crate) fn store_id(&self) -> crate::wallet::StoreId {
        match self {
            Self::Registry(k) => k.store_id(),
            Self::OwnKey(k) => k.store_id(),
            Self::Opening(k) => k.store_id(),
        }
    }

    /// Whether this is the key a token of `class` at `token` on `chain_uid` reads: the class, the scope and, of a scoped key, the
    /// chain (PQP-0142). `PqzKeyMismatch` for a difference; `UAPqzHolder` for a group's key on the shared scope, where the registry
    /// takes no group. The one comparison; no secret is used.
    pub fn serves(
        &self,
        class: TokenKeyClass,
        chain_uid: &[u8; 32],
        token: &[u8; 20],
    ) -> Result<()> {
        if let (Self::Opening(k), TokenKeyClass::OffchainShared) = (self, class) {
            if k.is_group() {
                return Err(crate::UAError::PqzHolder(MSIG).into());
            }
        }
        let same = match (self, class) {
            (Self::Registry(_), TokenKeyClass::Registry) => true,
            (Self::OwnKey(k), TokenKeyClass::OffchainToken { opening: false }) => {
                k.is_of(chain_uid, token)
            }
            (Self::Opening(k), TokenKeyClass::OffchainShared) => k.is_in(chain_uid, None),
            (Self::Opening(k), TokenKeyClass::OffchainToken { opening: true }) => {
                k.is_in(chain_uid, Some(token))
            }
            _ => false,
        };
        same.then_some(()).ok_or(Error::PqzKeyMismatch)
    }

    /// [`Self::serves`] of the token whose location, modes and value relation the words `f` name.
    pub(super) fn of_words(&self, f: &Fields<'_>) -> Result<TokenKeyClass> {
        let class = class_of(f)?;
        self.serves(class, &f.word("chainUid")?, &f.arr("token")?)?;
        relation(class, &f.word("psid")?)?;
        Ok(class)
    }
}

/// An `msig`'s kind.
const MSIG: u16 = 0x0120;

/// The names of a token's key modes beside `pqzVerifyMode`, absent: 0.
pub(super) const KEY_MODES: [&str; 2] = ["pqzOwnKey", "pqzOpening"];

/// The class of the token whose modes the words `f` name: `pqzVerifyMode`, `pqzOwnKey` and `pqzOpening` as its slot 0 has them.
/// `Argument` for a combination no token has (CTR-PQZ-0037).
pub(super) fn class_of(f: &Fields<'_>) -> Result<TokenKeyClass> {
    let [own_key, opening] = KEY_MODES.map(|k| match f.has(k).then(|| f.u64(k)).transpose()? {
        None | Some(0) => Ok(false),
        Some(1) => Ok(true),
        _ => Err(Error::Argument),
    });
    let modes = TokenModes {
        offchain: offchain(f)?,
        own_key: own_key?,
        opening: opening?,
    };
    modes.class()
}

/// The value relation of a token of `class`: the split relation exactly with the opening, else [`system`]'s, of the scoped class
/// PQZL's alone (`PqzSetMismatch`).
pub(super) fn relation(class: TokenKeyClass, id: &Word) -> Result<()> {
    let ok = match class {
        TokenKeyClass::Registry => return system(id).map(|_| ()),
        TokenKeyClass::OffchainToken { opening: false } => *id == PQZL_ID,
        _ => *id == PQZL_SPLIT_ID,
    };
    ok.then_some(()).ok_or(Error::PqzSetMismatch)
}

impl Refused {
    /// The refusal by the wallet's names, for a call that answers in them: one name for whatever a ciphertext is the cause of.
    pub(crate) fn error(self) -> Error {
        match self {
            Refused::Wallet(e) => e,
            Refused::KeyRevoked => Error::KeyRevoked,
            Refused::NotThisHandle => Error::PqzKeyMismatch,
            Refused::Input(NOT_CHECKED) => Error::InternalFault,
            _ => Error::Argument,
        }
    }
}

/// An opening token's account as its caller read it, for a debit under the key with the opening, by named words: `chainUid`, `token`,
/// `block`, `psid`, `pqzVerifyMode`, `pqzOwnKey`, `pqzOpening`, `ua`, `keyVersion`, `keyVersions` (the scope's), `sendCounter`,
/// `lastDebit`, `pLast` (the last debit's cut), `own` `{u, vFrom, ownTag, proof?: {op, stmt, proof}}` (exactly when `lastDebit` is
/// not 0; `proof` a group's, MOK-0017), `window` `[{index, slot, code?, auditor?: {epoch, current, entry?: {blob, ua}, version, ua,
/// pqzKey, openKem}, tax?: {record, other?: {version, pqzKey, openKem}}}]` (the entries from `pLast`; `code` a credit's blob; `tax` of a taxed
/// payment's credit: its blob's record, [`TaxedBlob::words`], and in the payment group the other party's keys), `finalized`,
/// `strictMajority`.
pub(crate) struct OpeningAccount {
    ua: Word,
    chain_uid: Word,
    pub(crate) token: [u8; 20],
    version: u64,
    pub(crate) send_counter: u64,
    pub(crate) p_last: u64,
    last_debit: u64,
    own: Option<OwnWords>,
    window: Vec<EntryWords>,
    reads: Reads,
}

struct OwnWords {
    pu: Vec<u8>,
    pvf: Vec<u8>,
    own_tag: Word,
    proof: Option<DebitProof>,
}

struct EntryWords {
    index: u64,
    slot: Word,
    code: Option<Vec<u8>>,
    auditor: Option<AuditorWords>,
    tax: Option<CreditTax>,
}

/// What a taxed payment's credit is checked with beside its blob.
struct CreditTax {
    record: TaxedBlob,
    other: Option<(u64, Vec<u8>, Vec<u8>)>,
}

impl CreditTax {
    fn of(v: &Value) -> Result<Self> {
        let f = object(v, &["record", "other"])?;
        let other = |v| -> Result<_> {
            let k = object(v, &["version", "pqzKey", "openKem"])?;
            Ok((k.u64("version")?, k.bytes("pqzKey")?, k.bytes("openKem")?))
        };
        Ok(Self {
            record: TaxedBlob::of_words(f.get("record")?)?,
            other: f.0.get("other").map(other).transpose()?,
        })
    }
}

struct AuditorWords {
    epoch: u64,
    current: Word,
    entry: Option<(Vec<u8>, Word)>,
    version: u64,
    ua: Word,
    pk: Vec<u8>,
    kem_pk: Vec<u8>,
}

const ACCOUNT: &[&str] = &[
    "chainUid",
    "token",
    "block",
    "psid",
    "pqzVerifyMode",
    "pqzOwnKey",
    "pqzOpening",
    "ua",
    "keyVersion",
    "keyVersions",
    "sendCounter",
    "lastDebit",
    "pLast",
    "own",
    "window",
    "finalized",
    "strictMajority",
];

/// `v`'s fields, all of `names`.
pub(super) fn object<'a>(v: &'a Value, names: &[&str]) -> Result<Fields<'a>> {
    Fields::new(v.as_object().ok_or(Error::Argument)?, names)
}

fn flag(f: &Fields<'_>, k: &str) -> Result<bool> {
    f.get(k)?.as_bool().ok_or(Error::Argument)
}

impl AuditorWords {
    fn of(v: &Value) -> Result<Self> {
        let names = [
            "epoch", "current", "entry", "version", "ua", "pqzKey", "openKem",
        ];
        let f = object(v, &names)?;
        let entry = |v| -> Result<_> {
            let e = object(v, &["blob", "ua"])?;
            Ok((e.bytes("blob")?, e.word("ua")?))
        };
        Ok(Self {
            epoch: f.u64("epoch")?,
            current: f.word("current")?,
            entry: f.0.get("entry").map(entry).transpose()?,
            version: f.u64("version")?,
            ua: f.word("ua")?,
            pk: f.bytes("pqzKey")?,
            kem_pk: f.bytes("openKem")?,
        })
    }

    fn keys(&self) -> EntryAuditor<'_> {
        EntryAuditor {
            epoch: self.epoch,
            current: self.current,
            entry: self.entry.as_ref().map(|(b, ua)| (&b[..], *ua)),
            version: self.version,
            keys: AuditorKeys {
                ua: self.ua,
                pk: &self.pk,
                kem_pk: &self.kem_pk,
            },
        }
    }
}

impl OpeningAccount {
    /// The words `v` for a debit that spends to another; no key used. `Argument` for a stale key version, which only refreshes (KV-8).
    pub(crate) fn of(v: &Value) -> Result<Self> {
        if stale(&object(v, ACCOUNT)?)? {
            return Err(Error::Argument);
        }
        Self::read(v)
    }

    /// The words `v` of any key version, for a read or a refresh; no key used.
    pub(crate) fn read(v: &Value) -> Result<Self> {
        let f = object(v, ACCOUNT)?;
        let own = |v| -> Result<_> {
            let o = object(v, &["u", "vFrom", "ownTag", "proof"])?;
            let proof = |v| -> Result<_> {
                let p = object(v, &["op", "stmt", "proof"])?;
                Ok(DebitProof {
                    op: p.u64("op")?.try_into().map_err(|_| Error::Argument)?,
                    stmt: p.bytes("stmt")?,
                    proof: p.bytes("proof")?,
                })
            };
            Ok(OwnWords {
                pu: o.bytes("u")?,
                pvf: o.bytes("vFrom")?,
                own_tag: o.word("ownTag")?,
                proof: o.0.get("proof").map(proof).transpose()?,
            })
        };
        let entry = |v| -> Result<_> {
            let e = object(v, &["index", "slot", "code", "auditor", "tax"])?;
            Ok(EntryWords {
                index: e.u64("index")?,
                slot: e.word("slot")?,
                code: e.has("code").then(|| e.bytes("code")).transpose()?,
                auditor: e.0.get("auditor").map(AuditorWords::of).transpose()?,
                tax: e.0.get("tax").map(CreditTax::of).transpose()?,
            })
        };
        let version = f.u64("keyVersion")?;
        let window = f.list("window")?;
        if window.len() > K_MAX {
            return Err(Error::Argument);
        }
        Ok(Self {
            ua: f.word("ua")?,
            chain_uid: f.word("chainUid")?,
            token: f.arr("token")?,
            version,
            send_counter: f.u64("sendCounter")?,
            p_last: f.u64("pLast")?,
            last_debit: f.u64("lastDebit")?,
            own: f.0.get("own").map(own).transpose()?,
            window: window.iter().map(entry).collect::<Result<_>>()?,
            reads: Reads {
                block: f.u64("block")?,
                finalized: flag(&f, "finalized")?,
                strict_majority: flag(&f, "strictMajority")?,
            },
        })
    }

    /// `f` over the debit of this account, each credit of its window put through the holder check of `k` first (CLI-SGN-0051): one
    /// that fails and is not marked is `Window`, whatever it held; with `cut` the window ends before the first such one, and the cut
    /// `p` shows it (K3-0007).
    pub(crate) fn debit<R, E: From<Refused>>(
        &self,
        k: &PqzKeyHandle,
        shield_in: u64,
        cut: bool,
        f: impl FnOnce(&Debit) -> core::result::Result<R, E>,
    ) -> core::result::Result<R, E> {
        if !k.is_of(&self.ua, &self.chain_uid, &self.token, self.version) {
            return Err(Refused::NotThisHandle.into());
        }
        let mut accepted: Vec<Option<Accepted>> = Vec::with_capacity(self.window.len());
        for e in &self.window {
            match self.outcome(k, e)? {
                None => accepted.push(None),
                Some(Checked::Accepted(a, _)) => accepted.push(Some(a)),
                Some(Checked::Skip(_)) if cut => break,
                Some(Checked::Skip(_)) => return Err(Refused::Window.into()),
            }
        }
        let window: Vec<WindowEntry> = self
            .window
            .iter()
            .zip(&accepted)
            .map(|(e, a)| WindowEntry {
                token: self.token,
                index: e.index,
                slot: e.slot,
                code: e.code.as_deref(),
                accepted: a.as_ref(),
            })
            .collect();
        let part = self.own.as_ref().map(|o| Own {
            pu: &o.pu,
            pvf: &o.pvf,
            own_tag: o.own_tag,
            by_proof: None,
        });
        let by_proof = match (&part, self.own.as_ref().and_then(|o| o.proof.as_ref())) {
            (Some(o), Some(p)) => Some(k.own_by_proof(&self.token, self.last_debit, o, p)?),
            _ => None,
        };
        f(&Debit {
            token: self.token,
            last_debit: self.last_debit,
            own: part.map(|o| Own {
                by_proof: by_proof.as_ref(),
                ..o
            }),
            window: &window,
            shield_in,
        })
    }

    /// `f` over every entry of the window with its outcome, and how they were read: for a signed roll-over.
    pub(crate) fn outcomes<R>(
        &self,
        k: &PqzKeyHandle,
        f: impl FnOnce(&[RollEntry], Reads) -> core::result::Result<R, Refused>,
    ) -> core::result::Result<R, Refused> {
        if !k.is_of(&self.ua, &self.chain_uid, &self.token, self.version) {
            return Err(Refused::NotThisHandle);
        }
        let outcomes: Vec<Option<Checked>> = self
            .window
            .iter()
            .map(|e| self.outcome(k, e))
            .collect::<core::result::Result<_, _>>()?;
        let entries: Vec<RollEntry> = self
            .window
            .iter()
            .zip(&outcomes)
            .map(|(e, o)| RollEntry {
                index: e.index,
                slot: e.slot,
                code: e.code.as_deref(),
                outcome: o.as_ref(),
            })
            .collect();
        f(&entries, self.reads)
    }

    /// The holder check of the window's entry `e`; `None` for one that takes none.
    fn outcome(
        &self,
        k: &PqzKeyHandle,
        e: &EntryWords,
    ) -> core::result::Result<Option<Checked>, Refused> {
        if crate::pqz3k::slot_marked(&e.slot) || crate::pqz3k::slot_trivial(&e.slot) {
            return Ok(None);
        }
        let auditor = e.auditor.as_ref().map(AuditorWords::keys);
        let landing = auditor.map(|a| LandingAuditor {
            version: a.version,
            keys: a.keys,
        });
        if let Some(t) = &e.tax {
            let other = t.other.as_ref();
            let c = TaxCredit {
                token: self.token,
                index: e.index,
                slot: e.slot,
                code: e.code.as_deref().ok_or(Refused::Window)?,
                record: &t.record,
                other: other.map(|(version, pk, kem_pk)| VersionedKeys {
                    version: *version,
                    keys: LegKeys { pk, kem_pk },
                }),
                auditor: landing,
                reads: self.reads,
            };
            return Ok(Some(k.check_tax(&c)?.outcome));
        }
        let c = Credit {
            token: self.token,
            index: e.index,
            slot: e.slot,
            code: e.code.as_deref().ok_or(Refused::Window)?,
            // a group's comes from its own reads alone (MOK-0006)
            auditor: landing.filter(|_| !k.is_group()),
            reads: self.reads,
        };
        Ok(Some(if k.is_group() {
            k.check_entry(&c, auditor.as_ref())?
        } else {
            k.check(&c)?
        }))
    }
}
