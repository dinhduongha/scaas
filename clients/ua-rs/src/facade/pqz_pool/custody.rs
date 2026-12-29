// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The custody attestation of a group deposit, payment KEM version or published request (pqz-pool L3 Task 9; ua-rs spec
//! PQP-0090, PQP-0112 "The custody attestation takes the record, never a digest" and "Role 1 binds the payee"; controller
//! calls 53, 83 and 298 of the overview; rows `smartcontracts/vectors/pqz-pool/<set>/typed-signer.json` `custody`).
//!
//! An `msig`'s building member holds the only seed that opens and spends what it built, so its cosigners approve only over
//! its `PqzPoolCustody{msig, member, role, recordDigest}`, signed as itself in the registry's portable domain: a native
//! member the typed digest, a UA member `uaMessage(kind, PURPOSE_PQZ_POOL, digest)`. The statement, the check and roles 2
//! and 3 are `wallet::custody_rule`'s, one rule for both pool families (controller call 6); role 1's record is written here.
//!
//! **Attesting** ([`PqzPoolSpend::custody_attest`]) takes the record, never a digest, and signs only one this handle's seed
//! made (`Argument`, nothing signed): role 1, a deposit whose commitment is this seed's for the record's salt (`p` of the
//! public deposit, `c` of step 1, folded into the `PqzAuth`'s `memoHash`); role 2, the `UAPaymentKemRecord` of this seed's
//! family-2 key of `(msig, version)`; role 3, a published request that passes the same-seed check. Role 1's `recordDigest`
//! is the hash of `PqzPoolCustodyDeposit`: the deposit's signed digest and the five terms of the request paid.
//!
//! **The cosigner's check** ([`custody_check`]) takes the same record from the transaction it is asked to approve and, for a
//! deposit, the payee it is about to show, and rebuilds the digest. [`PqzPoolCustodyVerdict::Verified`] holds a
//! [`PqzPoolCustodyVerified`], which no caller can make: the attesting member, and what it attested (a deposit's signed
//! digest and the payee bound). `NotVerified` holds nothing: for role 3, no role-2 attestation kept for the version, or
//! one that is not of the record the registry holds.
//!
//! **Limit** (PQP-0112): the payee is the building member's statement. No cosigner can open the commitment or the delivery,
//! so a member that attests one payee and builds for another is not caught here; its attestation names it. Keeping the
//! role-2 attestations is the SDK's sealed store (PQP-0117). PQZ ≠ Zether. UNAUDITED.
use super::derive::{q_of, step1_commitment};
use super::keys::PqzPoolSpend;
use super::request::{agreed, instance, Issuing, PqzPoolPayout, PqzPoolPublishRead, PqzPoolToken};
use super::slot::PqzPoolUse;
use super::tree::pool_dom;
use super::typed::{delivery_form, payee_terms, word, PqzPoolDomain};
use super::wire::PqzPoolRequest;
use super::Elem;
use crate::ua_portable::{MsigAt, PaymentRequestRecord};
use crate::wallet::custody_rule::{
    attest, attesting, check, kem_record, landed_kem_record, request_record, Asked, Cosigned,
    CustodyAttestation, CustodyAttested, CustodyMember, CustodyShown, CustodyVerdict, KeptVersion,
    Role,
};
use crate::wallet::entries::abi_encode;
use crate::wallet::{
    encode_atom, pool_custody, pool_custody_deposit, pool_digest, pqz_auth_typed_data, to_hex,
    Error, PaymentKemRecord, PoolFamily, PqzPoolPayee, Result, Signer, TypedData,
};
use serde_json::{json, Value};
use zeroize::Zeroizing;

type Word = [u8; 32];

/// The PQZ pool's payment KEM family (PQP-0080).
const FAMILY: u8 = 2;

/// A deposit as its depositor signs it, by its named fields.
pub enum PqzPoolDepositRecord<'a> {
    /// Step 1 of a hidden deposit (PQP-0020): op 1's `PqzAuth` to the pool's sink, and what its `memoHash` folds: the word
    /// op 1 would carry, the commitment `c` and the delivery.
    Hidden {
        auth: &'a Value,
        op_memo_hash: &'a Word,
        commitment: &'a Elem,
        delivery: &'a Value,
    },
    /// The `PqzPoolPublicDeposit` (PQP-0024).
    Public { deposit: &'a Value },
}

/// The record a member attests.
pub enum PqzPoolCustodyRecord<'a> {
    /// Role 1: a deposit into the pool of `token`, the request it pays (`None`: a self-deposit), and whether the token's
    /// ragequit mode is `CREATOR` (a note for another owner then carries `passed` 1).
    Deposit {
        token: &'a PqzPoolToken,
        domain: &'a PqzPoolDomain,
        deposit: PqzPoolDepositRecord<'a>,
        payee: Option<&'a PqzPoolRequest>,
        creator: bool,
    },
    /// Role 2: the `UAPaymentKemRecord` of a family-2 version.
    KemRecord(&'a PaymentKemRecord),
    /// Role 3: a published request, beside the registry's reads its own signature takes.
    Request {
        token: &'a PqzPoolToken,
        record: &'a PaymentRequestRecord,
        read: &'a PqzPoolPublishRead,
    },
}

/// What the attesting member was shown besides the record's decoded fields (PQP-0114's custody row): the `msig`, the
/// member, the role and, for role 1, the payee bound (`None`: "self"; for roles 2 and 3 there is none).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PqzPoolCustodyShown {
    pub msig: [u8; 32],
    pub member: [u8; 32],
    pub role: u8,
    pub payee: Option<PqzPoolPayee>,
}

/// Prints its name alone: a log line must not link a deposit to its payee (row 16's class, review OE-2).
impl core::fmt::Debug for PqzPoolCustodyShown {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqzPoolCustodyShown")
            .finish_non_exhaustive()
    }
}

/// What a cosigner is asked to approve: the record, from the transaction itself.
pub enum PqzPoolCustodyAsked<'a> {
    /// Role 1: the deposit and the payee the cosigner is about to show (`None`: "self").
    Deposit {
        domain: &'a PqzPoolDomain,
        deposit: PqzPoolDepositRecord<'a>,
        payee: Option<&'a PqzPoolPayee>,
    },
    /// Role 2: the payment KEM record.
    KemRecord(&'a PaymentKemRecord),
    /// Role 3: the published request; `registered`, the registry's `kemPkHash` of its version as the cosigner read it, and
    /// `reads_agreed`, its statement that this read met the decryption-read rule (ARCH-POS-0015; PQP-0117 asks it of a read
    /// that feeds an acceptance: a lying node's hash would pass another member's version for the landed one), without which
    /// there is no answer (`Argument`); and `kept`, the role-2 attestation this cosigner kept when it approved that version
    /// (`None`: none kept), never one handed with the request.
    Request {
        record: &'a PaymentRequestRecord,
        registered: [u8; 32],
        reads_agreed: bool,
        kept: Option<&'a CustodyAttestation>,
    },
}

/// What a verified attestation covers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PqzPoolVerifiedRecord {
    /// Role 1: the deposit's signed digest (never the attestation's `recordDigest`) and the payee it binds, `None`: "self".
    Deposit {
        digest: [u8; 32],
        payee: Option<PqzPoolPayee>,
    },
    /// Role 2: the `UAPaymentKemRecord`'s digest.
    KemRecord { digest: [u8; 32] },
    /// Role 3: the `UAPaymentRequestRecord`'s digest.
    Request { digest: [u8; 32] },
}

/// Prints the role alone: a log line must not link a deposit's digest to its payee (row 16's class, review OE-2).
impl core::fmt::Debug for PqzPoolVerifiedRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            PqzPoolVerifiedRecord::Deposit { .. } => "Deposit { .. }",
            PqzPoolVerifiedRecord::KemRecord { .. } => "KemRecord { .. }",
            PqzPoolVerifiedRecord::Request { .. } => "Request { .. }",
        })
    }
}

/// A verified custody attestation, made by [`custody_check`] alone:
/// ```compile_fail,E0451
/// use scaas_ua::facade::pqz_pool::{PqzPoolCustodyVerified, PqzPoolVerifiedRecord};
/// let record = PqzPoolVerifiedRecord::KemRecord { digest: [0; 32] };
/// let _ = PqzPoolCustodyVerified { msig: [0; 32], member: [0; 32], record };
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct PqzPoolCustodyVerified {
    msig: Word,
    member: Word,
    record: PqzPoolVerifiedRecord,
}

/// Prints its name alone: a log line must not link a deposit to its payee (row 16's class, review OE-2).
impl core::fmt::Debug for PqzPoolCustodyVerified {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqzPoolCustodyVerified")
            .finish_non_exhaustive()
    }
}

impl PqzPoolCustodyVerified {
    /// The `msig` whose cosigner asked.
    pub fn msig(&self) -> [u8; 32] {
        self.msig
    }
    /// The member that attested, the one to show: its seed alone controls the record.
    pub fn member(&self) -> [u8; 32] {
        self.member
    }
    /// What it attested; a deposit's payee is that member's statement (module doc).
    pub fn record(&self) -> &PqzPoolVerifiedRecord {
        &self.record
    }
}

/// A cosigner's answer. "Not verified" is no refusal and approves nothing: the wallet shows that the version's member is
/// not verified.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use]
#[allow(clippy::large_enum_variant)] // one answer per check, never kept in a list
pub enum PqzPoolCustodyVerdict {
    Verified(PqzPoolCustodyVerified),
    NotVerified,
}

/// The `PqzPoolCustody` statement in the portable domain (PQP-0112). It signs nothing: the generic routes refuse it.
pub fn custody_typed_data(
    msig: &[u8; 32],
    member: &[u8; 32],
    role: u8,
    record_digest: &[u8; 32],
) -> Result<TypedData> {
    pool_custody(PoolFamily::Pqz, msig, member, role, record_digest)
}

/// Role 1's record `PqzPoolCustodyDeposit` over the deposit's signed digest and `payee`'s five terms, the four words zero
/// and `aK` empty for a self-deposit (`None`): its `struct_hash` is the attestation's `recordDigest`.
pub fn custody_deposit_typed_data(
    deposit_digest: &[u8; 32],
    payee: Option<&PqzPoolPayee>,
) -> Result<TypedData> {
    let f = PoolFamily::Pqz;
    match payee {
        Some(p) => {
            let a_k: Vec<u8> = p.a_k.iter().flat_map(|w| w.to_be_bytes()).collect();
            let hash = &p.kem_pk_hash;
            pool_custody_deposit(
                f,
                deposit_digest,
                &p.recipient,
                p.kem_version,
                hash,
                p.k,
                &a_k,
            )
        }
        None => pool_custody_deposit(f, deposit_digest, &[0; 32], 0, &[0; 32], 0, &[]),
    }
}

/// Step 1's `memoHash` (PQP-0020): `keccak256(abi.encode(m₁, POOL_DEPOSIT_TAG, c, keccak256(abi.encode(delivery))))`, `m₁`
/// the word op 1 would carry.
pub(super) fn fold_memo_hash(m1: &Word, commitment: &Elem, delivery: &Value) -> Result<Word> {
    let tag = crate::keccak256(b"SCAAS-PQZ-POOL-DEPOSIT-V1");
    let delivery = crate::keccak256(&abi_encode(&["PqzPoolDelivery"], &[delivery])?);
    let c: Vec<u8> = commitment.iter().flat_map(|w| w.to_be_bytes()).collect();
    Ok(crate::keccak(&[m1, &tag, &c, &delivery]))
}

/// Test-only (feature `vectors`): [`fold_memo_hash`].
#[cfg(feature = "vectors")]
pub fn vectors_pqz_pool_fold_memo_hash(
    m1: &[u8; 32],
    commitment: &Elem,
    delivery: &Value,
) -> Result<[u8; 32]> {
    fold_memo_hash(m1, commitment, delivery)
}

/// A deposit record read: its typed data and digest, the depositor and the salt it signs.
struct DepositRead {
    td: TypedData,
    digest: Word,
    depositor: Word,
    salt: [u8; 16],
}

impl PqzPoolDepositRecord<'_> {
    /// The record's signed digest, rebuilt from its named fields in `domain`, `Argument` unless it is a deposit into the pool
    /// of the domain's token: every field named, the delivery of its form (`payee`: PQP-0081's lengths, else empty), and
    /// for step 1 an op 1 to the sink whose `memoHash` folds the commitment and the delivery given.
    fn read(&self, domain: &PqzPoolDomain, payee: bool) -> Result<DepositRead> {
        let (td, from, salt) = match self {
            PqzPoolDepositRecord::Hidden {
                auth,
                op_memo_hash,
                commitment,
                delivery,
            } => {
                let d = domain;
                let td = pqz_auth_typed_data(&d.contract, d.chain_id, &d.chain_uid, auth)?;
                let m = td.message();
                delivery_form(&json!({"delivery": delivery}), payee)?;
                if encode_atom("uint8", m.get("op"))? != encode_atom("uint8", Some(&1.into()))? {
                    return Err(Error::Argument);
                }
                if word(m, "to")? != crate::pqz_pool_sink() {
                    return Err(Error::Argument);
                }
                if word(m, "memoHash")? != fold_memo_hash(op_memo_hash, commitment, delivery)? {
                    return Err(Error::Argument);
                }
                // the header's salt word is the transfer's `bytes16` salt as a `uint128`: the low 16 bytes
                let salt = encode_atom("uint128", m.get("salt"))?;
                (td, "from", core::array::from_fn(|i| salt[16 + i]))
            }
            PqzPoolDepositRecord::Public { deposit } => {
                let td = domain.typed_data("PqzPoolPublicDeposit", deposit)?;
                delivery_form(td.message(), payee)?;
                let salt = encode_atom("bytes16", td.message().get("salt"))?;
                (td, "depositor", core::array::from_fn(|i| salt[i]))
            }
        };
        Ok(DepositRead {
            digest: td.digest()?,
            depositor: word(td.message(), from)?,
            salt,
            td,
        })
    }

    /// The record's fields as given, for the display.
    fn shown(&self) -> Value {
        match self {
            PqzPoolDepositRecord::Hidden {
                auth,
                op_memo_hash,
                commitment,
                delivery,
            } => {
                json!({"struct": "PqzAuth", "fields": auth, "opMemoHash": to_hex(&op_memo_hash[..]),
                "commitment": pool_digest(commitment), "delivery": delivery})
            }
            PqzPoolDepositRecord::Public { deposit } => {
                json!({"struct": "PqzPoolPublicDeposit", "fields": deposit})
            }
        }
    }
}

/// A cosigner's check of the attestation `a` before it approves what it is `asked` for the `msig` whose first structure is
/// `first` and current one `current` (CTR-UA-0074: none, or version 0, is the first), `members` its members' key data as
/// read. `Argument`, nothing to approve, unless the record is this `msig`'s and of its form, `a` is of this `msig` and
/// role, carries the digest rebuilt here (role 1: with the payee given), and verifies under the key of the member it
/// names, in the form a member attests in, a member of the `msig`'s own structure; for role 3 also when the member is not
/// the one that made the request's version. [`PqzPoolCustodyVerdict::NotVerified`]: role 3 with no role-2 attestation
/// kept, or one that is not of the record the registry holds. `KemHashMismatch`: a published request whose own `kemPkHash`
/// word is neither zero nor `registered` (as `cosign_payment_request`). The `current` structure decides who is a member: its
/// read is under the same rule as `registered`'s, and that it met it is the caller's to know (no input states it).
pub fn custody_check(
    msig: &[u8; 32],
    first: &[u8],
    current: &MsigAt<'_>,
    members: &[CustodyMember],
    asked: &PqzPoolCustodyAsked<'_>,
    a: &CustodyAttestation,
) -> Result<PqzPoolCustodyVerdict> {
    let (role, digest, record) = match asked {
        PqzPoolCustodyAsked::Deposit {
            domain,
            deposit,
            payee,
        } => {
            let d = deposit.read(domain, payee.is_some())?;
            if d.depositor != *msig {
                return Err(Error::Argument);
            }
            let bound = custody_deposit_typed_data(&d.digest, *payee)?.struct_hash()?;
            let (digest, payee) = (d.digest, payee.copied());
            let record = PqzPoolVerifiedRecord::Deposit { digest, payee };
            (Role::Deposit, bound, record)
        }
        PqzPoolCustodyAsked::KemRecord(k) => {
            let (digest, _) = kem_record(msig, FAMILY, None, k)?;
            (
                Role::KemRecord,
                digest,
                PqzPoolVerifiedRecord::KemRecord { digest },
            )
        }
        PqzPoolCustodyAsked::Request {
            record,
            registered,
            reads_agreed,
            kept,
        } => {
            agreed(*reads_agreed)?;
            // `k = 0` is no request's: nothing approved for a write-once slot every payer refuses (Codex P3-9)
            if (record.ua, record.family) != (*msig, FAMILY) || record.k == 0 {
                return Err(Error::Argument);
            }
            if record.kem_pk_hash != [0; 32] && record.kem_pk_hash != *registered {
                return Err(Error::KemHashMismatch);
            }
            let digest = record.digest().map_err(|_| Error::Argument)?;
            let kept = KeptVersion {
                attestation: *kept,
                landed: landed_kem_record(msig, FAMILY, record.kem_version, registered),
            };
            (
                Role::Request(kept),
                digest,
                PqzPoolVerifiedRecord::Request { digest },
            )
        }
    };
    let of = Cosigned {
        msig,
        first,
        current,
        members,
    };
    Ok(
        match check(PoolFamily::Pqz, &of, &Asked { role, digest }, a)? {
            CustodyVerdict::Verified { member } => {
                PqzPoolCustodyVerdict::Verified(PqzPoolCustodyVerified {
                    msig: *msig,
                    member,
                    record,
                })
            }
            CustodyVerdict::NotVerified => PqzPoolCustodyVerdict::NotVerified,
        },
    )
}

impl PqzPoolSpend {
    /// `key`'s attestation of `record` for this handle's `msig` (its UA), with the record decoded for the display: signed
    /// only when this handle's seed made the record (module doc) and `shown` names this `msig`, `key`'s own member id, the
    /// role and the payee of the request given. Nothing signed on a refusal: `Argument`; the payer's codes for a request
    /// (`PqzSetMismatch`, `AnonRequestForeign`, `KemHashMismatch`, `KemCheck`); `KeyRevoked` once the wallet was locked. A wallet key
    /// must be of this handle's wallet (`Argument`). An external key's binding to it is its caller's: another person's key would
    /// attest, as its own, a record this handle's seed alone controls. `confirmed`: the record's decoded fields as the member
    /// was shown them ([`PqzPoolSpend::custody_decode`]), equal to the ones rebuilt here, else `Argument`, nothing signed.
    pub fn custody_attest(
        &self,
        key: &dyn Signer,
        record: &PqzPoolCustodyRecord<'_>,
        shown: &PqzPoolCustodyShown,
        confirmed: &Value,
    ) -> Result<CustodyAttested> {
        self.0.one_wallet(key.wallet_store())?;
        // the terms shown first: no seed is used for a call they refuse
        let (role, paid) = match record {
            PqzPoolCustodyRecord::Deposit { payee, .. } => (1, payee.map(payee_terms)),
            PqzPoolCustodyRecord::KemRecord(_) => (2, None),
            PqzPoolCustodyRecord::Request { .. } => (3, None),
        };
        if shown.payee != paid {
            return Err(Error::Argument);
        }
        let terms = CustodyShown {
            msig: shown.msig,
            member: shown.member,
            role: shown.role,
        };
        let who = attesting(key, self.0.ua, &terms, role)?;
        let (digest, fields) = self.rebuild(record)?;
        // the record's decoded fields as the member confirmed them, from `custody_decode` (Codex P4-3): a record whose
        // denomination, nonce, batch or any other field is not the one it was shown is attested by nobody
        if fields != *confirmed {
            return Err(Error::Argument);
        }
        attest(PoolFamily::Pqz, key, &who, digest, fields)
    }

    /// The decoded fields of `record` that [`PqzPoolSpend::custody_attest`] rebuilds and compares with the ones it is handed:
    /// what the member is shown, and confirms, before it attests. Nothing signed; the same refusals as the attestation's
    /// record checks.
    pub fn custody_decode(&self, record: &PqzPoolCustodyRecord<'_>) -> Result<Value> {
        Ok(self.rebuild(record)?.1)
    }

    /// The record's digest attested and its decoded fields, once this seed made it (module doc).
    fn rebuild(&self, record: &PqzPoolCustodyRecord<'_>) -> Result<(Word, Value)> {
        let paid = match record {
            PqzPoolCustodyRecord::Deposit { payee, .. } => payee.map(payee_terms),
            _ => None,
        };
        Ok(match record {
            PqzPoolCustodyRecord::Deposit {
                token,
                domain,
                deposit,
                payee,
                creator,
            } => {
                let digest = self.own_deposit(token, domain, deposit, *payee, *creator)?;
                let bound = custody_deposit_typed_data(&digest, paid.as_ref())?;
                let terms = paid.map(|p| {
                    let a_k: Vec<u8> = p.a_k.iter().flat_map(|w| w.to_be_bytes()).collect();
                    json!({"recipient": to_hex(&p.recipient), "kemVersion": p.kem_version,
                        "kemPkHash": to_hex(&p.kem_pk_hash), "k": p.k, "aK": to_hex(&a_k)})
                });
                let mut fields = deposit.shown();
                fields["depositDigest"] = to_hex(&digest).into();
                fields["payee"] = terms.into();
                (bound.struct_hash()?, fields)
            }
            PqzPoolCustodyRecord::KemRecord(k) => {
                let own = || {
                    self.0
                        .leased(|l| Ok(crate::keccak256(&l.payment_kem_pk(k.version)?)))
                };
                kem_record(&self.0.ua, FAMILY, Some(&own), k)?
            }
            PqzPoolCustodyRecord::Request {
                token,
                record,
                read,
            } => {
                agreed(read.reads_agreed)?;
                if record.seq != read.request_count {
                    return Err(Error::Argument);
                }
                let i = Issuing::at(&self.0, token)?;
                request_record(&i, record, &read.kem_pk_hash)?
            }
        })
    }

    /// The signed digest of `deposit` once this seed built it (role 1): this handle's UA deposits into `t`'s pool, the
    /// request passes the payer's checks, and the commitment is this seed's for the record's salt and the owner, `passed`
    /// (step 1's `β`) 1 exactly for another owner's note under `CREATOR`.
    pub(super) fn own_deposit(
        &self,
        t: &PqzPoolToken,
        domain: &PqzPoolDomain,
        deposit: &PqzPoolDepositRecord<'_>,
        payee: Option<&PqzPoolRequest>,
        creator: bool,
    ) -> Result<Word> {
        if (t.chain_uid, t.token) != (domain.chain_uid, domain.contract) {
            return Err(Error::Argument);
        }
        let (set, m) = instance(t)?;
        let d = deposit.read(domain, payee.is_some())?;
        if d.depositor != self.0.ua {
            return Err(Error::Argument);
        }
        if let Some(r) = payee {
            r.payer_check(t, &PqzPoolPayout::Note)?;
        }
        let passed = creator && payee.is_some();
        let own = self.0.leased(|l| {
            let p = Zeroizing::new(l.precommitment(set, m, t, d.salt, payee)?);
            l.at(PqzPoolUse::Rebuild);
            Ok(match deposit {
                PqzPoolDepositRecord::Hidden { commitment, .. } => {
                    let dom = pool_dom(q_of(set), &t.chain_uid, &t.token);
                    step1_commitment(set, m, &dom, &p, passed)? == **commitment
                }
                PqzPoolDepositRecord::Public { .. } => {
                    let mut own = d.td.message().clone();
                    own["precommitment"] = pool_digest(&p);
                    own["passed"] = u8::from(passed).into();
                    domain.typed_data("PqzPoolPublicDeposit", &own)?.digest()? == d.digest
                }
            })
        })?;
        own.then_some(d.digest).ok_or(Error::Argument)
    }
}
