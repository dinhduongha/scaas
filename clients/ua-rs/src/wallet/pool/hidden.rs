// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The hidden deposit's checked call (zether-pool L3 Task 16 (3/3); ZAP-0074's hidden-deposit row, ZAP-0075's, ZAP-0015,
//! ZAP-0073's two steps, ZAP-0068; plan review U-9; fix rounds 3-5, R3-1, R5-1).
//!
//! [`ZetherPoolSpend::deposit_hidden`] builds the deposit on the spend handle of a Zether UA with that UA's key: before
//! anything is read with the key it compares the shown terms ([`DepositShown`]: the amount, the transfer's fee, the
//! resolved auditor choice, the payee's five terms against the checked request the seal takes) and the token's sink
//! key as read with `H_pool` of the pool's chain word and token; one that differs is `Argument`, nothing proved, sealed
//! or signed. Then, in ZAP-0073's two steps: the transfer to `H_pool` under the pool `opTag` (its salt hedged inside,
//! the debit's balance from the account words and the holder's cache box, zether-prover's `state`), the label of the
//! hidden source at the account's `sendCounter`, `ρ` over the transfer's salt for the owner (`a_0` or the payee's `a_k`),
//! the leaf and the delivery; the statement digest `D` over them; the transfer proved with `D` bound; the deposit proof
//! (circuit 18), its Σ link and opening PoK in the pool crate with every nonce drawn there; only then the Zether UA's
//! Schnorr over the signed struct, which nests the three proofs' hashes. The fee beneficiary is built as given (no kind
//! check: a native id, a SIGNING UA of any kind or a Zether UA). Under `LINEAGE` a deposit for another owner returns its
//! outgoing entry, as the public deposit's. UNAUDITED.
use super::delivery::{deposit_passed, Note};
use super::deposit::{
    amount_shown, delivery_value, payee_shown, DepositShown, Draws, OutgoingEntry,
};
use super::kept::{Pocket, POOL_MARK_OUTGOING, POOL_POSITION_UNKNOWN};
use super::{Word, ZetherPoolSpend};
use crate::facade::zether::{prover_error, run_error, ZetherKey};
use crate::facade::zether_pool::keys::PoolKeys;
use crate::facade::zether_pool::typed::{self, PoolDomain};
use crate::facade::zether_pool::wire::PaymentRequest;
use crate::ua_portable::UASig;
use crate::wallet::eip712::{to_hex, TypedData};
use crate::wallet::{Error, Result};
pub use ::zether_pool::sigma::DepositBytes;
use ::zether_pool::sigma::{prove_deposit_bytes, DepositStmtBytes, Domain as SigmaDomain};
use rand_core::{CryptoRng, OsRng, RngCore};
use serde_json::{json, Value};
use zether_prover::bulletproofs::Gens;
use zether_prover::curve::{decode_point, encode_point, encode_scalar, Bls12381, G};
use zether_prover::pool::{h_pool_bytes, label, DepositSource};
use zether_prover::schnorr;
use zether_prover::zether::{
    prepare_pool_deposit, prove_pool_deposit, Binding, Header, PoolDeposit, TransferMode,
};

/// A hidden deposit's build fields (the entry's own; `chainUid` is the domain's).
#[derive(Clone, Copy)]
pub struct HiddenDepositArgs<'a> {
    pub domain: &'a PoolDomain,
    /// The amount the transfer moves into the pool (the note's value).
    pub amount: u64,
    /// The payee's checked request, or `None`: a self-deposit.
    pub payee: Option<&'a PaymentRequest>,
    /// The token's form: commit-reveal (`COMPACT`) or the bundle.
    pub compact: bool,
    /// The token's `poolSink()` as read (128 bytes): `Argument` unless `H_pool` of the domain's chain word and token.
    pub h_pool: &'a [u8],
    /// The resolved auditor choice: the token's current auditor key to include (128 bytes), or `None`: omit.
    pub auditor: Option<&'a [u8]>,
    /// The transfer's fee and its beneficiary (any id: no kind check here).
    pub fee: u64,
    pub beneficiary: Word,
    pub valid_until_block: u64,
    /// The token's ragequit mode is `CREATOR`.
    pub creator: bool,
    /// A self-deposit's dummy delivery record (ZAP-0074); `Argument` beside a payee.
    pub dummy: bool,
    /// The depositor's account as read, zether-prover `state`'s words of `checkBalance` (`family`, `block`, `psid`,
    /// `ua`, `account`, `accountData`) and the holder's `cacheBox`; the location is the domain's.
    pub account: &'a Value,
}

/// What [`ZetherPoolSpend::deposit_hidden`] gives: the signed struct, the entry's named fields, the statement digest
/// `D`, the public outputs (the transfer's statement, memo and proof, the deposit's proof, `cCp` and Σ in bytes), the
/// Zether UA's signature and the outgoing entry.
#[derive(Clone)]
pub struct HiddenDeposit {
    /// The `ZetherPoolDepositHidden` signed.
    pub typed: TypedData,
    /// The entry's named fields (`depositor`, `transfer`, `leaf`, `label`, `delivery`, `validUntilBlock`,
    /// `transferProof`, `sigma`, `depositProof`).
    pub fields: Value,
    pub statement_digest: Word,
    pub label: Word,
    pub leaf: Word,
    pub entry_ref: Word,
    /// The transfer's statement (zether.md §7, the pool `opTag`), its sender memo (commit-reveal) and proof.
    pub transfer: Vec<u8>,
    pub memo: Vec<u8>,
    pub transfer_proof: Vec<u8>,
    /// The deposit proof, `cCp` and the Σ link with its opening PoK.
    pub deposit: DepositBytes,
    pub signature: UASig,
    pub outgoing: Option<OutgoingEntry>,
}

name_alone!(HiddenDeposit);

/// `{x0, x1, y0, y1}` of a 128-byte G1.
pub(super) fn g1_value(p: &[u8; 128]) -> Value {
    json!({"x0": to_hex(&p[..32]), "x1": to_hex(&p[32..64]), "y0": to_hex(&p[64..96]), "y1": to_hex(&p[96..])})
}

/// `ZetherPoolSigma`'s named fields; `None` the zero form a statement digest is taken over before the proofs exist.
fn sigma_value(o: Option<&DepositBytes>) -> Value {
    let Some(o) = o else {
        let z = g1_value(&[0; 128]);
        return json!({"cCp": z, "a1": z, "a2": z, "zV": "0", "zS": "0", "zR0": "0", "zR1": "0",
            "pok": {"a": z, "zV": "0", "zR0": "0", "zR1": "0"}});
    };
    json!({"cCp": g1_value(&o.ccp), "a1": g1_value(&o.a1), "a2": g1_value(&o.a2), "zV": to_hex(&o.z_v),
        "zS": to_hex(&o.z_s), "zR0": to_hex(&o.z_r0), "zR1": to_hex(&o.z_r1),
        "pok": pok_value(&o.pok)})
}

/// `ZetherPoolOpeningPok`'s named fields of `a ‖ zV ‖ zR0 ‖ zR1` (224 bytes).
pub(super) fn pok_value(pok: &[u8; 224]) -> Value {
    let a: [u8; 128] = pok
        .get(..128)
        .and_then(|a| a.try_into().ok())
        .unwrap_or([0; 128]);
    let z: Vec<String> = pok.chunks(32).skip(4).map(to_hex).collect();
    json!({"a": g1_value(&a), "zV": z.first(), "zR0": z.get(1), "zR1": z.get(2)})
}

fn point(b: &[u8]) -> Result<G<Bls12381>> {
    decode_point::<Bls12381>(b).map_err(|_| Error::Argument)
}

fn bytes128(p: &G<Bls12381>) -> Result<[u8; 128]> {
    encode_point::<Bls12381>(p)
        .try_into()
        .map_err(|_| Error::Argument)
}

/// The transfer of the first step, the build's words around it.
struct Leg<'a> {
    domain: &'a PoolDomain,
    depositor: Word,
    send_counter: u64,
    label: Word,
    leaf: Word,
    /// The note's right pair and the deposit witness's value.
    right: Word,
    v: u64,
    delivery: Value,
    valid_until_block: u64,
}

/// What the proofs give, before the signature.
struct Proved {
    typed: TypedData,
    fields: Value,
    digest: Word,
    entry_ref: Word,
    transfer: Vec<u8>,
    memo: Vec<u8>,
    transfer_proof: Vec<u8>,
    deposit: DepositBytes,
}

/// The deposit prover the build runs: the product's (its seed from the OS, inside the pool crate) or, under
/// `vectors`, a seeded one.
type DepositProver<'a> =
    &'a dyn Fn(
        &::zether_pool::plonk::ProvingKey,
        &DepositStmtBytes,
        u64,
        &Word,
        &Word,
    ) -> std::result::Result<DepositBytes, ::zether_pool::sigma::SigmaError>;

fn product_prover(
    pk: &::zether_pool::plonk::ProvingKey,
    st: &DepositStmtBytes,
    v: u64,
    p: &Word,
    s: &Word,
) -> std::result::Result<DepositBytes, ::zether_pool::sigma::SigmaError> {
    prove_deposit_bytes(pk, st, v, p, s)
}

/// ZAP-0073's second step and the deposit's proofs: `D` over the prepared transfer, the leaf, the label and the
/// delivery; the transfer proved with `D` bound; the deposit proof, Σ and PoK by `prove`; the signed struct over the
/// three proofs' hashes.
fn prove<Rn: RngCore + CryptoRng>(
    keys: &PoolKeys,
    prep: PoolDeposit<Bls12381>,
    leg: &Leg<'_>,
    h_pool: &[u8; 128],
    deposit: DepositProver<'_>,
    rng: &mut Rn,
) -> Result<Proved> {
    let d = leg.domain;
    let memo = prep.memo().to_vec();
    let st0 = prep.statement();
    let transfer =
        zether_prover::typed::multi_args(&st0.payload(0, &memo), &st0.header.beneficiary)
            .map_err(|_| Error::Argument)?;
    let fields_of = |transfer_proof: &[u8], sigma: Value, deposit_proof: &[u8]| {
        json!({"depositor": to_hex(&leg.depositor), "transfer": transfer, "leaf": to_hex(&leg.leaf),
            "label": to_hex(&leg.label), "delivery": leg.delivery, "validUntilBlock": leg.valid_until_block,
            "transferProof": to_hex(transfer_proof), "sigma": sigma, "depositProof": to_hex(deposit_proof)})
    };
    let digest = typed::deposit_hidden(d, &fields_of(&[], sigma_value(None), &[]))?
        .statement
        .ok_or(Error::Argument)?
        .digest()?;
    let (st, proof, w) =
        prove_pool_deposit(&Gens::<Bls12381>::new(), prep, digest, rng).map_err(prover_error)?;
    let leg0 = st.legs.first().ok_or(Error::Argument)?;
    let entry_ref = schnorr::entry_ref(
        d.chain_id,
        &d.chain_uid,
        &d.contract,
        &leg.depositor,
        leg.send_counter,
    );
    let stmt = DepositStmtBytes {
        domain: SigmaDomain {
            chain_uid: d.chain_uid,
            chain_id: d.chain_id,
            token: d.contract,
        },
        digest,
        h_pool: *h_pool,
        c_out: bytes128(&leg0.c_out)?,
        d_out: bytes128(&st.d_out)?,
        label: leg.label,
        depositor: leg.depositor,
        entry_ref,
    };
    let s = zeroize::Zeroizing::new(encode_scalar::<Bls12381>(&w.s));
    let out = deposit(keys.key(18)?, &stmt, leg.v, &leg.right, &s)
        .map_err(super::withdraw::pool_error)?;
    let transfer_proof = proof.encode();
    let fields = fields_of(&transfer_proof, sigma_value(Some(&out)), &out.proof);
    let built = typed::deposit_hidden(d, &fields)?;
    Ok(Proved {
        typed: built.signed.ok_or(Error::Argument)?,
        fields,
        digest,
        entry_ref,
        transfer: st.encode(),
        memo,
        transfer_proof,
        deposit: out,
    })
}

/// The Zether UA's Schnorr over `uaMessage(PURPOSE_ZETHER_POOL, digest)`, `digest` the signed struct's (after the proofs).
pub(super) fn sign_zether<Rn: RngCore + CryptoRng>(
    zkey: &ZetherKey,
    digest: &Word,
    rng: &mut Rn,
) -> Result<UASig> {
    let m = schnorr::ua_message::<Bls12381>(&schnorr::purpose_tag("zether-pool"), digest);
    let signature = zkey.with_key(|k| schnorr::sign(k, &m, rng).map_err(prover_error))?;
    Ok(UASig {
        key_data: vec![],
        signature,
        members: vec![],
    })
}

fn header(
    d: &PoolDomain,
    send_counter: u64,
    acc_seq: u64,
    fee: u64,
    beneficiary: Word,
    vub: u64,
) -> Header {
    Header {
        chain_id: d.chain_id,
        chain_uid: d.chain_uid,
        token: d.contract,
        binding: Binding::Direct,
        send_counter,
        acc_seq,
        fee,
        beneficiary,
        amount: 0,
        recipient: [0; 32],
        salt: [0; 16],
        memo_hash: [0; 32],
        valid_until_block: vub,
    }
}

fn mode_of(compact: bool) -> TransferMode {
    if compact {
        TransferMode::Hash
    } else {
        TransferMode::Bundle
    }
}

impl ZetherPoolSpend {
    /// The hidden deposit of `args` into this handle's pool by its Zether UA, `zkey` that UA's key, `keys` the pool's
    /// proving keys; proved and signed once `shown` equals what it builds (module doc). `Argument`, nothing proved,
    /// sealed or signed: a domain not this pool's, a key not this handle's UA, a shown term that differs, a dummy beside a
    /// payee, a sink key that is not `H_pool`, an auditor key or account words that do not parse; `AnonRequestForeign`
    /// for a request checked for another pool. The call takes no randomness: every draw is inside.
    pub fn deposit_hidden(
        &self,
        zkey: &ZetherKey,
        keys: &PoolKeys,
        args: &HiddenDepositArgs<'_>,
        shown: &DepositShown,
    ) -> Result<HiddenDeposit> {
        self.deposit_hidden_with(zkey, keys, args, shown, &mut OsRng, &product_prover)
    }

    /// [`ZetherPoolSpend::deposit_hidden`]'s one path: every draw from `rng` (the product's the OS), the deposit proof
    /// by `deposit`.
    fn deposit_hidden_with<Rn: RngCore + CryptoRng>(
        &self,
        zkey: &ZetherKey,
        keys: &PoolKeys,
        args: &HiddenDepositArgs<'_>,
        shown: &DepositShown,
        rng: &mut Rn,
        deposit: DepositProver<'_>,
    ) -> Result<HiddenDeposit> {
        // re-review FR1-1 (T21 L82): `ρ`, copied out of the guard, is proved, sealed and kept under this lease
        let _lease = self.secret.lease();
        let d = args.domain;
        if d.chain_uid != self.chain_uid || d.contract != self.token || zkey.ua() != self.ua {
            return Err(Error::Argument);
        }
        // review cx-F-1: the Zether key of this handle's wallet, never another seed's key of the same UA
        crate::wallet::one_store(self.secret.store_id(), Some(zkey.store_id()))?;
        amount_shown(shown, args.amount, args.fee, args.auditor.is_some())?;
        payee_shown(shown.payee.as_ref(), args.payee)?;
        if args.dummy && args.payee.is_some() {
            return Err(Error::Argument);
        }
        let h_pool = h_pool_bytes(&self.chain_uid, &self.token);
        if args.h_pool != h_pool {
            return Err(Error::Argument);
        }
        if let Some(req) = args.payee {
            self.paid_by(req)?;
        }
        let y_aud = match args.auditor {
            Some(b) => point(b)?,
            None => G::<Bls12381>::default(),
        };
        let Value::Object(mut words) = args.account.clone() else {
            return Err(Error::Argument);
        };
        for (k, v) in [
            ("curve", json!("bls12381")),
            ("chainId", json!(d.chain_id)),
            ("chainUid", json!(to_hex(&d.chain_uid))),
            ("token", json!(to_hex(&d.contract))),
        ] {
            words.insert(k.into(), v);
        }
        let read = zether_prover::state::prepare(
            "checkBalance",
            &Value::Object(words),
            &point(&zkey.y())?,
        )
        .map_err(|_| Error::Argument)?;
        let acct = read.account().ok_or(Error::Argument)?;
        let (send_counter, acc_seq) = (acct.send_counter, acct.acc_seq);
        let hdr = header(
            d,
            send_counter,
            acc_seq,
            args.fee,
            args.beneficiary,
            args.valid_until_block,
        );
        let prep = zkey.with_key(|k| {
            let (a, balance) = zether_prover::state::debit(&read, k).map_err(run_error)?;
            prepare_pool_deposit(
                k,
                hdr,
                mode_of(args.compact),
                point(&h_pool)?,
                args.amount,
                y_aud,
                a.acc,
                balance,
                rng,
            )
            .map_err(prover_error)
        })?;
        let mut draws = Draws::from_rng(rng)?;
        draws.salt = prep.statement().header.salt;
        let lbl = label(
            &self.chain_uid,
            &self.token,
            &self.ua,
            DepositSource::Hidden,
            send_counter,
        );
        let owner = match args.payee {
            Some(req) => req.a_k,
            None => self.address(0, 0)?,
        };
        let rho = self.with_seed(|ps| self.rho(ps, 1, send_counter, &draws.salt, &owner))?;
        crate::wallet::store::copied();
        let note = Note {
            v: args.amount,
            label: lbl,
            rho,
            passed: deposit_passed(args.creator, args.payee.is_some()),
            k: args.payee.map_or(0, |r| r.k),
        };
        let right = note.right(&owner)?;
        let leaf = note.leaf(&owner)?;
        let delivery = match args.payee {
            Some(req) => {
                let note2 = Note {
                    rho: zeroize::Zeroizing::new(*note.rho),
                    ..note
                };
                Some(
                    self.seal_with(req, note2, &draws.m, &draws.e, args.creator, draws.salt)?
                        .delivery,
                )
            }
            None if args.dummy => Some(self.dummy_delivery_from(&leaf, args.creator, rng)?),
            None => None,
        };
        let outgoing = match (args.payee, args.creator) {
            (Some(req), false) => Some(OutgoingEntry {
                label: lbl,
                leaf,
                entry: self.keep_with(
                    POOL_MARK_OUTGOING,
                    POOL_POSITION_UNKNOWN,
                    &note,
                    &req.a_k,
                    &draws.iv,
                )?,
            }),
            _ => None,
        };
        let leg = Leg {
            domain: d,
            depositor: self.ua,
            send_counter,
            label: lbl,
            leaf,
            right,
            v: args.amount,
            delivery: delivery_value(delivery.as_ref()),
            valid_until_block: args.valid_until_block,
        };
        let p = prove(keys, prep, &leg, &h_pool, deposit, rng)?;
        let signature = sign_zether(zkey, &p.typed.digest()?, rng)?;
        Ok(finished(p, lbl, leaf, signature, outgoing))
    }
}

fn finished(
    p: Proved,
    label: Word,
    leaf: Word,
    signature: UASig,
    outgoing: Option<OutgoingEntry>,
) -> HiddenDeposit {
    HiddenDeposit {
        typed: p.typed,
        fields: p.fields,
        statement_digest: p.digest,
        label,
        leaf,
        entry_ref: p.entry_ref,
        transfer: p.transfer,
        memo: p.memo,
        transfer_proof: p.transfer_proof,
        deposit: p.deposit,
        signature,
        outgoing,
    }
}

/// Test-only entry points (feature `vectors`, never in a release build).
#[cfg(feature = "vectors")]
mod vectors {
    use super::super::h2;
    use super::*;
    use crate::wallet::from_hex;
    use ::zether_pool::poseidon::tag;

    fn field<'a>(r: &'a Value, k: &str) -> Result<&'a Value> {
        r.get(k).ok_or(Error::Argument)
    }
    fn hexf(r: &Value, k: &str) -> Result<Vec<u8>> {
        from_hex(field(r, k)?.as_str().ok_or(Error::Argument)?).ok_or(Error::Argument)
    }
    fn word(r: &Value, k: &str) -> Result<Word> {
        hexf(r, k)?.try_into().map_err(|_| Error::Argument)
    }
    fn num(r: &Value, k: &str) -> Result<u64> {
        field(r, k)?.as_u64().ok_or(Error::Argument)
    }

    /// The hidden deposit of a fixture row of `entries-fixture.json` with `zkey` (its `x`), in this call's order: the
    /// transfer from the row's `accC`, `accD` and `balance` (the raw state the forge fixture wrote) at `rng`, the label
    /// rebuilt from the row's chain words, token, `zkey`'s UA and `sendCounter`, the row's right pair `p` (a test word,
    /// not a seed's), `delivery` as given, the deposit proof of the witness's value `wv` (its Σ over `v`: the
    /// condition-4 row) from `seed`, or from the OS as the product call when `seed` is `None`; the signature at `rng`.
    pub fn vectors_deposit_hidden_row<Rn: RngCore + CryptoRng>(
        zkey: &ZetherKey,
        keys: &PoolKeys,
        row: &Value,
        delivery: &Value,
        rng: &mut Rn,
        seed: Option<[u8; 32]>,
    ) -> Result<HiddenDeposit> {
        let token: [u8; 20] = hexf(row, "token")?
            .try_into()
            .map_err(|_| Error::Argument)?;
        let d = PoolDomain {
            contract: token,
            chain_id: num(row, "chainId")?,
            chain_uid: word(row, "chainUid")?,
        };
        let compact = match field(row, "mode")?.as_str() {
            Some("compact") => true,
            Some("bundle") => false,
            _ => return Err(Error::Argument),
        };
        let (v, wv, send_counter) = (num(row, "v")?, num(row, "wv")?, num(row, "sendCounter")?);
        let h_pool = h_pool_bytes(&d.chain_uid, &token);
        if hexf(row, "hPool")? != h_pool {
            return Err(Error::Argument);
        }
        let acc = zether_prover::elgamal::Ciphertext {
            c: point(&hexf(row, "accC")?)?,
            d: point(&hexf(row, "accD")?)?,
        };
        let hdr = header(
            &d,
            send_counter,
            num(row, "accSeq")?,
            num(row, "fee")?,
            word(row, "beneficiary")?,
            num(row, "validUntilBlock")?,
        );
        let balance = num(row, "balance")?;
        let prep = zkey.with_key(|k| {
            prepare_pool_deposit(
                k,
                hdr,
                mode_of(compact),
                point(&h_pool)?,
                v,
                G::<Bls12381>::default(),
                acc,
                balance,
                rng,
            )
            .map_err(prover_error)
        })?;
        let lbl = label(
            &d.chain_uid,
            &token,
            &zkey.ua(),
            DepositSource::Hidden,
            send_counter,
        );
        let right = word(row, "p")?;
        let mut vw = [0u8; 32];
        vw[24..].copy_from_slice(&wv.to_be_bytes());
        let leaf = h2(tag::LEAF, &h2(tag::PAIR, &vw, &lbl)?, &right)?;
        let leg = Leg {
            domain: &d,
            depositor: zkey.ua(),
            send_counter,
            label: lbl,
            leaf,
            right,
            v: wv,
            delivery: delivery.clone(),
            valid_until_block: num(row, "validUntilBlock")?,
        };
        let seeded = move |pk: &::zether_pool::plonk::ProvingKey,
                           st: &DepositStmtBytes,
                           w: u64,
                           p: &Word,
                           s: &Word| match seed {
            Some(seed) => ::zether_pool::sigma::prove_deposit_bytes_seeded(
                pk,
                st,
                w,
                p,
                s,
                seed,
                (w != v).then_some(v),
            ),
            None => product_prover(pk, st, w, p, s),
        };
        let p = prove(keys, prep, &leg, &h_pool, &seeded, rng)?;
        let signature = sign_zether(zkey, &p.typed.digest()?, rng)?;
        Ok(finished(p, lbl, leaf, signature, None))
    }
    impl ZetherPoolSpend {
        /// [`ZetherPoolSpend::deposit_hidden`] with every draw from `rng` and the deposit proof at a seed drawn from it
        /// (`state.json`'s histories, zether-pool L3 Task 20).
        pub fn vectors_deposit_hidden<Rn: RngCore + CryptoRng>(
            &self,
            zkey: &ZetherKey,
            keys: &PoolKeys,
            args: &HiddenDepositArgs<'_>,
            shown: &DepositShown,
            rng: &mut Rn,
        ) -> Result<HiddenDeposit> {
            let mut seed = [0u8; 32];
            rng.try_fill_bytes(&mut seed).map_err(|_| Error::Rng)?;
            let seeded = move |pk: &::zether_pool::plonk::ProvingKey,
                               st: &DepositStmtBytes,
                               w: u64,
                               p: &Word,
                               s: &Word| {
                ::zether_pool::sigma::prove_deposit_bytes_seeded(pk, st, w, p, s, seed, None)
            };
            self.deposit_hidden_with(zkey, keys, args, shown, rng, &seeded)
        }
    }
}
#[cfg(feature = "vectors")]
pub use vectors::vectors_deposit_hidden_row;
