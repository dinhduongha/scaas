// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0039, ZAP-0040, ZAP-0065, ZAP-0067, ZAP-0068, ZAP-0070: the Σ links, the opening proofs of knowledge, their transcripts and
//! P1's consuming entries (plan 2026-12-02-zether-anonymity-l0, Task 12), with the reference verifiers.
//!
//! **P1.** [`prove_deposit`] and [`prove_withdraw`] (a hidden-amount withdraw, or one with the auditor link) take every
//! input the statement needs and cannot derive, each once, and draw every other secret themselves (the CP blinders, the
//! credit's `s` and `t_w`, the link's `t`, every Σ and PoK nonce, the PLONK blinding; ZAP-0068): the public points
//! first, then a withdraw's digest over them (ZAP-0019 or ZAP-0061; P2), then the PLONK proof with `ctx = digest mod r`,
//! then each Σ link and PoK; no opening leaves the call (ZAP-0038 condition 5). A withdraw's `root`, `nf`, `changeLeaf`,
//! `wMemo` and `aspRoot` are derived from the witness. The deposit's digest `D` is an input (it holds no point the call
//! draws). The withdraw entry also proves the unlinked public-amount withdraws (no committed value; review Z-21); the
//! ragequits are P4's plain prover's (`plonk::prove`).
//!
//! **Transcripts** (ZAP-0070): zether.md §5's `absorb(label, data)` (`st = keccak(st ‖ 0x00 ‖ u8(len label) ‖ label ‖
//! u32be(len data) ‖ data)`) and `challenge("e")` (`st = keccak(st ‖ 0x01 ‖ 0x01 ‖ "e")`, `e = (keccak(st ‖ 0x02)·2^256
//! + keccak(st ‖ 0x03)) mod r`, refused at 0) from `st = keccak(<init string>)`; every transcript first absorbs
//! `chainUid`, `chainid`, the token and the statement digest's unreduced 32 bytes. Points as ZAP-0036's 128-byte G1.
//!
//! Under the test-only feature `test-hooks`: one seed per call (P6), the nonce log by role and coordinate
//! ([`Trace`]), the transcripts' records, the forgeries of the per-equation and condition-4 fixtures ([`Forge`]) and
//! a reference verifier with named checks dropped ([`Skip`]). UNAUDITED.

use crate::circuit::deposit::{self, DepositPublic, DepositWit};
use crate::circuit::withdraw::{self, Variant, WithdrawPublic, WithdrawWit};
use crate::note;
use crate::plonk::cp::{self, Bases, Committed};
use crate::plonk::{self, fr_bytes, g1_bytes, g1_from_bytes, Proof, ProvingKey, VerifyingKey};
use crate::poseidon::{fr_from_be32, hash2, tag};
use crate::tree::DEPTH;
use ark_bls12_381::{Fr, G1Affine, G1Projective};
use ark_ec::{AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::{PrimeField, UniformRand, Zero};
use rand_chacha::rand_core::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha3::{Digest, Keccak256};

pub const INIT_SIGMA: &str = "SCAAS-ZETHER-POOL-SIGMA-V1";
pub const INIT_AUDIT: &str = "SCAAS-ZETHER-POOL-AUDIT-V1";
pub const INIT_CREDIT: &str = "SCAAS-ZETHER-POOL-CREDIT-V1";
/// The credit with a second auditor's copy (SAU-0013): used by no other transcript.
pub const INIT_CREDIT_AUD2: &str = "SCAAS-ZETHER-POOL-CREDIT-AUD2-V1";
pub const INIT_OPENING: &str = "SCAAS-ZETHER-POOL-OPENING-V1";

/// The Zether token's EIP-712 domain name and version (`SaltedEIP712`, CTR-MTX-0002; zether-prover `envelope.rs`).
const TOKEN_NAME: &[u8] = b"SCaaS ZetherToken";
const TOKEN_VERSION: &[u8] = b"1";

/// ZAP-0085's type strings.
const WITHDRAW_TYPE: &[u8] = b"ZetherPoolWithdraw(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,uint8 leg,bytes32 recipient,uint64 amount,bytes32 relayer,uint64 fee,uint64 validUntilBlock)";
const WITHDRAW_CTX_TYPE: &[u8] = b"ZetherPoolWithdrawCtx(ZetherPoolWithdraw w,bytes32 deliveryHash,bytes32 auditorLinkHash)ZetherPoolWithdraw(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,uint8 leg,bytes32 recipient,uint64 amount,bytes32 relayer,uint64 fee,uint64 validUntilBlock)";
const HIDDEN_TYPE: &[u8] = b"ZetherPoolWithdrawHidden(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock)";
const HIDDEN_CTX_TYPE: &[u8] = b"ZetherPoolWithdrawHiddenCtx(ZetherPoolWithdrawHidden w,bytes32 creditHash,bytes32 deliveryHash,bytes32 auditorLinkHash)ZetherPoolWithdrawHidden(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock)";
/// SAU-0033: the built struct's fields, then the second auditor and the payment reference's commitment.
const SECOND_TYPE: &[u8] = b"ZetherPoolWithdrawHiddenSecondAuditor(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock,bytes32 secondAuditorUA,bytes32 payId)";
const SECOND_CTX_TYPE: &[u8] = b"ZetherPoolWithdrawHiddenSecondAuditorCtx(ZetherPoolWithdrawHiddenSecondAuditor w,bytes32 creditHash,bytes32 deliveryHash,bytes32 auditorLinkHash)ZetherPoolWithdrawHiddenSecondAuditor(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock,bytes32 secondAuditorUA,bytes32 payId)";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigmaError {
    /// The call's inputs (named).
    Input(&'static str),
    /// The operating system's generator failed: a fault of the device, never of the inputs.
    Rng,
    /// The PLONK prover or the circuit refused.
    Prover,
    /// A derived challenge of 0 (a retry is a new call).
    ZeroChallenge,
    BadProof,
    /// The deposit's Σ link (ZAP-0039).
    BadSigma,
    /// The hidden credit's Σ link (ZAP-0065).
    BadCreditSigma,
    /// The auditor link (ZAP-0040).
    BadAuditorLink,
    /// An opening PoK (ZAP-0067).
    BadOpeningPok,
    /// `dW` or `cCpW` is `O` (ZAP-0062 (7)).
    BadCredit,
    /// The key was not made for this entry's `circuitId` (`keys::preprocess_id`; review Z-1).
    KeyMismatch,
    /// The credit's auditor copy is not the one the statement asks for (`credit_copy`; review Z-9; on chain the
    /// token's `auditorMode` decides, `PoolAuditorCopy`, ZAP-0062 (7)).
    AuditorCopy,
    /// The taxed withdraw's builder names (PTX-0012, ZPX-0004): the message is the name alone.
    Tax(&'static str),
    /// The taxed credit's link or its range proofs (ZPX-0004, ZPX-0005).
    BadTaxSigma,
}

/// A point the call encrypts to or links with: on the curve, in the subgroup, not `O` (review Z-3: with an identity
/// key the amount or the label is left under `G` alone).
pub(crate) fn key_ok(p: &G1Affine, name: &'static str) -> Result<(), SigmaError> {
    (!p.is_zero() && p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve())
        .then_some(())
        .ok_or(SigmaError::Input(name))
}

/// The Zether UA of a `zether-bls12381` key: `keccak256(keccak256("scaas.ua.zether-bls12381.v1") ‖ Y)`, `Y` in
/// EIP-2537's 128 bytes (CTR-UA-0016, CTR-UA-0022; `zether-prover`'s `ua_of`). No key rotation: the registry's key of a
/// Zether UA is the one key it hashes (CTR-UA-0013).
pub fn zether_ua(y: &G1Affine) -> [u8; 32] {
    keccak(
        &[
            &keccak(b"scaas.ua.zether-bls12381.v1")[..],
            &plonk::g1_bytes(y),
        ]
        .concat(),
    )
}

/// A hidden withdraw's `recipient` is the UA of `Y_rcpt` (review Z-7: the contract reads `Y_rcpt` by `keyOf(recipient)`,
/// ZAP-0062 (2); a credit to another key would be readable by that key's holder before the call fails on chain).
fn recipient_ok(st: &WithdrawStmt) -> Result<(), SigmaError> {
    (zether_ua(&st.y_rcpt) == st.recipient)
        .then_some(())
        .ok_or(SigmaError::Input("recipient: not the UA of Y_rcpt"))
}

/// The key `id` names was made for `circuitId` `want` (review Z-1).
pub(crate) fn key_is(id: Option<u8>, want: u8) -> Result<(), SigmaError> {
    (id == Some(want))
        .then_some(())
        .ok_or(SigmaError::KeyMismatch)
}

pub(crate) fn keccak(b: &[u8]) -> [u8; 32] {
    Keccak256::digest(b).into()
}

pub(crate) fn u256(x: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&x.to_be_bytes());
    w
}

pub(crate) fn gen() -> G1Affine {
    G1Affine::generator()
}

pub(crate) fn lc(p: &[G1Affine], s: &[Fr]) -> G1Projective {
    G1Projective::msm(p, s).expect("equal lengths")
}

pub(crate) fn lca(p: &[G1Affine], s: &[Fr]) -> G1Affine {
    lc(p, s).into_affine()
}

/// `a + e·x`, the right side of every Σ equation.
pub(crate) fn rhs(a: G1Affine, e: Fr, x: G1Affine) -> G1Projective {
    a.into_group() + x * e
}

/// The equations hold, but for the one a test-only [`Skip`] names (1-based).
fn holds(eqs: &[bool], skip: Option<u8>) -> bool {
    eqs.iter()
        .enumerate()
        .all(|(i, ok)| *ok || skip == Some(i as u8 + 1))
}

pub(crate) fn pt(p: &G1Affine) -> Vec<u8> {
    g1_bytes(p).to_vec()
}

/// The chain words every transcript absorbs first and the token's EIP-712 domain (`SaltedEIP712`'s five fields).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Domain {
    pub chain_uid: [u8; 32],
    pub chain_id: u64,
    pub token: [u8; 20],
}

impl Domain {
    pub fn separator(&self) -> [u8; 32] {
        let mut token = [0u8; 32];
        token[12..].copy_from_slice(&self.token);
        keccak(
            &[
                keccak(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"),
                keccak(TOKEN_NAME),
                keccak(TOKEN_VERSION),
                u256(self.chain_id),
                token,
                self.chain_uid,
            ]
            .concat(),
        )
    }

    pub(crate) fn typed(&self, struct_hash: [u8; 32]) -> [u8; 32] {
        keccak(&[&[0x19u8, 0x01][..], &self.separator(), &struct_hash].concat())
    }
}

mod hooks {
    //! Test-only views and switches (public under `test-hooks`; the crate's own otherwise).
    #![cfg_attr(not(feature = "test-hooks"), allow(dead_code))]
    use ark_bls12_381::Fr;

    /// One transcript: its init string, its absorbs and its state after each absorb and after the challenge.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Record {
        pub init: &'static str,
        pub absorbs: Vec<(&'static str, Vec<u8>)>,
        pub states: Vec<[u8; 32]>,
        /// The challenge `e` drawn from the last state (review Z-23: pinned beside `stAfterChallenge`).
        pub e: Option<Fr>,
    }

    /// One logged secret: which link or PoK used it, the commitment's role, its coordinate (ZAP-0068's names), its value.
    #[derive(Clone, Copy, Debug)]
    pub struct Draw {
        pub link: &'static str,
        pub role: u8,
        pub coord: &'static str,
        pub value: Fr,
    }

    /// A call's nonce log (ZAP-0068) and transcripts. The log of secret draws exists under `test-hooks` only: a product
    /// build keeps no copy of a nonce or a blinder (review Z-4).
    #[derive(Clone, Debug, Default)]
    pub struct Trace {
        #[cfg(feature = "test-hooks")]
        pub draws: Vec<Draw>,
        pub transcripts: Vec<Record>,
    }

    impl Trace {
        pub(crate) fn log(
            &mut self,
            link: &'static str,
            role: u8,
            coords: &[&'static str],
            values: &[Fr],
        ) {
            #[cfg(feature = "test-hooks")]
            for (coord, value) in coords.iter().zip(values) {
                self.draws.push(Draw {
                    link,
                    role,
                    coord,
                    value: *value,
                });
            }
            #[cfg(not(feature = "test-hooks"))]
            let _ = (link, role, coords, values);
        }
    }

    /// The fixtures' forgeries: each replaces one value the call would use.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Forge {
        /// Condition 4: the linked value (the deposit's `C_out` side, the credit's `cW` / `cWa`, the link's `cA`) and
        /// its Σ, while the circuit, `cCp` and the PoK keep the witness's.
        pub sigma_value: Option<Fr>,
        /// `cW = w′·G + s·Y_rcpt`.
        pub c_w: Option<Fr>,
        /// `dW = s′·G`.
        pub d_w: Option<Fr>,
        /// `cWa = w′·G + t_w·Y_a`.
        pub c_wa: Option<Fr>,
        /// `dWa = t_w′·G`.
        pub d_wa: Option<Fr>,
        /// `cWa2 = w′·G + t_w·Y_c`.
        pub c_wa2: Option<Fr>,
        /// `cA = label′·G + t·Y_a`.
        pub c_a: Option<Fr>,
        /// `dA = t′·G`.
        pub d_a: Option<Fr>,
        /// `forgedCpOnPublicRow`: the first column also carries `δ` on `nf`'s row, the public `nf` shifted by `−δ`.
        pub cp_on_nf: Option<Fr>,
        /// The second auditor's key let through whatever it is.
        pub any_second_key: bool,
        /// `t_w`, `k_w` and `k_t` themselves, in every point and response they enter.
        pub t_w: Option<Fr>,
        pub k_w: Option<Fr>,
        pub k_t: Option<Fr>,
        /// `a4 = x·G` where the state's copy is absent, absorbed as it is.
        pub a4: Option<Fr>,
    }

    /// The refusals of a credit with a second auditor by its points alone (SAU-0011, SAU-0013): no line shows what each names.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum CreditRule {
        /// `Y_c` is a key, its word's, and no party's.
        SecondKey,
        /// `dWa = O`.
        DWaZero,
        /// `cWa2 = O`.
        CWa2Zero,
        /// `a3 = O`.
        A3Zero,
        /// `a6 = O`.
        A6Zero,
        /// `a4` is a point exactly with the state's copy.
        A4Presence,
    }

    /// A link's equations, numbered as the verifier checks them.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Link {
        /// 1 `C_out`, 2 `cCp`.
        Deposit,
        /// 1 `cW`, 2 `dW`, 3 `cWa`, 4 `dWa`, 5 `cCpW`, 6 `cWa2` (with a second auditor).
        Credit,
        /// 1 `cA`, 2 `dA`, 3 `cCp`.
        Auditor,
    }

    /// The reference verifier without the Σ links, the PoKs, or one equation.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Skip {
        pub sigma: bool,
        pub pok: bool,
        pub eq: Option<(Link, u8)>,
        pub rule: Option<CreditRule>,
    }

    impl Skip {
        pub(crate) fn eq_of(&self, l: Link) -> Option<u8> {
            self.eq.filter(|(x, _)| *x == l).map(|(_, n)| n)
        }
    }
}

#[cfg(feature = "test-hooks")]
pub use hooks::{CreditRule, Draw, Forge, Link, Record, Skip, Trace};
#[cfg(not(feature = "test-hooks"))]
use hooks::{CreditRule, Forge, Link, Skip};
#[cfg(not(feature = "test-hooks"))]
pub(crate) use hooks::{Record, Trace};

struct Transcript {
    st: [u8; 32],
    rec: Record,
}

impl Transcript {
    fn new(init: &'static str) -> Transcript {
        Transcript {
            st: keccak(init.as_bytes()),
            rec: Record {
                init,
                absorbs: vec![],
                states: vec![],
                e: None,
            },
        }
    }

    fn step(&mut self, kind: u8, label: &str, data: Option<&[u8]>) {
        let mut b = self.st.to_vec();
        b.push(kind);
        b.push(label.len() as u8);
        b.extend(label.as_bytes());
        if let Some(d) = data {
            b.extend((d.len() as u32).to_be_bytes());
            b.extend(d);
        }
        self.st = keccak(&b);
        self.rec.states.push(self.st);
    }

    fn absorb(&mut self, label: &'static str, data: Vec<u8>) {
        self.step(0x00, label, Some(&data));
        self.rec.absorbs.push((label, data));
    }

    fn challenge(&mut self) -> Result<Fr, SigmaError> {
        self.step(0x01, "e", None);
        let wide = [
            keccak(&[&self.st[..], &[2]].concat()),
            keccak(&[&self.st[..], &[3]].concat()),
        ]
        .concat();
        let e = Fr::from_be_bytes_mod_order(&wide);
        self.rec.e = Some(e);
        nonzero(e)
    }
}

/// The shared challenge check: `e ≠ 0` (ZAP-0036).
fn nonzero(e: Fr) -> Result<Fr, SigmaError> {
    if e.is_zero() {
        return Err(SigmaError::ZeroChallenge);
    }
    Ok(e)
}

/// Test only: the shared challenge check on its own (the transcript KATs stay on the production derivation).
#[cfg(feature = "test-hooks")]
pub fn challenge_nonzero(e: Fr) -> Result<Fr, SigmaError> {
    nonzero(e)
}

pub(crate) type Items = Vec<(&'static str, Vec<u8>)>;

/// A transcript over `init`: the chain words, the statement digest's unreduced 32 bytes, `items`, then `e`.
pub(crate) fn run(
    init: &'static str,
    d: &Domain,
    stmt: &[u8; 32],
    items: Items,
) -> (Result<Fr, SigmaError>, Record) {
    let mut t = Transcript::new(init);
    t.absorb("chainUid", d.chain_uid.to_vec());
    t.absorb("chainid", u256(d.chain_id).to_vec());
    t.absorb("token", d.token.to_vec());
    t.absorb("stmt", stmt.to_vec());
    for (label, data) in items {
        t.absorb(label, data);
    }
    let e = t.challenge();
    (e, t.rec)
}

/// The state after the four header absorbs, per init string (`SIGMA`, `AUDIT`, `CREDIT`, `OPENING`): the transcript
/// KAT the wasm32 smoke runs.
pub fn header_states(d: &Domain, stmt: &[u8; 32]) -> [[u8; 32]; 4] {
    [INIT_SIGMA, INIT_AUDIT, INIT_CREDIT, INIT_OPENING]
        .map(|init| run(init, d, stmt, vec![]).1.states[3])
}

#[cfg(feature = "test-hooks")]
thread_local! {
    static NO_SEED: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// Test only: whether the operating system's generator fails on this thread.
#[cfg(feature = "test-hooks")]
pub fn fail_os_seed(on: bool) {
    NO_SEED.with(|x| x.set(on));
}

/// Fresh seed bytes from the operating system's generator, in storage wiped on drop (review CX3 C-2).
pub(crate) fn os_seed() -> Result<zeroize::Zeroizing<[u8; 32]>, SigmaError> {
    #[cfg(feature = "test-hooks")]
    if NO_SEED.with(core::cell::Cell::get) {
        return Err(SigmaError::Rng);
    }
    let mut s = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut s[..]).map_err(|_| SigmaError::Rng)?;
    Ok(s)
}

/// One seed per call (P6): the PLONK blinding's generator, and from its first 32 bytes the generator of every other
/// draw.
pub(crate) fn rngs(seed: &mut [u8; 32]) -> Result<(ChaCha20Rng, ChaCha20Rng), SigmaError> {
    let mut plonk_rng = ChaCha20Rng::from_seed(*seed);
    zeroize::Zeroize::zeroize(seed);
    let mut s = [0u8; 32];
    plonk_rng.fill_bytes(&mut s);
    let draws = ChaCha20Rng::from_seed(s);
    zeroize::Zeroize::zeroize(&mut s);
    Ok((plonk_rng, draws))
}

/// The committing proof with the call's blinders; the prover's commitments must be the call's.
pub(crate) fn prove_cp(
    rng: &mut ChaCha20Rng,
    pk: &ProvingKey,
    mut c: jf_relation::PlonkCircuit<Fr>,
    mut cm: Vec<Committed>,
    blinders: &[(Fr, Fr)],
    ccps: &[G1Affine],
    cheat: Option<plonk::CpCheat>,
) -> Result<Proof, SigmaError> {
    let out = plonk::prove_blinded(rng, pk, &c, &cm, blinders, cheat);
    // the assignment and the committed values wiped on every path, the openings' blinders too (review Z-4)
    plonk::wipe(&mut c, &mut cm);
    // the openings' blinders wiped when `op` drops, on every path (review CX2 C-3)
    let (proof, op) = out.map_err(|_| SigmaError::Prover)?;
    let same = op.iter().map(|o| o.ccp).eq(ccps.iter().copied());
    same.then_some(proof).ok_or(SigmaError::Prover)
}

// ---- the opening PoK (ZAP-0067) ----

/// `ZetherPoolOpeningPok {G1 a; uint256 zV; uint256 zR0; uint256 zR1;}`, 224 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpeningPok {
    pub a: G1Affine,
    pub z_v: Fr,
    pub z_r0: Fr,
    pub z_r1: Fr,
}

impl OpeningPok {
    pub fn to_bytes(&self) -> [u8; 224] {
        let mut b = [0u8; 224];
        b[..128].copy_from_slice(&g1_bytes(&self.a));
        for (i, z) in [self.z_v, self.z_r0, self.z_r1].iter().enumerate() {
            b[128 + 32 * i..160 + 32 * i].copy_from_slice(&fr_bytes(z));
        }
        b
    }

    /// ZAP-0036: the point's encoding, curve, subgroup and not `O`; every scalar `< r`.
    pub fn from_bytes(b: &[u8; 224]) -> Result<OpeningPok, SigmaError> {
        let a = g1_from_bytes(b[..128].try_into().expect("128"))
            .map_err(|_| SigmaError::BadOpeningPok)?;
        let z = |i: usize| {
            fr_from_be32(b[128 + 32 * i..160 + 32 * i].try_into().expect("32"))
                .ok_or(SigmaError::BadOpeningPok)
        };
        Ok(OpeningPok {
            a,
            z_v: z(0)?,
            z_r0: z(1)?,
            z_r1: z(2)?,
        })
    }
}

fn pok_items(role: u8, proof: &[u8], b: &Bases, ccp: &G1Affine, a: &G1Affine) -> Items {
    vec![
        ("role", vec![role]),
        ("proof", keccak(proof).to_vec()),
        ("B1", pt(&b.0)),
        ("B2", pt(&b.1)),
        ("B3", pt(&b.2)),
        ("cCp", pt(ccp)),
        ("a", pt(a)),
    ]
}

/// The PoK of `(u, r_0, r_1)` under the nonces `k = (k_u, k_0, k_1)`, which the caller draws fresh (never the link's).
#[allow(clippy::too_many_arguments)]
pub(crate) fn pok_prove(
    d: &Domain,
    stmt: &[u8; 32],
    role: u8,
    proof: &[u8],
    b: &Bases,
    ccp: &G1Affine,
    (u, r0, r1): (Fr, Fr, Fr),
    k: [Fr; 3],
    tr: &mut Trace,
) -> Result<OpeningPok, SigmaError> {
    tr.log("PoK", role, &["k_u", "k_0", "k_1"], &k);
    let a = lca(&[b.0, b.1, b.2], &k);
    let (e, rec) = run(INIT_OPENING, d, stmt, pok_items(role, proof, b, ccp, &a));
    tr.transcripts.push(rec);
    let e = e?;
    Ok(OpeningPok {
        a,
        z_v: k[0] + e * u,
        z_r0: k[1] + e * r0,
        z_r1: k[2] + e * r1,
    })
}

/// The reference PoK verifier: `zV·B_1 + zR0·B_2 + zR1·B_3 == a + e·cCp`, `e ≠ 0`, `cCp ≠ O` (ZAP-0067).
pub fn verify_pok(
    d: &Domain,
    stmt: &[u8; 32],
    role: u8,
    proof: &[u8],
    b: &Bases,
    ccp: G1Affine,
    pok: &OpeningPok,
) -> Result<(), SigmaError> {
    if ccp.is_zero() {
        return Err(SigmaError::BadOpeningPok);
    }
    let (e, _) = run(
        INIT_OPENING,
        d,
        stmt,
        pok_items(role, proof, b, &ccp, &pok.a),
    );
    let e = e.map_err(|_| SigmaError::BadOpeningPok)?;
    (lc(&[b.0, b.1, b.2], &[pok.z_v, pok.z_r0, pok.z_r1]) == rhs(pok.a, e, ccp))
        .then_some(())
        .ok_or(SigmaError::BadOpeningPok)
}

// ---- the deposit (ZAP-0029, ZAP-0039) ----

/// The deposit's statement: its digest `D` (ZAP-0015, the typed `ZetherPoolDepositHiddenStatement`; P2), the sink key,
/// the transfer's `C_out = v·G + s·H_pool` and `D_out`, the label, the depositor UA and `entryRef`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DepositStmt {
    pub domain: Domain,
    pub digest: [u8; 32],
    pub h_pool: G1Affine,
    pub c_out: G1Affine,
    pub d_out: G1Affine,
    pub label: Fr,
    pub depositor: [u8; 32],
    pub entry_ref: [u8; 32],
}

/// ZAP-0039's Σ with the opening PoK of `cCp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DepositSigma {
    pub a1: G1Affine,
    pub a2: G1Affine,
    pub z_v: Fr,
    pub z_s: Fr,
    pub z_r0: Fr,
    pub z_r1: Fr,
    pub pok: OpeningPok,
}

/// The deposit call's output: the leaf, the proof (2,016 B), `cCp` and the Σ.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositProof {
    pub leaf: Fr,
    pub proof: Proof,
    pub ccp: G1Affine,
    pub sigma: DepositSigma,
}

fn deposit_items(
    st: &DepositStmt,
    b: &Bases,
    ccp: &G1Affine,
    leaf: Fr,
    a1: &G1Affine,
    a2: &G1Affine,
) -> Items {
    vec![
        ("G", pt(&gen())),
        ("H_pool", pt(&st.h_pool)),
        ("B1", pt(&b.0)),
        ("B2", pt(&b.1)),
        ("B3", pt(&b.2)),
        ("C_out", pt(&st.c_out)),
        ("D_out", pt(&st.d_out)),
        ("cCp", pt(ccp)),
        ("leaf", fr_bytes(&leaf).to_vec()),
        ("label", fr_bytes(&st.label).to_vec()),
        ("depositor", st.depositor.to_vec()),
        ("entryRef", st.entry_ref.to_vec()),
        ("a1", pt(a1)),
        ("a2", pt(a2)),
    ]
}

/// Circuit 18's key and the statement's points: on the curve, in the subgroup, not `O` (ZAP-0036).
fn deposit_points_ok(pk: &ProvingKey, st: &DepositStmt) -> Result<(), SigmaError> {
    key_is(pk.vk.circuit_id(), 18)?;
    key_ok(&st.h_pool, "H_pool: O or off the subgroup")?;
    key_ok(&st.c_out, "C_out: O or off the subgroup")?;
    key_ok(&st.d_out, "D_out: O or off the subgroup")?;
    Ok(())
}

fn deposit_call(
    pk: &ProvingKey,
    st: &DepositStmt,
    wit: DepositWit,
    s: Fr,
    seed: &mut [u8; 32],
    forge: Forge,
) -> Result<(DepositProof, Trace), SigmaError> {
    deposit_points_ok(pk, st)?;
    let (mut plonk_rng, mut rng) = rngs(seed)?;
    let mut tr = Trace::default();
    let b = match pk.vk.cp_bases[..] {
        [b] => b,
        _ => return Err(SigmaError::Input("a deposit key commits one value")),
    };
    let v = Fr::from(wit.v);
    let leaf = note::leaf(wit.v, st.label, wit.p);
    let (r0, r1) = (Fr::rand(&mut rng), Fr::rand(&mut rng));
    tr.log("CP", 1, &["r_0", "r_1"], &[r0, r1]);
    let ccp = cp::commit(v, r0, r1, &b);
    let public = DepositPublic {
        leaf,
        label: st.label,
        ctx: Fr::from_be_bytes_mod_order(&st.digest),
    };
    let (c, cm) = deposit::build(&public, Some(wit)).map_err(|_| SigmaError::Prover)?;
    let proof = prove_cp(&mut plonk_rng, pk, c, vec![cm], &[(r0, r1)], &[ccp], None)?;
    // ZAP-0039 over the linked value (the witness's, but in a condition-4 fixture)
    let vl = forge.sigma_value.unwrap_or(v);
    let (kv, ks, k0, k1) = (
        Fr::rand(&mut rng),
        Fr::rand(&mut rng),
        Fr::rand(&mut rng),
        Fr::rand(&mut rng),
    );
    tr.log(
        "deposit Σ",
        1,
        &["k_v", "k_s", "k_0", "k_1"],
        &[kv, ks, k0, k1],
    );
    let a1 = lca(&[gen(), st.h_pool], &[kv, ks]);
    let a2 = lca(&[b.0, b.1, b.2], &[kv, k0, k1]);
    let (e, rec) = run(
        INIT_SIGMA,
        &st.domain,
        &st.digest,
        deposit_items(st, &b, &ccp, leaf, &a1, &a2),
    );
    tr.transcripts.push(rec);
    let e = e?;
    // ZAP-0067, its own nonces
    let ku = Fr::rand(&mut rng);
    let (q0, q1) = (Fr::rand(&mut rng), Fr::rand(&mut rng));
    let pok = pok_prove(
        &st.domain,
        &st.digest,
        1,
        &proof.to_bytes(),
        &b,
        &ccp,
        (v, r0, r1),
        [ku, q0, q1],
        &mut tr,
    )?;
    let sigma = DepositSigma {
        a1,
        a2,
        z_v: kv + e * vl,
        z_s: ks + e * s,
        z_r0: k0 + e * r0,
        z_r1: k1 + e * r1,
        pok,
    };
    Ok((
        DepositProof {
            leaf,
            proof,
            ccp,
            sigma,
        },
        tr,
    ))
}

/// P1's deposit entry (circuit 18): `wit` the note's `v` and `p`, `s` the transfer's own opening of `C_out` (its
/// blinding under `H_pool`), `D` in the statement. An opening that is not `(C_out, D_out)`'s is refused before
/// proving (the test path keeps it for the published negatives).
pub fn prove_deposit(
    pk: &ProvingKey,
    st: &DepositStmt,
    wit: DepositWit,
    s: Fr,
) -> Result<DepositProof, SigmaError> {
    // the points first, before any arithmetic with the opening (review CX2 C-2)
    deposit_points_ok(pk, st)?;
    // the transfer's opening (review Z-11): `C_out = v·G + s·H_pool`, `D_out = s·G`, else the Σ would not verify
    if (gen() * Fr::from(wit.v) + st.h_pool * s).into_affine() != st.c_out
        || (gen() * s).into_affine() != st.d_out
    {
        return Err(SigmaError::Input("C_out, D_out: not opened by (v, s)"));
    }
    Ok(deposit_call(pk, st, wit, s, &mut *os_seed()?, Forge::default())?.0)
}

/// Test only: the deposit entry with its trace, from `seed` (P6) or fresh, with a forgery.
#[cfg(feature = "test-hooks")]
pub fn prove_deposit_traced(
    pk: &ProvingKey,
    st: &DepositStmt,
    wit: DepositWit,
    s: Fr,
    seed: Option<[u8; 32]>,
    forge: Forge,
) -> Result<(DepositProof, Trace), SigmaError> {
    let mut seed = match seed {
        Some(x) => zeroize::Zeroizing::new(x),
        None => os_seed()?,
    };
    deposit_call(pk, st, wit, s, &mut seed, forge)
}

fn deposit_verify(
    vk: &VerifyingKey,
    st: &DepositStmt,
    out: &DepositProof,
    skip: Skip,
) -> Result<(), SigmaError> {
    key_is(vk.circuit_id(), 18)?;
    let b = match vk.cp_bases[..] {
        [b] => b,
        _ => return Err(SigmaError::BadProof),
    };
    let ctx = Fr::from_be_bytes_mod_order(&st.digest);
    if !plonk::verify_any(vk, &[out.leaf, st.label, ctx], &[out.ccp], &out.proof) {
        return Err(SigmaError::BadProof);
    }
    if !skip.sigma {
        let s = &out.sigma;
        if out.ccp.is_zero() {
            return Err(SigmaError::BadSigma);
        }
        let (e, _) = run(
            INIT_SIGMA,
            &st.domain,
            &st.digest,
            deposit_items(st, &b, &out.ccp, out.leaf, &s.a1, &s.a2),
        );
        let e = e.map_err(|_| SigmaError::BadSigma)?;
        let eqs = [
            lc(&[gen(), st.h_pool], &[s.z_v, s.z_s]) == rhs(s.a1, e, st.c_out),
            lc(&[b.0, b.1, b.2], &[s.z_v, s.z_r0, s.z_r1]) == rhs(s.a2, e, out.ccp),
        ];
        if !holds(&eqs, skip.eq_of(Link::Deposit)) {
            return Err(SigmaError::BadSigma);
        }
    }
    if !skip.pok {
        verify_pok(
            &st.domain,
            &st.digest,
            1,
            &out.proof.to_bytes(),
            &b,
            out.ccp,
            &out.sigma.pok,
        )?;
    }
    Ok(())
}

/// The reference deposit verifier: the proof with `ctx = D mod r` (`BadProof`), the Σ link (`BadSigma`), the opening
/// PoK (`BadOpeningPok`).
pub fn verify_deposit(
    vk: &VerifyingKey,
    st: &DepositStmt,
    out: &DepositProof,
) -> Result<(), SigmaError> {
    deposit_verify(vk, st, out, Skip::default())
}

/// Test only: the reference deposit verifier with the checks `skip` names dropped.
#[cfg(feature = "test-hooks")]
pub fn verify_deposit_skipping(
    vk: &VerifyingKey,
    st: &DepositStmt,
    out: &DepositProof,
    skip: Skip,
) -> Result<(), SigmaError> {
    deposit_verify(vk, st, out, skip)
}

// ---- the deposit in bytes (zether-pool L3 Task 16; ZAP-0074: `ua-rs` and this crate exchange bytes only) ----

/// [`DepositStmt`] in bytes: each point in ZAP-0036's 128-byte G1, each word big-endian.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DepositStmtBytes {
    pub domain: Domain,
    pub digest: [u8; 32],
    pub h_pool: [u8; 128],
    pub c_out: [u8; 128],
    pub d_out: [u8; 128],
    pub label: [u8; 32],
    pub depositor: [u8; 32],
    pub entry_ref: [u8; 32],
}

/// [`DepositProof`] in bytes: the leaf, the proof (ZAP-0070), `cCp` and the Σ link with its opening PoK
/// (`ZetherPoolSigma`'s fields).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositBytes {
    pub leaf: [u8; 32],
    pub proof: Vec<u8>,
    pub ccp: [u8; 128],
    pub a1: [u8; 128],
    pub a2: [u8; 128],
    pub z_v: [u8; 32],
    pub z_s: [u8; 32],
    pub z_r0: [u8; 32],
    pub z_r1: [u8; 32],
    pub pok: [u8; 224],
}

/// A proof's decoding refusal (review F-5: a word `>= r` named apart from a point).
pub(crate) fn proof_err(c: crate::strict::Check) -> SigmaError {
    SigmaError::Input(match c {
        crate::strict::Check::Scalar => "proof: a scalar",
        _ => "proof: a point",
    })
}

pub(crate) fn g1_in(b: &[u8; 128], name: &'static str) -> Result<G1Affine, SigmaError> {
    g1_from_bytes(b).map_err(|_| SigmaError::Input(name))
}

pub(crate) fn fr_in(b: &[u8; 32], name: &'static str) -> Result<Fr, SigmaError> {
    fr_from_be32(b).ok_or(SigmaError::Input(name))
}

impl DepositStmtBytes {
    /// ZAP-0036's decoding of every point, the label `< r`.
    pub fn parse(&self) -> Result<DepositStmt, SigmaError> {
        Ok(DepositStmt {
            domain: self.domain,
            digest: self.digest,
            h_pool: g1_in(&self.h_pool, "H_pool")?,
            c_out: g1_in(&self.c_out, "C_out")?,
            d_out: g1_in(&self.d_out, "D_out")?,
            label: fr_in(&self.label, "label")?,
            depositor: self.depositor,
            entry_ref: self.entry_ref,
        })
    }
}

impl DepositBytes {
    fn of(o: &DepositProof) -> DepositBytes {
        let s = &o.sigma;
        DepositBytes {
            leaf: fr_bytes(&o.leaf),
            proof: o.proof.to_bytes(),
            ccp: g1_bytes(&o.ccp),
            a1: g1_bytes(&s.a1),
            a2: g1_bytes(&s.a2),
            z_v: fr_bytes(&s.z_v),
            z_s: fr_bytes(&s.z_s),
            z_r0: fr_bytes(&s.z_r0),
            z_r1: fr_bytes(&s.z_r1),
            pok: s.pok.to_bytes(),
        }
    }

    /// The length (one committed value), every point and every scalar as ZAP-0036 reads them.
    pub fn parse(&self) -> Result<DepositProof, SigmaError> {
        if self.proof.len() != crate::strict::proof_len(1) {
            return Err(SigmaError::Input("proof: length"));
        }
        Ok(DepositProof {
            leaf: fr_in(&self.leaf, "leaf")?,
            proof: crate::strict::proof_canonical(&self.proof).map_err(proof_err)?,
            ccp: g1_in(&self.ccp, "cCp")?,
            sigma: DepositSigma {
                a1: g1_in(&self.a1, "a1")?,
                a2: g1_in(&self.a2, "a2")?,
                z_v: fr_in(&self.z_v, "zV")?,
                z_s: fr_in(&self.z_s, "zS")?,
                z_r0: fr_in(&self.z_r0, "zR0")?,
                z_r1: fr_in(&self.z_r1, "zR1")?,
                pok: OpeningPok::from_bytes(&self.pok)?,
            },
        })
    }
}

/// [`prove_deposit`] in bytes: `p` the note's right pair and `s` the transfer's opening, each a word `< r`.
pub fn prove_deposit_bytes(
    pk: &ProvingKey,
    st: &DepositStmtBytes,
    v: u64,
    p: &[u8; 32],
    s: &[u8; 32],
) -> Result<DepositBytes, SigmaError> {
    let wit = DepositWit {
        v,
        p: fr_in(p, "p")?,
    };
    let o = prove_deposit(pk, &st.parse()?, wit, fr_in(s, "s")?)?;
    Ok(DepositBytes::of(&o))
}

/// Test only: [`prove_deposit_bytes`] from `seed` (P6), the witness's value `v`; `sigma_value` the condition-4 forgery
/// (the Σ over another value, the opening not checked), as the generator's entry rows.
#[cfg(feature = "test-hooks")]
pub fn prove_deposit_bytes_seeded(
    pk: &ProvingKey,
    st: &DepositStmtBytes,
    v: u64,
    p: &[u8; 32],
    s: &[u8; 32],
    seed: [u8; 32],
    sigma_value: Option<u64>,
) -> Result<DepositBytes, SigmaError> {
    let wit = DepositWit {
        v,
        p: fr_in(p, "p")?,
    };
    let forge = Forge {
        sigma_value: sigma_value.map(Fr::from),
        ..Forge::default()
    };
    let (o, _) = prove_deposit_traced(pk, &st.parse()?, wit, fr_in(s, "s")?, Some(seed), forge)?;
    Ok(DepositBytes::of(&o))
}

/// [`verify_deposit`] in bytes, after ZAP-0036's decoding of both (a decoding refusal is `Input`).
pub fn verify_deposit_bytes(
    vk: &VerifyingKey,
    st: &DepositStmtBytes,
    out: &DepositBytes,
) -> Result<(), SigmaError> {
    verify_deposit(vk, &st.parse()?, &out.parse()?)
}

// ---- the committing withdraws (ZAP-0030, ZAP-0064, ZAP-0040, ZAP-0065) ----

/// A committing withdraw's statement: the fields of `ZetherPoolWithdraw` / `ZetherPoolWithdrawHidden` the witness does
/// not give (`leg` read on the public-amount variants), `poolId`, the delivery record's hash, the recipient's key
/// `Y_rcpt` (hidden), the auditor key `Y_a` and its epoch, and whether the credit carries the auditor copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WithdrawStmt {
    pub domain: Domain,
    pub pool_id: Fr,
    pub leg: u8,
    pub recipient: [u8; 32],
    pub relayer: [u8; 32],
    pub fee: u64,
    pub valid_until: u64,
    pub delivery_hash: [u8; 32],
    pub y_rcpt: G1Affine,
    pub y_a: Option<G1Affine>,
    pub key_epoch: u64,
    pub credit_copy: bool,
}

/// `ZetherPoolCredit {cW, dW, cWa, dWa, cCpW}` (ZAP-0065).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Credit {
    pub c_w: G1Affine,
    pub d_w: G1Affine,
    pub c_wa: G1Affine,
    pub d_wa: G1Affine,
    pub ccp_w: G1Affine,
}

/// `ZetherPoolCreditSigma` (ZAP-0065): `a1 … a5`, the responses, the opening PoK of `cCpW`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreditSigma {
    pub a: [G1Affine; 5],
    pub z_w: Fr,
    pub z_s: Fr,
    pub z_t: Fr,
    pub z_r0: Fr,
    pub z_r1: Fr,
    pub pok: OpeningPok,
}

/// The second auditor of a hidden withdraw (SAU-0013, SAU-0033) and the reference it is paid under: what its statement holds
/// beside a [`WithdrawStmt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecondAuditor {
    pub y_c: G1Affine,
    /// The UA the statement names; `y_c` must be its key.
    pub ua: [u8; 32],
    /// 0 for none (SAU-0041).
    pub pay_id: [u8; 32],
}

impl SecondAuditor {
    fn check(&self, parties: &[G1Affine]) -> Result<(), SigmaError> {
        second_key(&self.y_c, &self.ua, parties)
    }
}

/// SAU-0011: the second auditor's key is a key, its word's, and neither a party's nor the state's auditor's.
pub(crate) fn second_key(
    y_c: &G1Affine,
    ua: &[u8; 32],
    parties: &[G1Affine],
) -> Result<(), SigmaError> {
    key_ok(y_c, "Y_c: O or off the subgroup")?;
    if zether_ua(y_c) != *ua {
        return Err(SigmaError::Input("secondAuditorUA: not the UA of Y_c"));
    }
    if parties.contains(y_c) {
        return Err(SigmaError::Input(
            "SecondAuditorAsParty: Y_c is a party's or the state's auditor's key",
        ));
    }
    Ok(())
}

/// What a second auditor adds to the credit and its Σ link (SAU-0013): `cWa2 = w·G + t_w·Y_c`, `a6 = k_w·G + k_t·Y_c`. With it
/// `dWa`, `a3` and `zT` are there without the state's copy too, and that copy's presence is read from `cWa` alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecondCopy {
    pub c_wa2: G1Affine,
    pub a6: G1Affine,
}

/// `ZetherPoolAuditorLink` (ZAP-0040).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditorLink {
    pub c_a: G1Affine,
    pub d_a: G1Affine,
    pub ccp: G1Affine,
    pub a1: G1Affine,
    pub a2: G1Affine,
    pub a3: G1Affine,
    pub z_l: Fr,
    pub z_t: Fr,
    pub z_r0: Fr,
    pub z_r1: Fr,
    pub pok: OpeningPok,
}

/// The withdraw call's output: the public values (`ctx = digest mod r` in place), the digest, the proof, the credit
/// with its Σ (hidden) and the auditor link (linked).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithdrawProof {
    pub public: WithdrawPublic,
    pub digest: [u8; 32],
    pub proof: Proof,
    pub credit: Option<(Credit, CreditSigma)>,
    pub link: Option<AuditorLink>,
}

fn root_of(mut cur: Fr, path: &[Fr; DEPTH], index: u32) -> Fr {
    for (h, s) in path.iter().enumerate() {
        cur = if (index >> h) & 1 == 1 {
            hash2(tag::NODE, *s, cur)
        } else {
            hash2(tag::NODE, cur, *s)
        };
    }
    cur
}

/// The public values the relation computes from the witness (ZAP-0030, ZAP-0033, ZAP-0064); `ctx` left 0.
pub fn publics(
    var: Variant,
    st: &WithdrawStmt,
    wit: &WithdrawWit,
) -> Result<WithdrawPublic, SigmaError> {
    let a = note::owner(note::ivk(note::ak(wit.ask), wit.nk), wit.d);
    let note_leaf = note::leaf(
        wit.v,
        wit.label,
        note::pair_right(var.creator && wit.passed, a, wit.rho),
    );
    let change = wit
        .v
        .checked_sub(wit.w)
        .and_then(|x| x.checked_sub(st.fee))
        .ok_or(SigmaError::Input("v < w + fee"))?;
    let (nf, p2, nsec) = if var.creator {
        let owner2 = if wit.x { wit.a2 } else { a };
        let rho2 = if wit.passed {
            note::rho_next(wit.rho)
        } else {
            wit.rho2_free
        };
        (
            note::nf_creator(wit.rho, wit.index, st.pool_id),
            note::pair_right(wit.passed || wit.x, owner2, rho2),
            wit.rho,
        )
    } else {
        (
            note::nf_lineage(wit.nk, wit.index, st.pool_id),
            note::pair_right(false, a, wit.rho2),
            wit.nk,
        )
    };
    let change_leaf = note::leaf(change, wit.label, p2);
    Ok(WithdrawPublic {
        root: root_of(note_leaf, &wit.path, wit.index),
        nf,
        change_leaf,
        w: if var.hidden {
            Fr::zero()
        } else {
            Fr::from(wit.w)
        },
        wmemo: if var.hidden {
            note::wmemo(wit.w, nsec, change_leaf)
        } else {
            Fr::zero()
        },
        fee: Fr::from(st.fee),
        ctx: Fr::zero(),
        pool_id: st.pool_id,
        asp_root: if var.association {
            root_of(note::assoc_leaf(wit.label), &wit.asp_path, wit.asp_index)
        } else {
            Fr::zero()
        },
    })
}

/// `auditorLinkHash = keccak256(abi.encode(cA, dA, cCp))`, zero when off (ZAP-0061).
pub(crate) fn auditor_link_hash(link: Option<[&G1Affine; 3]>) -> [u8; 32] {
    link.map_or([0; 32], |l| {
        keccak(&l.iter().flat_map(|x| g1_bytes(x)).collect::<Vec<_>>())
    })
}

/// ZAP-0019's `ZetherPoolWithdrawCtx` or ZAP-0061's `ZetherPoolWithdrawHiddenCtx` under the token's domain; with a second
/// auditor and its copy `cWa2` SAU-0033's `ZetherPoolWithdrawHiddenSecondAuditorCtx`, `creditHash` over the five points, then
/// `cWa2`.
fn digest_parts(
    var: Variant,
    st: &WithdrawStmt,
    p: &WithdrawPublic,
    credit: Option<&Credit>,
    link: Option<[&G1Affine; 3]>,
    second: Option<(&SecondAuditor, &G1Affine)>,
) -> Result<[u8; 32], SigmaError> {
    let asp = if var.association {
        fr_bytes(&p.asp_root)
    } else {
        [0; 32]
    };
    let link_hash = auditor_link_hash(link);
    let ctx = if var.hidden {
        let credit_hash = credit.map_or([0; 32], |c| {
            keccak(
                &[c.c_w, c.d_w, c.c_wa, c.d_wa, c.ccp_w]
                    .iter()
                    .chain(second.map(|s| s.1))
                    .flat_map(g1_bytes)
                    .collect::<Vec<_>>(),
            )
        });
        let (w_type, ctx_type) = match second {
            None => (HIDDEN_TYPE, HIDDEN_CTX_TYPE),
            Some(_) => (SECOND_TYPE, SECOND_CTX_TYPE),
        };
        let mut w = [
            keccak(w_type),
            st.domain.chain_uid,
            fr_bytes(&p.root),
            asp,
            fr_bytes(&p.nf),
            fr_bytes(&p.change_leaf),
            st.recipient,
            fr_bytes(&p.wmemo),
            st.relayer,
            u256(st.fee),
            u256(st.valid_until),
        ]
        .to_vec();
        w.extend(second.into_iter().flat_map(|(c, _)| [c.ua, c.pay_id]));
        let w = keccak(&w.concat());
        keccak(
            &[
                keccak(ctx_type),
                w,
                credit_hash,
                st.delivery_hash,
                link_hash,
            ]
            .concat(),
        )
    } else {
        // ZAP-0019's `uint64 amount`: a wider `w` is refused, never read by its low limb (review Z-22)
        let b = p.w.into_bigint().0;
        if b[1..].iter().any(|l| *l != 0) {
            return Err(SigmaError::Input("w: not a uint64"));
        }
        let amount = b[0];
        let w = keccak(
            &[
                keccak(WITHDRAW_TYPE),
                st.domain.chain_uid,
                fr_bytes(&p.root),
                asp,
                fr_bytes(&p.nf),
                fr_bytes(&p.change_leaf),
                u256(st.leg as u64),
                st.recipient,
                u256(amount),
                st.relayer,
                u256(st.fee),
                u256(st.valid_until),
            ]
            .concat(),
        );
        keccak(&[keccak(WITHDRAW_CTX_TYPE), w, st.delivery_hash, link_hash].concat())
    };
    Ok(st.domain.typed(ctx))
}

/// The withdraw's statement digest over `out`'s public values and points (ZAP-0019, ZAP-0061); a public `w ≥ 2^64` is
/// refused (`Input`).
pub fn withdraw_digest(
    var: Variant,
    st: &WithdrawStmt,
    out: &WithdrawProof,
) -> Result<[u8; 32], SigmaError> {
    digest_as(var, st, out, None)
}

fn digest_as(
    var: Variant,
    st: &WithdrawStmt,
    out: &WithdrawProof,
    second: Option<(&SecondAuditor, &SecondCopy)>,
) -> Result<[u8; 32], SigmaError> {
    digest_parts(
        var,
        st,
        &out.public,
        out.credit.as_ref().map(|c| &c.0),
        out.link.as_ref().map(|l| [&l.c_a, &l.d_a, &l.ccp]),
        second.map(|(c, x)| (c, &x.c_wa2)),
    )
}

#[allow(clippy::too_many_arguments)]
fn audit_items(
    st: &WithdrawStmt,
    ya: &G1Affine,
    b: &Bases,
    c_a: &G1Affine,
    d_a: &G1Affine,
    ccp: &G1Affine,
    a: [&G1Affine; 3],
) -> Items {
    vec![
        ("G", pt(&gen())),
        ("Y_a", pt(ya)),
        ("keyEpoch", st.key_epoch.to_be_bytes().to_vec()),
        ("B1", pt(&b.0)),
        ("B2", pt(&b.1)),
        ("B3", pt(&b.2)),
        ("cA", pt(c_a)),
        ("dA", pt(d_a)),
        ("cCp", pt(ccp)),
        ("a1", pt(a[0])),
        ("a2", pt(a[1])),
        ("a3", pt(a[2])),
    ]
}

/// `Y_a` is absorbed when the credit carries the auditor copy, else `O`. With a second auditor (SAU-0013) `Y_c` and its UA after
/// `keyEpoch`, `cWa2` after `dWa`, `a6` last.
fn credit_items(
    st: &WithdrawStmt,
    ya: &G1Affine,
    b: &Bases,
    c: &Credit,
    a: &[G1Affine; 5],
    second: Option<(&SecondAuditor, &SecondCopy)>,
) -> Items {
    let mut items = vec![
        ("G", pt(&gen())),
        ("Y_rcpt", pt(&st.y_rcpt)),
        ("recipient", st.recipient.to_vec()),
        ("Y_a", pt(ya)),
        ("keyEpoch", st.key_epoch.to_be_bytes().to_vec()),
        ("B1", pt(&b.0)),
        ("B2", pt(&b.1)),
        ("B3", pt(&b.2)),
        ("cW", pt(&c.c_w)),
        ("dW", pt(&c.d_w)),
        ("cWa", pt(&c.c_wa)),
        ("dWa", pt(&c.d_wa)),
        ("cCpW", pt(&c.ccp_w)),
        ("a1", pt(&a[0])),
        ("a2", pt(&a[1])),
        ("a3", pt(&a[2])),
        ("a4", pt(&a[3])),
        ("a5", pt(&a[4])),
    ];
    if let Some((c, x)) = second {
        let own = [("Y_c", pt(&c.y_c)), ("secondAuditorUA", c.ua.to_vec())];
        for (after, new) in [
            ("keyEpoch", &own[..]),
            ("dWa", &[("cWa2", pt(&x.c_wa2))]),
            ("a5", &[("a6", pt(&x.a6))]),
        ] {
            let at = items.iter().position(|i| i.0 == after).expect("a label") + 1;
            items.splice(at..at, new.iter().cloned());
        }
    }
    items
}

/// The auditor link's Σ (ZAP-0040) over `points = (cA, dA, cCp)` and the PoK of its `cCp` (role 3), each with its own fresh
/// nonces; `(t, label, linked)`: the copy's randomness, the committed label and the Σ's (the label but in a condition-4 fixture).
#[allow(clippy::too_many_arguments)]
pub(crate) fn audit_prove(
    st: &WithdrawStmt,
    b: &Bases,
    digest: &[u8; 32],
    proof: &[u8],
    (c_a, d_a, ccp): (G1Affine, G1Affine, G1Affine),
    (r0, r1): (Fr, Fr),
    (t, label, linked): (Fr, Fr, Fr),
    rng: &mut ChaCha20Rng,
    tr: &mut Trace,
) -> Result<AuditorLink, SigmaError> {
    let ya = st.y_a.ok_or(SigmaError::Input("no auditor key"))?;
    let (kl, kt, k0, k1) = (Fr::rand(rng), Fr::rand(rng), Fr::rand(rng), Fr::rand(rng));
    tr.log(
        "auditor Σ",
        3,
        &["k_l", "k_t", "k_0", "k_1"],
        &[kl, kt, k0, k1],
    );
    let (a1, a2, a3) = (
        lca(&[gen()], &[kt]),
        lca(&[gen(), ya], &[kl, kt]),
        lca(&[b.0, b.1, b.2], &[kl, k0, k1]),
    );
    let items = audit_items(st, &ya, b, &c_a, &d_a, &ccp, [&a1, &a2, &a3]);
    let (e, rec) = run(INIT_AUDIT, &st.domain, digest, items);
    tr.transcripts.push(rec);
    let e = e?;
    let ku_l = Fr::rand(rng);
    let (q0, q1) = (Fr::rand(rng), Fr::rand(rng));
    let pok = pok_prove(
        &st.domain,
        digest,
        3,
        proof,
        b,
        &ccp,
        (label, r0, r1),
        [ku_l, q0, q1],
        tr,
    )?;
    Ok(AuditorLink {
        c_a,
        d_a,
        ccp,
        a1,
        a2,
        a3,
        z_l: kl + e * linked,
        z_t: kt + e * t,
        z_r0: k0 + e * r0,
        z_r1: k1 + e * r1,
        pok,
    })
}

fn withdraw_call(
    pk: &ProvingKey,
    var: Variant,
    st: &WithdrawStmt,
    wit: WithdrawWit,
    second: Option<&SecondAuditor>,
    seed: &mut [u8; 32],
    forge: Forge,
) -> Result<(WithdrawProof, Option<SecondCopy>, Trace), SigmaError> {
    if second.is_some() && !var.hidden {
        return Err(SigmaError::Input(
            "circuitId: a second auditor takes a hidden withdraw's",
        ));
    }
    key_is(pk.vk.circuit_id(), var.id().id())?;
    let (mut plonk_rng, mut rng) = rngs(seed)?;
    let mut tr = Trace::default();
    let nb = var.hidden as usize + var.link as usize;
    if pk.vk.cp_bases.len() != nb {
        return Err(SigmaError::Input(
            "the key's committed values differ from the variant's",
        ));
    }
    let copy = var.hidden && st.credit_copy;
    let ya = match st.y_a {
        Some(y) => y,
        None if var.link || copy => return Err(SigmaError::Input("no auditor key")),
        None => G1Affine::zero(),
    };
    if var.hidden {
        key_ok(&st.y_rcpt, "Y_rcpt: O or off the subgroup")?;
    }
    if var.link || copy {
        key_ok(&ya, "Y_a: O or off the subgroup")?;
    }
    if let Some(c) = second.filter(|_| !forge.any_second_key) {
        // the state's auditor is a party of a payment that carries its copy (SAU-0004, SAU-0006)
        c.check(&[st.y_rcpt, ya][..1 + usize::from(copy)])?;
    }
    // t_w, dWa, a3 and zT serve either copy
    let own_t = copy || second.is_some();
    let honest = publics(var, st, &wit)?;
    let (g, w, o) = (gen(), Fr::from(wit.w), G1Affine::zero());

    // the commitments' blinders, the credit's s, t_w and the link's t (ZAP-0068): drawn before the digest
    // wiped on drop, its capacity fixed so no reallocation leaves a copy behind (review R2-2)
    let mut blinders = zeroize::Zeroizing::new(Vec::<(Fr, Fr)>::with_capacity(2));
    let mut ccps = vec![];
    let mut secrets = (Fr::zero(), Fr::zero(), Fr::zero());
    if var.hidden {
        let (r0w, r1w) = (Fr::rand(&mut rng), Fr::rand(&mut rng));
        tr.log("CP", 2, &["r_0", "r_1"], &[r0w, r1w]);
        blinders.push((r0w, r1w));
        ccps.push(cp::commit(w, r0w, r1w, &pk.vk.cp_bases[0]));
        secrets.0 = Fr::rand(&mut rng);
        tr.log("credit", 2, &["s"], &[secrets.0]);
        if own_t {
            secrets.1 = Fr::rand(&mut rng);
            tr.log("credit", 2, &["t_w"], &[secrets.1]);
            secrets.1 = forge.t_w.unwrap_or(secrets.1);
        }
    }
    if var.link {
        let (r0l, r1l) = (Fr::rand(&mut rng), Fr::rand(&mut rng));
        tr.log("CP", 3, &["r_0", "r_1"], &[r0l, r1l]);
        blinders.push((r0l, r1l));
        ccps.push(cp::commit(wit.label, r0l, r1l, &pk.vk.cp_bases[nb - 1]));
        secrets.2 = Fr::rand(&mut rng);
        tr.log("auditor", 3, &["t"], &[secrets.2]);
    }
    let (s, t_w, t) = secrets;
    let mut public = honest;
    #[cfg(feature = "test-hooks")]
    let cheat = match forge.cp_on_nf {
        Some(delta) if nb > 0 => {
            public.nf -= delta;
            let extra = plonk::lagrange_commit(pk, 1, delta).map_err(|_| SigmaError::Prover)?;
            ccps[0] = (ccps[0] + extra).into_affine();
            Some(plonk::CpCheat::OnPublicRow { input: 1, delta })
        }
        _ => None,
    };
    #[cfg(not(feature = "test-hooks"))]
    let cheat = None;
    let wl = forge.sigma_value.unwrap_or(w);
    let credit = var.hidden.then(|| Credit {
        c_w: lca(&[g, st.y_rcpt], &[forge.c_w.unwrap_or(wl), s]),
        d_w: lca(&[g], &[forge.d_w.unwrap_or(s)]),
        c_wa: if copy {
            lca(&[g, ya], &[forge.c_wa.unwrap_or(wl), t_w])
        } else {
            o
        },
        d_wa: if own_t {
            lca(&[g], &[forge.d_wa.unwrap_or(t_w)])
        } else {
            o
        },
        ccp_w: ccps[0],
    });
    let c_wa2 = second.map(|c| lca(&[g, c.y_c], &[forge.c_wa2.unwrap_or(wl), t_w]));
    let ll = forge.sigma_value.unwrap_or(wit.label);
    let link_pts = var.link.then(|| {
        (
            lca(&[g, ya], &[forge.c_a.unwrap_or(ll), t]),
            lca(&[g], &[forge.d_a.unwrap_or(t)]),
            ccps[nb - 1],
        )
    });

    // the digest over the final fields and points (P2), then the proof with ctx = digest mod r
    let digest = digest_parts(
        var,
        st,
        &public,
        credit.as_ref(),
        link_pts.as_ref().map(|l| [&l.0, &l.1, &l.2]),
        second.zip(c_wa2.as_ref()),
    )?;
    let ctx = Fr::from_be_bytes_mod_order(&digest);
    public.ctx = ctx;
    let (c, cm) = withdraw::build(var, &WithdrawPublic { ctx, ..honest }, Some(wit.clone()))
        .map_err(|_| SigmaError::Prover)?;
    let proof = prove_cp(&mut plonk_rng, pk, c, cm, &blinders, &ccps, cheat)?;
    let pb = proof.to_bytes();

    // the credit's Σ (ZAP-0065) and the PoK of cCpW (role 2)
    let mut copy2 = None;
    let credit = match credit {
        Some(cr) => {
            let b = pk.vk.cp_bases[0];
            let (r0, r1) = blinders[0];
            let (kw, ks, k0, k1) = (
                Fr::rand(&mut rng),
                Fr::rand(&mut rng),
                Fr::rand(&mut rng),
                Fr::rand(&mut rng),
            );
            tr.log(
                "credit Σ",
                2,
                &["k_w", "k_s", "k_0", "k_1"],
                &[kw, ks, k0, k1],
            );
            let kt = if own_t {
                Fr::rand(&mut rng)
            } else {
                Fr::zero()
            };
            if own_t {
                tr.log("credit Σ", 2, &["k_t"], &[kt]);
            }
            let (kw, kt) = (forge.k_w.unwrap_or(kw), forge.k_t.unwrap_or(kt));
            let a = [
                lca(&[g], &[ks]),
                lca(&[g, st.y_rcpt], &[kw, ks]),
                if own_t { lca(&[g], &[kt]) } else { o },
                if copy {
                    lca(&[g, ya], &[kw, kt])
                } else {
                    forge.a4.map_or(o, |x| lca(&[g], &[x]))
                },
                lca(&[b.0, b.1, b.2], &[kw, k0, k1]),
            ];
            let y = if copy { ya } else { o };
            if let (Some(c), Some(c_wa2)) = (second, c_wa2) {
                let a6 = lca(&[g, c.y_c], &[kw, kt]);
                copy2 = Some(SecondCopy { c_wa2, a6 });
            }
            let own = second.zip(copy2.as_ref());
            let (e, rec) = run(
                credit_init(second.is_some()),
                &st.domain,
                &digest,
                credit_items(st, &y, &b, &cr, &a, own),
            );
            tr.transcripts.push(rec);
            let e = e?;
            let ku_w = Fr::rand(&mut rng);
            let (q0, q1) = (Fr::rand(&mut rng), Fr::rand(&mut rng));
            let pok = pok_prove(
                &st.domain,
                &digest,
                2,
                &pb,
                &b,
                &cr.ccp_w,
                (w, r0, r1),
                [ku_w, q0, q1],
                &mut tr,
            )?;
            let sigma = CreditSigma {
                a,
                z_w: kw + e * wl,
                z_s: ks + e * s,
                z_t: if own_t { kt + e * t_w } else { Fr::zero() },
                z_r0: k0 + e * r0,
                z_r1: k1 + e * r1,
                pok,
            };
            Some((cr, sigma))
        }
        None => None,
    };

    let link = match link_pts {
        Some(points) => Some(audit_prove(
            st,
            &pk.vk.cp_bases[nb - 1],
            &digest,
            &pb,
            points,
            blinders[nb - 1],
            (t, wit.label, ll),
            &mut rng,
            &mut tr,
        )?),
        None => None,
    };
    let out = WithdrawProof {
        public,
        digest,
        proof,
        credit,
        link,
    };
    Ok((out, copy2, tr))
}

fn credit_init(second: bool) -> &'static str {
    if second {
        INIT_CREDIT_AUD2
    } else {
        INIT_CREDIT
    }
}

/// P1's withdraw entry, every variant (circuits 0–15): a hidden-amount withdraw (8–15), a public-amount one with the
/// auditor link (the odd 1–7), or one without a committed value (0, 2, 4, 6; review Z-21: its `ctx` is ZAP-0019's digest
/// with no link, computed here, never the caller's word).
pub fn prove_withdraw(
    pk: &ProvingKey,
    var: Variant,
    st: &WithdrawStmt,
    wit: WithdrawWit,
) -> Result<WithdrawProof, SigmaError> {
    if var.hidden {
        recipient_ok(st)?;
    }
    let mut seed = os_seed()?;
    Ok(withdraw_call(pk, var, st, wit, None, &mut seed, Forge::default())?.0)
}

/// Test only: the withdraw entry with its trace, from `seed` (P6) or fresh, with a forgery.
#[cfg(feature = "test-hooks")]
pub fn prove_withdraw_traced(
    pk: &ProvingKey,
    var: Variant,
    st: &WithdrawStmt,
    wit: WithdrawWit,
    seed: Option<[u8; 32]>,
    forge: Forge,
) -> Result<(WithdrawProof, Trace), SigmaError> {
    let mut seed = match seed {
        Some(x) => zeroize::Zeroizing::new(x),
        None => os_seed()?,
    };
    let (out, _, tr) = withdraw_call(pk, var, st, wit, None, &mut seed, forge)?;
    Ok((out, tr))
}

pub(crate) fn audit_ok(
    st: &WithdrawStmt,
    b: &Bases,
    digest: &[u8; 32],
    l: &AuditorLink,
    skip: Option<u8>,
) -> Result<(), SigmaError> {
    let ya = st.y_a.ok_or(SigmaError::BadAuditorLink)?;
    if l.d_a.is_zero() || l.ccp.is_zero() {
        return Err(SigmaError::BadAuditorLink);
    }
    let items = audit_items(st, &ya, b, &l.c_a, &l.d_a, &l.ccp, [&l.a1, &l.a2, &l.a3]);
    let (e, _) = run(INIT_AUDIT, &st.domain, digest, items);
    let e = e.map_err(|_| SigmaError::BadAuditorLink)?;
    let g = gen();
    let eqs = [
        lc(&[g, ya], &[l.z_l, l.z_t]) == rhs(l.a2, e, l.c_a),
        lc(&[g], &[l.z_t]) == rhs(l.a1, e, l.d_a),
        lc(&[b.0, b.1, b.2], &[l.z_l, l.z_r0, l.z_r1]) == rhs(l.a3, e, l.ccp),
    ];
    holds(&eqs, skip)
        .then_some(())
        .ok_or(SigmaError::BadAuditorLink)
}

fn credit_ok(
    st: &WithdrawStmt,
    b: &Bases,
    digest: &[u8; 32],
    (c, s): &(Credit, CreditSigma),
    second: Option<(&SecondAuditor, &SecondCopy)>,
    skip: Skip,
) -> Result<(), SigmaError> {
    use CreditRule::*;
    let o = G1Affine::zero();
    // with a second auditor `dWa` is there without the state's copy too (SAU-0013)
    let copy = !c.c_wa.is_zero() || (second.is_none() && !c.d_wa.is_zero());
    let ya = if copy {
        st.y_a.ok_or(SigmaError::BadCreditSigma)?
    } else {
        o
    };
    // without the copy: a3 = a4 = O, zT = 0 (ZAP-0065); with it, both points
    let shape = if let Some((second, x)) = second {
        let on = |rule| skip.rule != Some(rule);
        let refused = [
            (SecondKey, second.check(&[st.y_rcpt, ya]).is_err()),
            (DWaZero, c.d_wa.is_zero()),
            (CWa2Zero, x.c_wa2.is_zero()),
            (A3Zero, s.a[2].is_zero()),
            (A6Zero, x.a6.is_zero()),
            (A4Presence, copy == s.a[3].is_zero()),
        ];
        copy != ya.is_zero() && !refused.iter().any(|(rule, bad)| *bad && on(*rule))
    } else if copy {
        !c.c_wa.is_zero() && !c.d_wa.is_zero()
    } else {
        s.a[2].is_zero() && s.a[3].is_zero() && s.z_t.is_zero()
    };
    if !shape {
        return Err(SigmaError::BadCreditSigma);
    }
    let (e, _) = run(
        credit_init(second.is_some()),
        &st.domain,
        digest,
        credit_items(st, &ya, b, c, &s.a, second),
    );
    let e = e.map_err(|_| SigmaError::BadCreditSigma)?;
    let g = gen();
    let eqs = [
        lc(&[g, st.y_rcpt], &[s.z_w, s.z_s]) == rhs(s.a[1], e, c.c_w),
        lc(&[g], &[s.z_s]) == rhs(s.a[0], e, c.d_w),
        !copy || lc(&[g, ya], &[s.z_w, s.z_t]) == rhs(s.a[3], e, c.c_wa),
        // under a second auditor without the state's copy too: the one line that holds dWa to its copy's t_w
        !(copy || second.is_some()) || lc(&[g], &[s.z_t]) == rhs(s.a[2], e, c.d_wa),
        lc(&[b.0, b.1, b.2], &[s.z_w, s.z_r0, s.z_r1]) == rhs(s.a[4], e, c.ccp_w),
        second.is_none_or(|(second, x)| {
            lc(&[g, second.y_c], &[s.z_w, s.z_t]) == rhs(x.a6, e, x.c_wa2)
        }),
    ];
    holds(&eqs, skip.eq_of(Link::Credit))
        .then_some(())
        .ok_or(SigmaError::BadCreditSigma)
}

fn withdraw_verify(
    vk: &VerifyingKey,
    var: Variant,
    st: &WithdrawStmt,
    out: &WithdrawProof,
    second: Option<(&SecondAuditor, &SecondCopy)>,
    skip: Skip,
) -> Result<(), SigmaError> {
    if second.is_some() && !var.hidden {
        return Err(SigmaError::BadProof);
    }
    key_is(vk.circuit_id(), var.id().id())?;
    let nb = var.hidden as usize + var.link as usize;
    if vk.cp_bases.len() != nb
        || out.credit.is_some() != var.hidden
        || out.link.is_some() != var.link
    {
        return Err(SigmaError::BadProof);
    }
    // the shared `B2`, `B3` are the first column's, the ones ZAP-0009's digest binds (review Z-19)
    if vk
        .cp_bases
        .iter()
        .any(|b| (b.1, b.2) != (vk.cp_bases[0].1, vk.cp_bases[0].2))
    {
        return Err(SigmaError::KeyMismatch);
    }
    if var.hidden {
        recipient_ok(st)?;
    }
    if let Some((c, _)) = &out.credit {
        let copy = !c.c_wa.is_zero() || (second.is_none() && !c.d_wa.is_zero());
        if copy != st.credit_copy {
            return Err(SigmaError::AuditorCopy);
        }
    }
    // the contract's public inputs: its fields, `fee` and `poolId` from the statement, `ctx` from the digest; the
    // result carries the same, or is refused (review Z-10)
    let digest = digest_as(var, st, out, second).map_err(|_| SigmaError::BadProof)?;
    // the fields the variant does not prove are zero, as the honest builder sets them (review CX2 C-4)
    let public = WithdrawPublic {
        fee: Fr::from(st.fee),
        pool_id: st.pool_id,
        ctx: Fr::from_be_bytes_mod_order(&digest),
        w: if var.hidden { Fr::zero() } else { out.public.w },
        wmemo: if var.hidden {
            out.public.wmemo
        } else {
            Fr::zero()
        },
        asp_root: if var.association {
            out.public.asp_root
        } else {
            Fr::zero()
        },
        ..out.public
    };
    if out.digest != digest || out.public != public {
        return Err(SigmaError::BadProof);
    }
    let ccp: Vec<G1Affine> = out
        .credit
        .iter()
        .map(|c| c.0.ccp_w)
        .chain(out.link.iter().map(|l| l.ccp))
        .collect();
    if !plonk::verify_any(vk, &public.inputs(var), &ccp, &out.proof) {
        return Err(SigmaError::BadProof);
    }
    if let Some((c, _)) = &out.credit {
        let absent = |p: &G1Affine, rule| p.is_zero() && skip.rule != Some(rule);
        let own = second.is_some_and(|(_, x)| {
            absent(&c.d_wa, CreditRule::DWaZero) || absent(&x.c_wa2, CreditRule::CWa2Zero)
        });
        if c.d_w.is_zero() || c.ccp_w.is_zero() || own {
            return Err(SigmaError::BadCredit);
        }
    }
    let (do_sigma, do_pok) = (!skip.sigma, !skip.pok);
    if do_sigma {
        if let Some(l) = &out.link {
            audit_ok(
                st,
                &vk.cp_bases[nb - 1],
                &digest,
                l,
                skip.eq_of(Link::Auditor),
            )?;
        }
        if let Some(c) = &out.credit {
            credit_ok(st, &vk.cp_bases[0], &digest, c, second, skip)?;
        }
    }
    if do_pok {
        let pb = out.proof.to_bytes();
        if let Some((c, s)) = &out.credit {
            verify_pok(
                &st.domain,
                &digest,
                2,
                &pb,
                &vk.cp_bases[0],
                c.ccp_w,
                &s.pok,
            )?;
        }
        if let Some(l) = &out.link {
            verify_pok(
                &st.domain,
                &digest,
                3,
                &pb,
                &vk.cp_bases[nb - 1],
                l.ccp,
                &l.pok,
            )?;
        }
    }
    Ok(())
}

/// The reference withdraw verifier (every variant), in ZAP-0062 (9)'s order: the proof under the digest's `ctx` and the
/// commitments `cCpW`, then `link.cCp` (`BadProof`); the auditor link (`BadAuditorLink`); the credit (`BadCredit`,
/// `BadCreditSigma`); the opening PoKs (`BadOpeningPok`).
pub fn verify_withdraw(
    vk: &VerifyingKey,
    var: Variant,
    st: &WithdrawStmt,
    out: &WithdrawProof,
) -> Result<(), SigmaError> {
    withdraw_verify(vk, var, st, out, None, Skip::default())
}

/// Test only: the reference withdraw verifier with the checks `skip` names dropped.
#[cfg(feature = "test-hooks")]
pub fn verify_withdraw_skipping(
    vk: &VerifyingKey,
    var: Variant,
    st: &WithdrawStmt,
    out: &WithdrawProof,
    skip: Skip,
) -> Result<(), SigmaError> {
    withdraw_verify(vk, var, st, out, None, skip)
}

// ---- the withdraws in bytes (zether-pool L3 Task 17; ZAP-0074: `ua-rs` and this crate exchange bytes only) ----

/// The withdraw variant of `circuitId` `id` (ZAP-0009: `8·hidden + 4·creator + 2·association + link`), 0–15 only.
pub fn withdraw_variant(id: u8) -> Result<Variant, SigmaError> {
    if id > 15 {
        return Err(SigmaError::Input("circuitId: not a withdraw"));
    }
    Ok(Variant {
        hidden: id & 8 != 0,
        creator: id & 4 != 0,
        association: id & 2 != 0,
        link: id & 1 != 0,
    })
}

// ---- the hidden withdraw with a second auditor (SAU-0013) ----

/// The output of [`prove_withdraw_second`]: the hidden withdraw's, with the second auditor's copy and its commitment. The
/// circuit, its public inputs and its key are the hidden withdraw's own (8 to 15).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecondWithdrawProof {
    pub withdraw: WithdrawProof,
    pub copy: SecondCopy,
}

impl SecondWithdrawProof {
    /// The stored credit record (SAU-0038): `R_w2 = Y_rcpt ‖ cW ‖ dW ‖ cWa ‖ dWa ‖ cWa2`, 768 B.
    pub fn record(&self, y_rcpt: &G1Affine) -> Option<Vec<u8>> {
        let (c, _) = self.withdraw.credit.as_ref()?;
        let points = [y_rcpt, &c.c_w, &c.d_w, &c.c_wa, &c.d_wa, &self.copy.c_wa2];
        Some(points.iter().flat_map(|p| g1_bytes(p)).collect())
    }
}

/// The statement digest of a hidden withdraw with a second auditor (SAU-0033), whole: the circuit takes it mod `r`.
pub fn second_withdraw_digest(
    var: Variant,
    st: &WithdrawStmt,
    second: &SecondAuditor,
    out: &SecondWithdrawProof,
) -> Result<[u8; 32], SigmaError> {
    digest_as(var, st, &out.withdraw, Some((second, &out.copy)))
}

/// [`prove_withdraw`] with a copy of the credit's amount for `second` (circuits 8 to 15): its key is checked before anything is
/// encrypted, and the copy is made here, from the witness's own `w`.
pub fn prove_withdraw_second(
    pk: &ProvingKey,
    var: Variant,
    st: &WithdrawStmt,
    second: &SecondAuditor,
    wit: WithdrawWit,
) -> Result<SecondWithdrawProof, SigmaError> {
    recipient_ok(st)?;
    let mut seed = os_seed()?;
    let forge = Forge::default();
    let (withdraw, copy, _) = withdraw_call(pk, var, st, wit, Some(second), &mut seed, forge)?;
    let copy = copy.ok_or(SigmaError::Prover)?;
    Ok(SecondWithdrawProof { withdraw, copy })
}

/// Test only: [`prove_withdraw_second`] with its trace, from `seed` or fresh, with a forgery.
#[cfg(feature = "test-hooks")]
pub fn prove_withdraw_second_traced(
    pk: &ProvingKey,
    var: Variant,
    st: &WithdrawStmt,
    second: &SecondAuditor,
    wit: WithdrawWit,
    seed: Option<[u8; 32]>,
    forge: Forge,
) -> Result<(SecondWithdrawProof, Trace), SigmaError> {
    let mut seed = match seed {
        Some(x) => zeroize::Zeroizing::new(x),
        None => os_seed()?,
    };
    let (withdraw, copy, tr) = withdraw_call(pk, var, st, wit, Some(second), &mut seed, forge)?;
    let copy = copy.ok_or(SigmaError::Prover)?;
    Ok((SecondWithdrawProof { withdraw, copy }, tr))
}

/// The reference verifier of a hidden withdraw with a second auditor: [`verify_withdraw`]'s checks over its own digest, the
/// credit's points (`BadCredit`), the key's refusals and the six lines (`BadCreditSigma`).
pub fn verify_withdraw_second(
    vk: &VerifyingKey,
    var: Variant,
    st: &WithdrawStmt,
    second: &SecondAuditor,
    out: &SecondWithdrawProof,
) -> Result<(), SigmaError> {
    let own = Some((second, &out.copy));
    withdraw_verify(vk, var, st, &out.withdraw, own, Skip::default())
}

/// Test only: [`verify_withdraw_second`] with the checks `skip` names dropped.
#[cfg(feature = "test-hooks")]
pub fn verify_withdraw_second_skipping(
    vk: &VerifyingKey,
    var: Variant,
    st: &WithdrawStmt,
    second: &SecondAuditor,
    out: &SecondWithdrawProof,
    skip: Skip,
) -> Result<(), SigmaError> {
    let own = Some((second, &out.copy));
    withdraw_verify(vk, var, st, &out.withdraw, own, skip)
}

/// [`WithdrawStmt`] in bytes: each point in ZAP-0036's 128-byte G1, each word big-endian; `y_rcpt` on the hidden
/// variants only, `y_a` when the token has an auditor key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WithdrawStmtBytes {
    pub domain: Domain,
    pub pool_id: [u8; 32],
    pub leg: u8,
    pub recipient: [u8; 32],
    pub relayer: [u8; 32],
    pub fee: u64,
    pub valid_until: u64,
    pub delivery_hash: [u8; 32],
    pub y_rcpt: Option<[u8; 128]>,
    pub y_a: Option<[u8; 128]>,
    pub key_epoch: u64,
    pub credit_copy: bool,
}

/// A point that may be `O` (128 zero bytes): the credit's absent copy `(cWa, dWa)` and its `a3`, `a4` (ZAP-0062 (7)).
pub(crate) fn g1_or_o(b: &[u8; 128], name: &'static str) -> Result<G1Affine, SigmaError> {
    if b.iter().all(|x| *x == 0) {
        return Ok(G1Affine::zero());
    }
    g1_in(b, name)
}

impl WithdrawStmtBytes {
    /// ZAP-0036's decoding of every point, `poolId < r`; no `Y_rcpt` reads as the generator (the public variants').
    pub fn parse(&self) -> Result<WithdrawStmt, SigmaError> {
        Ok(WithdrawStmt {
            domain: self.domain,
            pool_id: fr_in(&self.pool_id, "poolId")?,
            leg: self.leg,
            recipient: self.recipient,
            relayer: self.relayer,
            fee: self.fee,
            valid_until: self.valid_until,
            delivery_hash: self.delivery_hash,
            y_rcpt: match &self.y_rcpt {
                Some(y) => g1_in(y, "Y_rcpt")?,
                None => G1Affine::generator(),
            },
            y_a: self.y_a.as_ref().map(|y| g1_in(y, "Y_a")).transpose()?,
            key_epoch: self.key_epoch,
            credit_copy: self.credit_copy,
        })
    }
}

/// [`WithdrawWit`] in bytes, each word big-endian `< r`. Not `Copy`, wiped on drop, its Debug redacted.
#[derive(Clone, Default, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct WithdrawWitBytes {
    pub v: u64,
    pub w: u64,
    pub label: [u8; 32],
    pub ask: [u8; 32],
    pub d: [u8; 32],
    pub nk: [u8; 32],
    pub rho: [u8; 32],
    pub rho2: [u8; 32],
    pub path: [[u8; 32]; DEPTH],
    pub index: u32,
    pub asp_path: [[u8; 32]; DEPTH],
    pub asp_index: u32,
    pub passed: bool,
    pub x: bool,
    pub a2: [u8; 32],
    pub rho2_free: [u8; 32],
}

impl core::fmt::Debug for WithdrawWitBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WithdrawWitBytes { .. }")
    }
}

impl WithdrawWitBytes {
    pub(crate) fn parse(&self) -> Result<WithdrawWit, SigmaError> {
        let mut path = [Fr::zero(); DEPTH];
        let mut asp_path = [Fr::zero(); DEPTH];
        for (o, i) in path.iter_mut().zip(&self.path) {
            *o = fr_in(i, "path")?;
        }
        for (o, i) in asp_path.iter_mut().zip(&self.asp_path) {
            *o = fr_in(i, "aspPath")?;
        }
        Ok(WithdrawWit {
            v: self.v,
            w: self.w,
            label: fr_in(&self.label, "label")?,
            ask: fr_in(&self.ask, "ask")?,
            d: fr_in(&self.d, "d")?,
            nk: fr_in(&self.nk, "nk")?,
            rho: fr_in(&self.rho, "rho")?,
            rho2: fr_in(&self.rho2, "rho2")?,
            path,
            index: self.index,
            asp_path,
            asp_index: self.asp_index,
            passed: self.passed,
            x: self.x,
            a2: fr_in(&self.a2, "a2")?,
            rho2_free: fr_in(&self.rho2_free, "rho2Free")?,
        })
    }
}

/// `ZetherPoolCredit` and its `ZetherPoolCreditSigma` in bytes (ZAP-0065).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreditBytes {
    pub c_w: [u8; 128],
    pub d_w: [u8; 128],
    pub c_wa: [u8; 128],
    pub d_wa: [u8; 128],
    pub ccp_w: [u8; 128],
    pub a: [[u8; 128]; 5],
    pub z_w: [u8; 32],
    pub z_s: [u8; 32],
    pub z_t: [u8; 32],
    pub z_r0: [u8; 32],
    pub z_r1: [u8; 32],
    pub pok: [u8; 224],
}

/// `ZetherPoolAuditorLink` in bytes (ZAP-0040).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkBytes {
    pub c_a: [u8; 128],
    pub d_a: [u8; 128],
    pub ccp: [u8; 128],
    pub a1: [u8; 128],
    pub a2: [u8; 128],
    pub a3: [u8; 128],
    pub z_l: [u8; 32],
    pub z_t: [u8; 32],
    pub z_r0: [u8; 32],
    pub z_r1: [u8; 32],
    pub pok: [u8; 224],
}

impl LinkBytes {
    pub(crate) fn of(l: &AuditorLink) -> LinkBytes {
        LinkBytes {
            c_a: g1_bytes(&l.c_a),
            d_a: g1_bytes(&l.d_a),
            ccp: g1_bytes(&l.ccp),
            a1: g1_bytes(&l.a1),
            a2: g1_bytes(&l.a2),
            a3: g1_bytes(&l.a3),
            z_l: fr_bytes(&l.z_l),
            z_t: fr_bytes(&l.z_t),
            z_r0: fr_bytes(&l.z_r0),
            z_r1: fr_bytes(&l.z_r1),
            pok: l.pok.to_bytes(),
        }
    }
    pub(crate) fn parse(&self) -> Result<AuditorLink, SigmaError> {
        Ok(AuditorLink {
            c_a: g1_in(&self.c_a, "cA")?,
            d_a: g1_in(&self.d_a, "dA")?,
            ccp: g1_in(&self.ccp, "cCp")?,
            a1: g1_in(&self.a1, "link a1")?,
            a2: g1_in(&self.a2, "link a2")?,
            a3: g1_in(&self.a3, "link a3")?,
            z_l: fr_in(&self.z_l, "zL")?,
            z_t: fr_in(&self.z_t, "zT")?,
            z_r0: fr_in(&self.z_r0, "zR0")?,
            z_r1: fr_in(&self.z_r1, "zR1")?,
            pok: OpeningPok::from_bytes(&self.pok)?,
        })
    }
}

/// [`WithdrawProof`] in bytes: the public words the contract reads (`w` on the public-amount variants, `wMemo` on the
/// hidden ones, `aspRoot` with association; the others zero), the statement digest, the proof (ZAP-0070), the credit
/// with its Σ (hidden) and the auditor link (linked). `fee` and `poolId` are the statement's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithdrawBytes {
    pub root: [u8; 32],
    pub nf: [u8; 32],
    pub change_leaf: [u8; 32],
    pub w: [u8; 32],
    pub wmemo: [u8; 32],
    pub ctx: [u8; 32],
    pub asp_root: [u8; 32],
    pub digest: [u8; 32],
    pub proof: Vec<u8>,
    pub credit: Option<CreditBytes>,
    pub link: Option<LinkBytes>,
}

impl WithdrawBytes {
    fn of(o: &WithdrawProof) -> WithdrawBytes {
        let p = &o.public;
        WithdrawBytes {
            root: fr_bytes(&p.root),
            nf: fr_bytes(&p.nf),
            change_leaf: fr_bytes(&p.change_leaf),
            w: fr_bytes(&p.w),
            wmemo: fr_bytes(&p.wmemo),
            ctx: fr_bytes(&p.ctx),
            asp_root: fr_bytes(&p.asp_root),
            digest: o.digest,
            proof: o.proof.to_bytes(),
            credit: o.credit.as_ref().map(|(c, s)| CreditBytes {
                c_w: g1_bytes(&c.c_w),
                d_w: g1_bytes(&c.d_w),
                c_wa: g1_bytes(&c.c_wa),
                d_wa: g1_bytes(&c.d_wa),
                ccp_w: g1_bytes(&c.ccp_w),
                a: s.a.map(|a| g1_bytes(&a)),
                z_w: fr_bytes(&s.z_w),
                z_s: fr_bytes(&s.z_s),
                z_t: fr_bytes(&s.z_t),
                z_r0: fr_bytes(&s.z_r0),
                z_r1: fr_bytes(&s.z_r1),
                pok: s.pok.to_bytes(),
            }),
            link: o.link.as_ref().map(LinkBytes::of),
        }
    }

    /// The length (the committed values the credit and the link carry), every point and every scalar as ZAP-0036
    /// reads them; `fee` and `poolId` from `st`.
    fn parse(&self, st: &WithdrawStmt) -> Result<WithdrawProof, SigmaError> {
        let nb = usize::from(self.credit.is_some()) + usize::from(self.link.is_some());
        if self.proof.len() != crate::strict::proof_len(nb) {
            return Err(SigmaError::Input("proof: length"));
        }
        let credit = match &self.credit {
            Some(c) => {
                // without the copy `a3 = a4 = O` (ZAP-0065): the verifier checks the credit's shape
                let mut a = [G1Affine::zero(); 5];
                for (k, (o, i)) in a.iter_mut().zip(&c.a).enumerate() {
                    *o = if k == 2 || k == 3 {
                        g1_or_o(i, "credit a")?
                    } else {
                        g1_in(i, "credit a")?
                    };
                }
                Some((
                    Credit {
                        c_w: g1_in(&c.c_w, "cW")?,
                        d_w: g1_in(&c.d_w, "dW")?,
                        c_wa: g1_or_o(&c.c_wa, "cWa")?,
                        d_wa: g1_or_o(&c.d_wa, "dWa")?,
                        ccp_w: g1_in(&c.ccp_w, "cCpW")?,
                    },
                    CreditSigma {
                        a,
                        z_w: fr_in(&c.z_w, "zW")?,
                        z_s: fr_in(&c.z_s, "zS")?,
                        z_t: fr_in(&c.z_t, "zT")?,
                        z_r0: fr_in(&c.z_r0, "zR0")?,
                        z_r1: fr_in(&c.z_r1, "zR1")?,
                        pok: OpeningPok::from_bytes(&c.pok)?,
                    },
                ))
            }
            None => None,
        };
        let link = self.link.as_ref().map(LinkBytes::parse).transpose()?;
        Ok(WithdrawProof {
            public: WithdrawPublic {
                root: fr_in(&self.root, "root")?,
                nf: fr_in(&self.nf, "nf")?,
                change_leaf: fr_in(&self.change_leaf, "changeLeaf")?,
                w: fr_in(&self.w, "w")?,
                wmemo: fr_in(&self.wmemo, "wMemo")?,
                fee: Fr::from(st.fee),
                ctx: fr_in(&self.ctx, "ctx")?,
                pool_id: st.pool_id,
                asp_root: fr_in(&self.asp_root, "aspRoot")?,
            },
            digest: self.digest,
            proof: crate::strict::proof_canonical(&self.proof).map_err(proof_err)?,
            credit,
            link,
        })
    }
}

/// [`prove_withdraw`] in bytes, `circuitId` `id` (0–15).
pub fn prove_withdraw_bytes(
    pk: &ProvingKey,
    id: u8,
    st: &WithdrawStmtBytes,
    wit: &WithdrawWitBytes,
) -> Result<WithdrawBytes, SigmaError> {
    let o = prove_withdraw(pk, withdraw_variant(id)?, &st.parse()?, wit.parse()?)?;
    Ok(WithdrawBytes::of(&o))
}

/// One logged secret of [`prove_withdraw_bytes_traced`] (ZAP-0068's names, the value big-endian).
#[cfg(feature = "test-hooks")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrawBytes {
    pub link: &'static str,
    pub role: u8,
    pub coord: &'static str,
    pub value: [u8; 32],
}

/// Test only: [`prove_withdraw_bytes`] from `seed` (P6) or fresh, with the generator's forgeries (`sigma_value`
/// condition 4, `cp_on_nf` the first column's `δ` on `nf`'s row) and the call's draw log. As the generator's rows: the
/// recipient is not checked against `Y_rcpt` here (a forged row names another key).
#[cfg(feature = "test-hooks")]
pub fn prove_withdraw_bytes_traced(
    pk: &ProvingKey,
    id: u8,
    st: &WithdrawStmtBytes,
    wit: &WithdrawWitBytes,
    seed: Option<[u8; 32]>,
    sigma_value: Option<u64>,
    cp_on_nf: Option<u64>,
) -> Result<(WithdrawBytes, Vec<DrawBytes>), SigmaError> {
    let forge = Forge {
        sigma_value: sigma_value.map(Fr::from),
        cp_on_nf: cp_on_nf.map(Fr::from),
        ..Forge::default()
    };
    let (o, t) = prove_withdraw_traced(
        pk,
        withdraw_variant(id)?,
        &st.parse()?,
        wit.parse()?,
        seed,
        forge,
    )?;
    let draws = t
        .draws
        .iter()
        .map(|d| DrawBytes {
            link: d.link,
            role: d.role,
            coord: d.coord,
            value: fr_bytes(&d.value),
        })
        .collect();
    Ok((WithdrawBytes::of(&o), draws))
}

/// [`verify_withdraw`] in bytes, after ZAP-0036's decoding of both (a decoding refusal is `Input`).
pub fn verify_withdraw_bytes(
    vk: &VerifyingKey,
    id: u8,
    st: &WithdrawStmtBytes,
    out: &WithdrawBytes,
) -> Result<(), SigmaError> {
    let st = st.parse()?;
    verify_withdraw(vk, withdraw_variant(id)?, &st, &out.parse(&st)?)
}

/// [`SecondAuditor`] in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecondAuditorBytes {
    pub y_c: [u8; 128],
    pub ua: [u8; 32],
    pub pay_id: [u8; 32],
}

impl SecondAuditorBytes {
    pub(crate) fn parse(&self) -> Result<SecondAuditor, SigmaError> {
        Ok(SecondAuditor {
            y_c: g1_in(&self.y_c, "Y_c")?,
            ua: self.ua,
            pay_id: self.pay_id,
        })
    }
}

/// [`SecondWithdrawProof`] in bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecondWithdrawBytes {
    pub withdraw: WithdrawBytes,
    pub c_wa2: [u8; 128],
    pub a6: [u8; 128],
}

/// [`prove_withdraw_second`] in bytes, `circuitId` `id` (8 to 15).
pub fn prove_withdraw_second_bytes(
    pk: &ProvingKey,
    id: u8,
    st: &WithdrawStmtBytes,
    second: &SecondAuditorBytes,
    wit: &WithdrawWitBytes,
) -> Result<SecondWithdrawBytes, SigmaError> {
    let (var, second) = (withdraw_variant(id)?, second.parse()?);
    let o = prove_withdraw_second(pk, var, &st.parse()?, &second, wit.parse()?)?;
    Ok(SecondWithdrawBytes {
        withdraw: WithdrawBytes::of(&o.withdraw),
        c_wa2: g1_bytes(&o.copy.c_wa2),
        a6: g1_bytes(&o.copy.a6),
    })
}

/// [`verify_withdraw_second`] in bytes, after ZAP-0036's decoding of all (a decoding refusal is `Input`).
pub fn verify_withdraw_second_bytes(
    vk: &VerifyingKey,
    id: u8,
    st: &WithdrawStmtBytes,
    second: &SecondAuditorBytes,
    out: &SecondWithdrawBytes,
) -> Result<(), SigmaError> {
    let (st, second) = (st.parse()?, second.parse()?);
    let out = SecondWithdrawProof {
        withdraw: out.withdraw.parse(&st)?,
        copy: SecondCopy {
            c_wa2: g1_in(&out.c_wa2, "cWa2")?,
            a6: g1_in(&out.a6, "a6")?,
        },
    };
    verify_withdraw_second(vk, withdraw_variant(id)?, &st, &second, &out)
}

// ---- the ragequits in bytes (zether-pool L3 Task 18; ZAP-0074: `ua-rs` and this crate exchange bytes only) ----

/// [`crate::circuit::ragequit::RagequitWit`] in bytes, each word big-endian `< r`: `LINEAGE` reads `ask`, `nk`, `d`,
/// `rho`; `CREATOR` reads `a`, `rho`, `passed`. Not `Copy`, wiped on drop, its Debug redacted.
#[derive(Clone, Default, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct RagequitWitBytes {
    pub ask: [u8; 32],
    pub nk: [u8; 32],
    pub d: [u8; 32],
    pub rho: [u8; 32],
    pub a: [u8; 32],
    pub passed: bool,
}

impl core::fmt::Debug for RagequitWitBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RagequitWitBytes { .. }")
    }
}

/// The ragequit circuit of `circuitId` `id` (16 or 17) under `pk` over `public` (ZAP-0031's seven words, 32 bytes each,
/// in circuit order: `leaf, index, label, v, nf, poolId, ctx`); `Input` for another `circuitId`, a key not pinned to
/// it, public words not seven or a word `≥ r`.
fn ragequit_circuit(
    pk: &ProvingKey,
    id: u8,
    public: &[u8],
    wit: &RagequitWitBytes,
) -> Result<jf_relation::PlonkCircuit<Fr>, SigmaError> {
    use crate::circuit::ragequit::{self, RagequitPublic, RagequitWit};
    if !matches!(id, 16 | 17) || pk.vk().circuit_id() != Some(id) {
        return Err(SigmaError::Input(
            "circuitId: not a ragequit, or a key not pinned to it",
        ));
    }
    let (words, rest) = public.as_chunks::<32>();
    if words.len() != 7 || !rest.is_empty() {
        return Err(SigmaError::Input("public: seven words"));
    }
    let w = |i: usize| fr_in(&words[i], "public");
    let p = RagequitPublic {
        leaf: w(0)?,
        index: w(1)?,
        label: w(2)?,
        v: w(3)?,
        nf: w(4)?,
        pool_id: w(5)?,
        ctx: w(6)?,
    };
    let wit = RagequitWit {
        ask: fr_in(&wit.ask, "ask")?,
        nk: fr_in(&wit.nk, "nk")?,
        d: fr_in(&wit.d, "d")?,
        rho: fr_in(&wit.rho, "rho")?,
        a: fr_in(&wit.a, "a")?,
        passed: wit.passed,
    };
    ragequit::build(id == 17, &p, Some(wit)).map_err(|_| SigmaError::Input("the ragequit circuit"))
}

/// A ragequit's proof (circuits 16, 17) in bytes by P4's plain prover, its blinding from the operating system (ZAP-0068);
/// the circuit's assignment wiped after. `Input`: another `circuitId`, a key not pinned to it, public words not seven or
/// a word `≥ r`, a witness the relation refuses (the prover's own quotient check: no proof leaves). `Rng`: the
/// generator failed.
pub fn prove_ragequit_bytes(
    pk: &ProvingKey,
    id: u8,
    public: &[u8],
    wit: &RagequitWitBytes,
) -> Result<Vec<u8>, SigmaError> {
    let mut c = ragequit_circuit(pk, id, public, wit)?;
    let proof = os_seed().and_then(|mut seed| {
        let (mut rng, _) = rngs(&mut seed)?;
        plonk::prove_blinded(&mut rng, pk, &c, &[], &[], None)
            .map_err(|_| SigmaError::Input("the ragequit proof"))
    });
    plonk::wipe(&mut c, &mut []);
    Ok(proof?.0.to_bytes())
}

/// Test only: [`prove_ragequit_bytes`] from `seed` (P6; the generator's rows).
#[cfg(feature = "test-hooks")]
pub fn prove_ragequit_bytes_seeded(
    pk: &ProvingKey,
    id: u8,
    public: &[u8],
    wit: &RagequitWitBytes,
    seed: [u8; 32],
) -> Result<Vec<u8>, SigmaError> {
    let mut c = ragequit_circuit(pk, id, public, wit)?;
    let proof =
        plonk::prove_seeded(pk, &c, &[], seed).map_err(|_| SigmaError::Input("the ragequit proof"));
    plonk::wipe(&mut c, &mut []);
    Ok(proof?.0.to_bytes())
}

/// Review Z-4 (Codex A-3, X-2, C-2, E-5): a product build's trace keeps no drawn secret (the nonce log is a
/// `test-hooks` field); its Debug shows no `draws` after a logged draw.
#[cfg(all(test, not(feature = "test-hooks")))]
mod product_trace {
    #[test]
    fn keeps_no_secret() {
        let mut t = super::Trace::default();
        t.log("CP", 1, &["r_0"], &[ark_bls12_381::Fr::from(0x5ec2e7u64)]);
        let shown = format!("{t:?}");
        assert!(
            !shown.contains("draws"),
            "the product trace kept a drawn secret: {shown}"
        );
    }
}

#[cfg(test)]
mod seed_test {
    /// Review CX3 C-2: the seed is wiped where the generators are made, through the caller's borrow.
    #[test]
    fn rngs_wipe_the_callers_seed() {
        let mut seed = [7u8; 32];
        super::rngs(&mut seed).unwrap();
        assert_eq!(seed, [0u8; 32], "seed kept");
    }
}
