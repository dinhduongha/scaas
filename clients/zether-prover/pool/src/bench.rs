// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Test only (feature `test-hooks`): the prove-cost harness's cases (ZAP-0034, review Z-7), run natively by
//! `zether-pool-bench` and on wasm32 by `smoke/bench.cjs`. A case holds one circuit's keys over the INSECURE seeded
//! test string (the key does not depend on the string's values, only on its length; ZAP-0034's figures are the
//! prover's); each proof is made by the product entry (`prove_withdraw`, `prove_deposit`, `ragequit::build` with
//! `plonk::prove`), its blinding from fresh randomness (ZAP-0035, review E-5), and verified by the product verifier. A
//! proof's bytes (public inputs, `cCp`, proof) are verified again from bytes by [`check_bytes`] under a key made on
//! another target: a wasm32 proof checked natively (ZAP-0035: the transcript against the verifier's bytes). UNAUDITED.

use crate::circuit::deposit::DepositWit;
use crate::circuit::ragequit::{self, RagequitPublic};
use crate::kat::{dstmt, ragequit_case, var, withdraw_wit, wstmt, SRS_SEED, V, X_S};
use crate::keys::{num_gates, preprocess_id};
use crate::plonk::{self, fr_bytes, g1_bytes, g1_from_bytes, Proof, ProvingKey, VerifyingKey};
use crate::setup::Powers;
use crate::sigma::{self, DepositProof, DepositStmt, WithdrawProof, WithdrawStmt};
use crate::strict;
use ark_bls12_381::{Fr, G1Affine};
use ark_ff::PrimeField;

enum Proved {
    Withdraw(WithdrawStmt, Box<WithdrawProof>),
    Deposit(DepositStmt, Box<DepositProof>),
    Ragequit(RagequitPublic, Proof),
}

/// One circuit's keys and its last proof.
pub struct Case {
    id: u8,
    pk: ProvingKey,
    last: Option<Proved>,
}

/// A proof as bytes: the public inputs (32 B each), the `cCp` points (128 B each), the proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Made {
    pub public: Vec<u8>,
    pub ccp: Vec<u8>,
    pub proof: Vec<u8>,
}

fn e(x: impl core::fmt::Debug) -> String {
    format!("{x:?}")
}

/// The keys of `circuitId` `id` (0–18) over the test string at the largest domain's length (2^14 + 3 powers).
pub fn keys(id: u8) -> Result<(ProvingKey, VerifyingKey), String> {
    let srs = Powers::test_insecure(16_384 + 3, 2, SRS_SEED)
        .srs()
        .map_err(e)?;
    let (pk, vk, _) = preprocess_id(&srs, id).map_err(e)?;
    Ok((pk, vk))
}

impl Case {
    pub fn new(id: u8) -> Result<Case, String> {
        if id > 18 {
            return Err(format!("circuitId {id}: not built"));
        }
        Ok(Case {
            id,
            pk: keys(id)?.0,
            last: None,
        })
    }

    /// The gate count before padding (ZAP-0034).
    pub fn gates(&self) -> usize {
        num_gates(self.id).expect("a built circuit")
    }

    pub fn domain(&self) -> usize {
        self.pk.vk().domain_size()
    }

    /// One proof by the product entry, from fresh randomness; the witness and statement are made first, not part of
    /// a timed call.
    pub fn prove(&mut self) -> Result<(), String> {
        self.last = None;
        let pk = &self.pk;
        self.last = Some(match self.id {
            0..=15 => {
                let (st, wit) = (wstmt(1_000_000), withdraw_wit());
                let o = sigma::prove_withdraw(pk, var(self.id), &st, wit).map_err(e)?;
                Proved::Withdraw(st, Box::new(o))
            }
            16 | 17 => {
                let (p, w) = ragequit_case(self.id == 17);
                let mut c = ragequit::build(self.id == 17, &p, Some(w)).map_err(e)?;
                let r = plonk::prove(pk, &c).map_err(e);
                plonk::wipe(&mut c, &mut []);
                Proved::Ragequit(p, r?)
            }
            _ => {
                let (st, wit) = (
                    dstmt(V),
                    DepositWit {
                        v: V,
                        p: Fr::from(0x9a1u64),
                    },
                );
                let o = sigma::prove_deposit(pk, &st, wit, Fr::from(X_S)).map_err(e)?;
                Proved::Deposit(st, Box::new(o))
            }
        });
        Ok(())
    }

    /// The last proof verified by the product verifier (every Σ link and PoK; the strict entry for a ragequit), and
    /// its bytes.
    pub fn verify(&self) -> Result<Made, String> {
        let vk = self.pk.vk();
        let made = match self.last.as_ref().ok_or("no proof")? {
            Proved::Withdraw(st, o) => {
                sigma::verify_withdraw(vk, var(self.id), st, o).map_err(e)?;
                let ccp = o
                    .credit
                    .iter()
                    .map(|(c, _)| c.ccp_w)
                    .chain(o.link.iter().map(|l| l.ccp));
                made(&o.public.inputs(var(self.id)), ccp, &o.proof)
            }
            Proved::Deposit(st, o) => {
                sigma::verify_deposit(vk, st, o).map_err(e)?;
                let ctx = Fr::from_be_bytes_mod_order(&st.digest);
                made(&[o.leaf, st.label, ctx], [o.ccp].into_iter(), &o.proof)
            }
            Proved::Ragequit(p, pr) => {
                let m = made(&p.inputs(), core::iter::empty(), pr);
                strict::verify_strict(vk, self.id, &m.public, &m.proof).map_err(e)?;
                m
            }
        };
        Ok(made)
    }
}

fn made(public: &[Fr], ccp: impl Iterator<Item = G1Affine>, proof: &Proof) -> Made {
    Made {
        public: public.iter().flat_map(fr_bytes).collect(),
        ccp: ccp.flat_map(|p| g1_bytes(&p)).collect(),
        proof: proof.to_bytes(),
    }
}

/// A proof made anywhere, verified here from its bytes under `vk`: the strict byte checks, then the reference
/// verifier, whose transcript hashes this target's verifying-key header (ZAP-0035).
pub fn check_bytes(vk: &VerifyingKey, m: &Made) -> Result<(), String> {
    if !m.ccp.len().is_multiple_of(128) {
        return Err("cCp: not 128-byte points".into());
    }
    let ccp = m
        .ccp
        .chunks(128)
        .map(|c| g1_from_bytes(c.try_into().expect("128 bytes")))
        .collect::<Result<Vec<_>, _>>()
        .map_err(e)?;
    strict::verify_bytes(vk, &m.public, &ccp, &m.proof, true).map_err(e)
}
