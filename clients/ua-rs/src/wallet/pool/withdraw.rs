// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The withdraws' proving (zether-pool L3 Task 17; ZAP-0074 "Proving", ZAP-0020, ZAP-0062): every one of the 16
//! variants (circuits 0–15) through one path, the pool crate's byte entry (`zether_pool::sigma::prove_withdraw_bytes`:
//! the proof, the public words, the credit with its Σ and `wMemo` on a hidden-amount withdraw, the auditor link when
//! linked; every nonce drawn inside the pool crate, ZAP-0068). Only bytes cross: no arkworks type reaches this
//! facade (ZAP-0074). Under feature `vectors`: a row of the L2 withdraw fixtures proved from its raw witness at the
//! generator's seed. UNAUDITED.
use crate::facade::zether_pool::keys::PoolKeys;
use crate::wallet::{Error, Result};
use ::zether_pool::plonk::ProvingKey;
use ::zether_pool::sigma::{prove_withdraw_bytes, withdraw_variant, SigmaError, WithdrawWitBytes};
pub use ::zether_pool::sigma::{CreditBytes, LinkBytes, WithdrawBytes, WithdrawStmtBytes};

/// The withdraw prover the build runs: the product's (its seed from the OS, inside the pool crate) or, under
/// `vectors`, a seeded or traced one.
type WithdrawProver<'a> = &'a dyn Fn(
    &ProvingKey,
    u8,
    &WithdrawStmtBytes,
    &WithdrawWitBytes,
) -> std::result::Result<WithdrawBytes, SigmaError>;

#[cfg_attr(not(feature = "vectors"), allow(dead_code))] // the spend handle's call, Task 17 (2/2)
fn product_prover(
    pk: &ProvingKey,
    id: u8,
    st: &WithdrawStmtBytes,
    wit: &WithdrawWitBytes,
) -> std::result::Result<WithdrawBytes, SigmaError> {
    prove_withdraw_bytes(pk, id, st, wit)
}

/// The one proving path of circuits 0–15: `Argument` for another `circuitId` (before any key is built) or a refusal of
/// the pool crate; `circuitId` 19 is `PoolCircuit` through the key, as every pool key.
#[cfg_attr(not(feature = "vectors"), allow(dead_code))] // the spend handle's call, Task 17 (2/2)
fn prove(
    keys: &PoolKeys,
    id: u8,
    st: &WithdrawStmtBytes,
    wit: &WithdrawWitBytes,
    prover: WithdrawProver<'_>,
) -> Result<WithdrawBytes> {
    withdraw_variant(id).map_err(|_| Error::Argument)?;
    prover(keys.key(id)?, id, st, wit).map_err(|_| Error::Argument)
}

/// Test-only entry points (feature `vectors`, never in a release build).
#[cfg(feature = "vectors")]
mod vectors {
    use super::super::Word;
    use super::*;
    use crate::facade::zether_pool::tree::{
        association_tree, note_tree, DepositPosition, PathFollow, TreeState,
    };
    use crate::wallet::from_hex;
    use ::zether_pool::sigma::{prove_withdraw_bytes_traced, Domain};
    use serde_json::Value;

    pub use ::zether_pool::sigma::DrawBytes;

    /// How a row is proved: at a seed (the generator's rows), fresh with the pool crate's draw log, or by the product
    /// prover.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum RowProver {
        Seeded([u8; 32]),
        Traced,
        Product,
    }

    /// A row's statement, the call's output and its draw log (empty for the product prover).
    #[derive(Clone, Debug)]
    pub struct WithdrawRow {
        pub circuit_id: u8,
        pub statement: WithdrawStmtBytes,
        pub out: WithdrawBytes,
        pub draws: Vec<DrawBytes>,
    }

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
    fn point(r: &Value, k: &str) -> Result<Option<[u8; 128]>> {
        match r.get(k) {
            None => Ok(None),
            Some(_) => Ok(Some(hexf(r, k)?.try_into().map_err(|_| Error::Argument)?)),
        }
    }
    fn small(x: u64) -> Word {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&x.to_be_bytes());
        w
    }

    /// The withdraw of a fixture row of the L2 withdraw files (`withdraw-`, `link-`, `hidden-`, `asp-`, `exclude-`,
    /// `integrated-fixture.json`) as the generator proves it: the owner of the fixed test keys (`ask` 0xa5c, `nk` 0x5eed,
    /// `d` 0xd1), the row's `ρ`, `ρ′ = ρ + 0x100`, `ρ′_free = ρ + 0x200`, `a2` 0xa2, the note not passed on; the path
    /// from the row's leaves by the public tree call, the association path over its `aspLabels` (`null` an excluded
    /// position); the row's forgery (`sigmaValue`, `cpOnNf`) on a seeded or traced call.
    pub fn vectors_withdraw_row(
        keys: &PoolKeys,
        row: &Value,
        by: RowProver,
    ) -> Result<WithdrawRow> {
        let id = u8::try_from(num(row, "circuitId")?).map_err(|_| Error::Argument)?;
        let leaves: Vec<u8> = field(row, "leaves")?
            .as_array()
            .ok_or(Error::Argument)?
            .iter()
            .map(|l| from_hex(l.as_str().unwrap_or("")).ok_or(Error::Argument))
            .collect::<Result<Vec<_>>>()?
            .concat();
        let index = u32::try_from(num(row, "index")?).map_err(|_| Error::Argument)?;
        let path = note_tree(
            &TreeState::empty(),
            &[&leaves],
            Some(&PathFollow::new(index)),
        )?
        .path()
        .ok_or(Error::Argument)?;
        let (mut asp_path, mut asp_index) = ([[0u8; 32]; 32], 0u32);
        if let Some(labels) = row.get("aspLabels").and_then(Value::as_array) {
            let positions = labels
                .iter()
                .map(|l| match l {
                    Value::Null => Ok(DepositPosition {
                        label: [0; 32],
                        excluded: true,
                    }),
                    Value::String(s) => Ok(DepositPosition {
                        label: from_hex(s)
                            .and_then(|b| b.try_into().ok())
                            .ok_or(Error::Argument)?,
                        excluded: false,
                    }),
                    _ => Err(Error::Argument),
                })
                .collect::<Result<Vec<_>>>()?;
            asp_index = u32::try_from(num(row, "aspIndex")?).map_err(|_| Error::Argument)?;
            asp_path = association_tree(
                &TreeState::empty(),
                &[&positions],
                Some(&PathFollow::new(asp_index)),
            )?
            .path()
            .ok_or(Error::Argument)?;
        }
        let rho = num(row, "rho")?;
        let wit = WithdrawWitBytes {
            v: num(row, "v")?,
            w: num(row, "amount")?,
            label: word(row, "label")?,
            ask: small(0xa5c),
            d: small(0xd1),
            nk: small(0x5eed),
            rho: small(rho),
            rho2: small(rho + 0x100),
            path,
            index,
            asp_path,
            asp_index,
            passed: false,
            x: false,
            a2: small(0xa2),
            rho2_free: small(rho + 0x200),
        };
        let st = WithdrawStmtBytes {
            domain: Domain {
                chain_uid: word(row, "chainUid")?,
                chain_id: num(row, "chainId")?,
                token: hexf(row, "token")?
                    .try_into()
                    .map_err(|_| Error::Argument)?,
            },
            pool_id: word(row, "poolId")?,
            leg: u8::try_from(num(row, "leg")?).map_err(|_| Error::Argument)?,
            recipient: word(row, "recipient")?,
            relayer: word(row, "relayer")?,
            fee: num(row, "fee")?,
            valid_until: num(row, "validUntilBlock")?,
            delivery_hash: word(row, "deliveryHash")?,
            y_rcpt: point(row, "yRcpt")?,
            y_a: point(row, "yA")?,
            key_epoch: row.get("keyEpoch").and_then(Value::as_u64).unwrap_or(0),
            credit_copy: row
                .get("creditCopy")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        };
        let forge = |k: &str| {
            row.get("forge")
                .and_then(|f| f.get(k))
                .and_then(Value::as_u64)
        };
        let (sigma_value, cp_on_nf) = (forge("sigmaValue"), forge("cpOnNf"));
        let draws = std::cell::RefCell::new(Vec::new());
        let traced = |pk: &ProvingKey,
                      id: u8,
                      st: &WithdrawStmtBytes,
                      wit: &WithdrawWitBytes|
         -> std::result::Result<WithdrawBytes, SigmaError> {
            let seed = match by {
                RowProver::Seeded(s) => Some(s),
                RowProver::Traced => None,
                RowProver::Product => return product_prover(pk, id, st, wit),
            };
            let (out, log) =
                prove_withdraw_bytes_traced(pk, id, st, wit, seed, sigma_value, cp_on_nf)?;
            *draws.borrow_mut() = log;
            Ok(out)
        };
        let out = prove(keys, id, &st, &wit, &traced)?;
        Ok(WithdrawRow {
            circuit_id: id,
            statement: st,
            out,
            draws: draws.into_inner(),
        })
    }
}
#[cfg(feature = "vectors")]
pub use vectors::{vectors_withdraw_row, DrawBytes, RowProver, WithdrawRow};
