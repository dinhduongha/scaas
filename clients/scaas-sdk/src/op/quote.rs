// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Submission paths and the quote (spec §13.3, CLI-SDK-0009): the user reviews the payer, gas limit, maximum fee per gas and
//! maximum cost beside the operation's own fee; above the chain profile's caps (from the SDK's configuration, never the answering
//! endpoint) `FeeAboveCap`, the cost of the whole gas limit (regular + state); a regular gas above the regular cap or a gas limit
//! above the total cap ([`above_caps`], ARCH-POS-0033) `GasAboveTxCap`; a payer that is an EIP-7702 designator `PayerDelegated`.
//! The total cap's default is the block gas limit as the answering endpoint reports it (wave-2 review E-3): `strict_majority`
//! or a `Limits::max_gas` pins it; the money caps are the configuration's.
use super::gas::{Check, Figure, GasFrom, GasSources, MSIG};
use super::prepared::{envelope, Prepared};
use super::{evm, key, sim, KeyRef, Op};
use crate::{Sdk, SdkError};
use alloy::primitives::{address, Address, Bytes, U256};
use scaas_rpc::evm::{EvmPool, LineaCosts};
use scaas_rpc::pool::{BlockChoice, ReadError};
use scaas_rpc::{EndpointFailure, FailureKind, Purpose};
use std::sync::Arc;

/// The OP Stack `GasPriceOracle` predeploy and its `getL1Fee(bytes)` (plan T38).
const GAS_PRICE_ORACLE: Address = address!("420000000000000000000000000000000000000f");
const GET_L1_FEE: [u8; 4] = [0x49, 0x94, 0x8e, 0x0e];
/// Arbitrum's `NodeInterface` (`0x…C8`) and its `gasEstimateL1Component(address,bool,bytes)` (T26 B2-1).
const NODE_INTERFACE: Address = address!("00000000000000000000000000000000000000c8");
const GAS_ESTIMATE_L1: [u8; 4] = [0x77, 0xd4, 0x88, 0xa2];

/// How an operation reaches the chain (spec §13.3).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum SubmitPath {
    /// a gateway when the chain profile has one and the entry is one a gateway takes (door A), else a self-relay by `payer` when
    /// given, else `SubmitPathNone`. A Zether pool entry never goes by `payer` here: its own account is only chosen, by `SelfRelay`
    /// (ZAP-0059 "The own account")
    Auto { payer: Option<KeyRef> },
    /// the chain profile's gateways, the same body to each
    #[default]
    Gateway,
    /// an EIP-1559 transaction from the holder's own native EVM key, which pays the gas
    SelfRelay { payer: KeyRef },
}

/// A quote the user confirms (spec §13.3); `submit` takes exactly it. Amounts are decimal strings of wei.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct SubmitQuote {
    /// `Gateway` or `SelfRelay`, never `Auto`
    pub path: SubmitPath,
    /// the payer's address (a self-relay): linked on chain to the subject
    pub payer: Option<String>,
    /// the self-relay transaction's gas limit: `gas` (with the L1 part of a chain that counts it as gas), cut to the total cap
    /// where that is lower (CLI-SDK-0009); 0 on the gateway path, where the holder sends no transaction
    pub gas_limit: u64,
    /// the transaction's regular gas as the chain counts it, no margin on it (EIP-8037; CLI-SDK-0009): what is held to the regular
    /// cap (`Limits::max_regular_gas`, else the chain profile's `tx_gas_cap`: EIP-7825 caps the regular gas only); the whole
    /// figure where no measured row splits it (the safe side), and `gas_from` then names the estimate or the app's figure
    /// as the base; 0 on the gateway path
    pub regular_gas: u64,
    /// what the operation costs in gas, with the margin, on every path (owner 2026-11-19): on a relayed path for the user and
    /// the app only, to choose the token fee; it is not sent to the gateway. `None`: unquoted (no figure anywhere)
    pub gas: Option<u64>,
    /// where `gas` came from, its base part and its verify part each (owner 2026-11-19, part 3b): the chain's measured rows,
    /// a module table, the reference table; the app's figure or a native send's estimate for both
    pub gas_from: Option<GasSources>,
    pub max_fee_per_gas: String,
    pub max_priority_fee_per_gas: String,
    /// the gas limit times the maximum fee, with an L1 data fee beside it. Empty: known only once the proof is made, on a chain
    /// whose fee parameters could not be read (`L1Fee::Linea`): `submit` then answers the cost for a second confirmation
    /// ([`Op::raised_quote`](crate::op::Op::raised_quote))
    pub max_cost: String,
    /// the operation's own fee to its relayer, as signed
    pub fee_to_relayer: String,
    /// the gateways the body goes to, by index in the chain profile's list
    pub gateways: Vec<u32>,
    /// the payer's transaction nonce
    pub tx_nonce: u64,
    /// a self-relay's EIP-2718 type: 2 where the chain's head has a base fee, else 0 (owner 2026-11-18, ruling 3)
    pub tx_type: u8,
}

/// A gateway takes it (NODE-GW-0003 door A: a registered token's `mtx*` entries on `POST /v1/op`; a PQZ debit fits the job
/// submission's body cap, NODE-GW-0008, P-T16-8).
pub(crate) fn door_a(p: &Prepared) -> bool {
    matches!(p.t.kind, "token" | "zether" | "pqz")
}

fn cap(s: &str) -> Result<U256, SdkError> {
    U256::from_str_radix(s, 10).map_err(|_| SdkError::Argument)
}

/// The caps of the SDK's configuration over a self-relay's numbers: the cost of the whole gas limit `gas` (regular + state) and the
/// fee (`FeeAboveCap`), `gas` within `Limits::max_gas` (`GasAboveTxCap`).
pub(crate) fn check_caps(sdk: &Sdk, gas: u64, max_fee: u128) -> Result<U256, SdkError> {
    check_cost(sdk, gas, max_fee, U256::ZERO)
}

/// [`check_caps`] of a cost that adds the chain's L1 data fee `l1` (plan T38): `gas × max_fee + l1`.
pub(crate) fn check_cost(sdk: &Sdk, gas: u64, max_fee: u128, l1: U256) -> Result<U256, SdkError> {
    let l = &sdk.limits;
    let cost = U256::from(gas)
        .checked_mul(U256::from(max_fee))
        .and_then(|c| c.checked_add(l1))
        .ok_or(SdkError::FeeAboveCap)?;
    if l.max_gas.is_some_and(|m| gas > m) {
        return Err(SdkError::GasAboveTxCap);
    }
    if U256::from(max_fee) > cap(&l.max_fee_per_gas)? || cost > cap(&l.max_cost)? {
        return Err(SdkError::FeeAboveCap);
    }
    Ok(cost)
}

/// `getL1Fee(bytes)`: the selector, the offset 32, the length, the bytes padded to a word.
fn l1_fee_call(unsigned: &[u8]) -> Bytes {
    let mut data = GET_L1_FEE.to_vec();
    data.extend_from_slice(&U256::from(32).to_be_bytes::<32>());
    data.extend_from_slice(&U256::from(unsigned.len()).to_be_bytes::<32>());
    data.extend_from_slice(unsigned);
    data.resize(data.len() + (32 - unsigned.len() % 32) % 32, 0);
    Bytes::from(data)
}

/// The L1 data fee of the unsigned transaction `unsigned` on `chain_profile`'s chain (plan T38, spec §27.3): on `L1Fee::OpStack`
/// `GasPriceOracle.getL1Fee(unsigned)` read at one block, pinned by hash, its answer exactly one `uint256` (else the endpoint's
/// `AnswerMalformed`); 0 and no read without the chain profile's field.
pub(crate) async fn l1_fee(
    chain_profile: &crate::ChainProfile,
    pool: &EvmPool,
    unsigned: &[u8],
) -> Result<U256, SdkError> {
    if chain_profile.l1_fee != Some(crate::L1Fee::OpStack) {
        return Ok(U256::ZERO);
    }
    let data = l1_fee_call(unsigned);
    let a = pool
        .read_at_block(BlockChoice::Latest, Purpose::Plain, |at| {
            let data = data.clone();
            async move {
                let r = pool.call_at(&at, GAS_PRICE_ORACLE, data).await?;
                let w: [u8; 32] = r.as_ref().try_into().map_err(|_| {
                    ReadError::Failure(EndpointFailure::new(
                        at.endpoint,
                        FailureKind::AnswerMalformed,
                        "getL1Fee's answer is no uint256",
                    ))
                })?;
                Ok(U256::from_be_bytes(w))
            }
        })
        .await?;
    Ok(a.value)
}

/// The payer's signature and its envelope fields, at most, beside an unsigned envelope.
const ENVELOPE_SIG: usize = 68;

/// The most L1 data fee of any signed transaction whose unsigned envelope is `n` bytes, whatever its bytes (CLI-SDK-0030's
/// Changes of 2026-12-13): on `L1Fee::OpStack`, the oracle on Fjord, `getL1FeeUpperBound(n + ⌈(n + 68) / 32⌉)` (FastLZ writes one
/// control byte per 32 literals at most); an oracle not on Fjord prices a non-zero byte highest, `getL1Fee` of `n` bytes of
/// `0xff`. Both reads one endpoint's at one block; no byte of the write in either. 0 without the chain profile's field.
async fn l1_bound(
    chain_profile: &crate::ChainProfile,
    pool: &EvmPool,
    n: usize,
) -> Result<U256, SdkError> {
    if chain_profile.l1_fee != Some(crate::L1Fee::OpStack) {
        return Ok(U256::ZERO);
    }
    let selector = |sig: &[u8]| scaas_ua::keccak256(sig).get(..4).map(<[u8]>::to_vec);
    let fjord = Bytes::from(selector(b"isFjord()").ok_or(SdkError::Internal)?);
    let size = n.saturating_add(n.saturating_add(ENVELOPE_SIG).div_ceil(32));
    let mut bound = selector(b"getL1FeeUpperBound(uint256)").ok_or(SdkError::Internal)?;
    bound.extend_from_slice(&U256::from(size).to_be_bytes::<32>());
    let (bound, flat) = (Bytes::from(bound), l1_fee_call(&vec![0xff; n]));
    let a = pool
        .read_at_block(BlockChoice::Latest, Purpose::Plain, |at| {
            let (fjord, bound, flat) = (fjord.clone(), bound.clone(), flat.clone());
            async move {
                let on = match pool.call_at(&at, GAS_PRICE_ORACLE, fjord).await {
                    Ok(b) => U256::try_from_be_slice(&b) == Some(U256::from(1)) && b.len() == 32,
                    Err(ReadError::Revert { .. }) => false,
                    Err(e) => return Err(e),
                };
                let call = if on { bound } else { flat };
                let r = pool.call_at(&at, GAS_PRICE_ORACLE, call).await?;
                let w: [u8; 32] = r.as_ref().try_into().map_err(|_| {
                    ReadError::Failure(EndpointFailure::new(
                        at.endpoint,
                        FailureKind::AnswerMalformed,
                        "the gas price oracle's answer is no uint256",
                    ))
                })?;
                Ok(U256::from_be_bytes(w))
            }
        })
        .await?;
    Ok(a.value)
}

/// The L1 component of a transaction to `to` with calldata `data` on an `InEstimate` chain (T26 B2-1): Arbitrum's
/// `NodeInterface.gasEstimateL1Component(to, false, data)` (`0x…C8`, answered by `eth_call` only) read at one block, pinned by
/// hash, its first word a `uint64` (else the endpoint's `AnswerMalformed`).
pub(crate) async fn l1_gas(pool: &EvmPool, to: Address, data: &[u8]) -> Result<u64, SdkError> {
    // gasEstimateL1Component(address,bool,bytes): to, false, the offset 96, the length, the bytes padded to a word
    let mut call = GAS_ESTIMATE_L1.to_vec();
    call.extend_from_slice(&[0u8; 12]);
    call.extend_from_slice(to.as_slice());
    call.extend_from_slice(&[0u8; 32]);
    call.extend_from_slice(&U256::from(96).to_be_bytes::<32>());
    call.extend_from_slice(&U256::from(data.len()).to_be_bytes::<32>());
    call.extend_from_slice(data);
    call.resize(call.len() + (32 - data.len() % 32) % 32, 0);
    let call = Bytes::from(call);
    let a = pool
        .read_at_block(BlockChoice::Latest, Purpose::Plain, |at| {
            let call = call.clone();
            async move {
                let r = pool.call_at(&at, NODE_INTERFACE, call).await?;
                r.get(..32)
                    .filter(|w| r.len() == 96 && w.iter().take(24).all(|b| *b == 0))
                    .and_then(|w| w.get(24..))
                    .and_then(|w| <[u8; 8]>::try_from(w).ok())
                    .map(u64::from_be_bytes)
                    .ok_or_else(|| {
                        ReadError::Failure(EndpointFailure::new(
                            at.endpoint,
                            FailureKind::AnswerMalformed,
                            "gasEstimateL1Component's answer is no (uint64, uint256, uint256)",
                        ))
                    })
            }
        })
        .await?;
    Ok(a.value)
}

/// `q` with the L1 cost of its transaction to `to` with `value` and `data` by the chain profile's model (plan T38; T26 B2-1):
/// `InEstimate` sets the gas limit to `gas` plus [`l1_gas`] with the margin (a native send's estimate holds it already), cut to
/// the total cap, which `whole`, the figure without a margin, and [`l1_gas`] are held to; `Linea` raises the fees to `linea_estimateGas`'s; then `max_cost` is `gas_limit × max fee`
/// + [`l1_fee`] of the unsigned transaction (`OpStack`), within the SDK's caps (`FeeAboveCap` counts it).
pub(crate) async fn with_l1(
    sdk: &Sdk,
    chain: &str,
    q: &mut SubmitQuote,
    to: Address,
    value: U256,
    data: &[u8],
    whole: u64,
) -> Result<(), SdkError> {
    with_l1_by(sdk, chain, q, to, value, data, whole, false, None).await
}

/// [`with_l1`] of a call about to be sent, `q` the quote the person confirmed with its gas as the signed call needs it:
/// `QuoteRaised` where the chain's fees follow the call and it costs more than `confirmed`.
pub(crate) async fn with_l1_confirmed(
    sdk: &Sdk,
    chain: &str,
    q: &mut SubmitQuote,
    to: Address,
    data: &[u8],
    whole: u64,
    confirmed: &str,
) -> Result<(), SdkError> {
    let (value, by) = (U256::ZERO, Some(confirmed));
    with_l1_by(sdk, chain, q, to, value, data, whole, false, by).await
}

/// [`with_l1`]; `registration`: a write of a reviewed registration, its unsigned bytes in `data` (CLI-SDK-0030's Changes of
/// 2026-12-13, the table of the fee sources): on `OpStack` the bound of any signed transaction of that length ([`l1_bound`]),
/// no request on `Linea`, whose fee fields are a bid. `confirmed`: the maximum cost the person confirmed, where the call is about to
/// be sent: on `Linea` a cost above it is `QuoteRaised` (docs/clients/scaas-sdk.md#linea-local-quote, point 4).
#[allow(clippy::too_many_arguments)]
async fn with_l1_by(
    sdk: &Sdk,
    chain: &str,
    q: &mut SubmitQuote,
    to: Address,
    value: U256,
    data: &[u8],
    whole: u64,
    registration: bool,
    confirmed: Option<&str>,
) -> Result<(), SdkError> {
    let (chain_profile, _, pool) = evm(sdk, chain)?;
    let estimated = q
        .gas_from
        .as_ref()
        .is_some_and(|f| f.base == GasFrom::Estimate);
    match chain_profile.l1_fee {
        Some(crate::L1Fee::InEstimate) if !estimated => {
            let l1 = l1_gas(&pool, to, data).await?;
            let block = pool.block_gas().await.map_err(sim)?;
            q.gas_limit = with_l1_gas(sdk, &chain_profile, q, whole, l1, block.limit)?;
        }
        Some(crate::L1Fee::Linea) if !registration => {
            linea_size(data.len().saturating_add(LINEA_ENVELOPE))?;
            let from: Address = q
                .payer
                .as_deref()
                .and_then(|a| a.parse().ok())
                .ok_or(SdkError::Argument)?;
            let l = pool
                .linea_fees(from, to, value, Bytes::from(data.to_vec()), Purpose::Plain)
                .await?;
            let up = |a: &str, b: u128| match confirmed {
                // a call confirmed already: the fees as they are, its cost held to the confirmed one below
                Some(_) => Ok(b.to_string()),
                None => a.parse::<u128>().map(|a| a.max(b).to_string()),
            };
            q.max_fee_per_gas =
                up(&q.max_fee_per_gas, l.max_fee_per_gas).map_err(|_| SdkError::Argument)?;
            q.max_priority_fee_per_gas =
                up(&q.max_priority_fee_per_gas, l.max_priority_fee_per_gas)
                    .map_err(|_| SdkError::Argument)?;
            if let Some(most) = confirmed {
                let fee = U256::from(l.max_fee_per_gas);
                let cost = U256::from(q.gas_limit).saturating_mul(fee);
                // before the caps: whatever is asked of the person, an endpoint has the signed call now. An unreadable cost was
                // confirmed by nobody
                if U256::from_str_radix(most, 10).map_or(true, |m| cost > m) {
                    q.max_cost = cost.to_string();
                    return Err(SdkError::QuoteRaised(Box::new(q.clone())));
                }
            }
        }
        _ => {}
    }
    q.max_cost = cost_with_l1(sdk, chain, q, to, value, data, registration)
        .await?
        .to_string();
    Ok(())
}

/// The most `q`'s transaction to `to` with `value` and `data` costs, its L1 data fee among it, held to the SDK's caps
/// ([`check_cost`]): at the quote, and again of a quote handed back. `registration` as [`with_l1_by`] takes it.
pub(crate) async fn cost_with_l1(
    sdk: &Sdk,
    chain: &str,
    q: &SubmitQuote,
    to: Address,
    value: U256,
    data: &[u8],
    registration: bool,
) -> Result<U256, SdkError> {
    let (chain_profile, chain_id, pool) = evm(sdk, chain)?;
    let fee = q
        .max_fee_per_gas
        .parse::<u128>()
        .map_err(|_| SdkError::Argument)?;
    let unsigned =
        super::submit::evm_tx(chain_id, q, to.into_array(), value, data.to_vec())?.unsigned()?;
    let l1 = match registration {
        true => l1_bound(&chain_profile, &pool, unsigned.len()).await?,
        false => l1_fee(&chain_profile, &pool, &unsigned).await?,
    };
    check_cost(sdk, q.gas_limit, fee, l1)
}

/// An EIP-7702 designator: `0xef0100 ‖ address`.
pub(crate) fn delegated(code: &[u8]) -> bool {
    code.len() == 23 && code.starts_with(&[0xef, 0x01, 0x00])
}

/// The native EVM payer's address: an `evm` key, or Hedera's `hedera_ecdsa` (its EVM side, the JSON-RPC Relay: T41.evm,
/// controller call CLI-SDK-0033 (49)); `Argument` for any other key (`hedera_ed25519` included: HAPI is T41.hedera's).
pub(crate) fn payer_address(sdk: &Sdk, payer: &KeyRef) -> Result<Address, SdkError> {
    let KeyRef::Native { network, .. } = payer else {
        return Err(SdkError::Argument);
    };
    if network != "evm" && network != "hedera_ecdsa" {
        return Err(SdkError::Argument);
    }
    let super::Key::Native(_, k) = key(sdk, payer)? else {
        return Err(SdkError::Argument);
    };
    k.address()
        .and_then(|a| a.parse().ok())
        .ok_or(SdkError::Argument)
}

/// A self-relay's quote for `to` and `data` from `payer`: the code check, the gas, the chain's caps, the fees and the SDK's
/// caps, the payer's nonce. The gas of a relayed operation (owner 2026-11-18, ruling 1: a quote never makes a signature;
/// owner 2026-11-19, ruling B and the gas-table rulings) is the figure of the lookup ([`super::gas`]), `pinned`, with its
/// source; without one `GasUnquoted`. A native send's gas is its own estimate.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn self_relay(
    sdk: &Sdk,
    chain: &str,
    payer: &KeyRef,
    to: Address,
    value: U256,
    data: Bytes,
    fee_to_relayer: String,
    relayed: bool,
    pinned: Option<super::gas::Figure>,
    offline: Option<&QuoteInputs>,
) -> Result<SubmitQuote, SdkError> {
    self_relay_by(
        sdk,
        chain,
        payer,
        to,
        value,
        data,
        fee_to_relayer,
        relayed,
        pinned,
        offline,
        false,
    )
    .await
}

/// The quote of a registry write to `to` with calldata `data` and the figure `fig`; `registration`: one of a reviewed
/// registration ([`with_l1_by`]).
pub(crate) async fn registry_relay(
    sdk: &Sdk,
    chain: &str,
    payer: &KeyRef,
    to: Address,
    data: Bytes,
    fig: super::gas::Figure,
    registration: bool,
) -> Result<SubmitQuote, SdkError> {
    let (value, fee) = (U256::ZERO, "0".into());
    self_relay_by(
        sdk,
        chain,
        payer,
        to,
        value,
        data,
        fee,
        false,
        Some(fig),
        None,
        registration,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn self_relay_by(
    sdk: &Sdk,
    chain: &str,
    payer: &KeyRef,
    to: Address,
    value: U256,
    data: Bytes,
    fee_to_relayer: String,
    relayed: bool,
    pinned: Option<super::gas::Figure>,
    offline: Option<&QuoteInputs>,
    registration: bool,
) -> Result<SubmitQuote, SdkError> {
    let (chain_profile, _, pool) = evm(sdk, chain)?;
    let from = payer_address(sdk, payer)?;
    // a delegated direct caller of a relayed entry reverts `CallerDelegated` after spending the gas; a native send from a
    // delegated EOA is the EOA's own transaction (a decrypting operation's: `submit`'s, after the holder confirms)
    if relayed && offline.is_none() && delegated(&pool.code(from).await.map_err(sim)?) {
        return Err(SdkError::PayerDelegated);
    }
    let Figure {
        gas,
        whole,
        regular,
        bytes,
        from: gas_from,
    } = if let Some(g) = pinned {
        g
    } else if relayed {
        return Err(SdkError::GasUnquoted);
    } else {
        // the estimate with the value sent (T13b ruling 5): a payable path's cost, a non-payable target's revert; a plain
        // transfer too (T26 B2-1: no figure in code; a chain whose estimate carries more, an L1 part or an account's creation)
        let g = pool
            .simulate_value(from, to, value, data.clone())
            .await
            .map_err(sim)?;
        Figure::whole(g, GasSources::both(GasFrom::Estimate))
    };
    let (limit, base_fee, (max_fee, priority)) = match offline {
        Some(o) => (o.block_limit, o.base_fee, o.fees),
        None => {
            let block = pool.block_gas().await.map_err(sim)?;
            let f = pool.fees(Purpose::Plain).await?;
            (
                block.limit,
                block.base_fee.is_some(),
                (f.max_fee_per_gas, f.max_priority_fee_per_gas),
            )
        }
    };
    let gas_limit = above_caps(&sdk.limits, &chain_profile, regular, whole, gas, limit)?;
    let cost = check_caps(sdk, gas_limit, max_fee)?;
    // a decrypting operation's review quote shows this session's floor; `submit` reads the payer's nonce after the holder
    // confirms ([`payer_nonce`])
    let tx_nonce = match offline {
        Some(_) => floor(sdk, chain, from),
        None => pool
            .pending_nonce(from, Purpose::Plain)
            .await?
            .max(floor(sdk, chain, from)),
    };
    let mut q = SubmitQuote {
        path: SubmitPath::SelfRelay {
            payer: payer.clone(),
        },
        payer: Some(format!("{from:#x}")),
        gas_limit,
        regular_gas: regular,
        gas: Some(gas),
        gas_from: Some(gas_from),
        max_fee_per_gas: max_fee.to_string(),
        max_priority_fee_per_gas: priority.to_string(),
        max_cost: cost.to_string(),
        fee_to_relayer,
        gateways: vec![],
        tx_nonce,
        tx_type: if base_fee { 2 } else { 0 },
    };
    // plan T38: the chain's L1 data fee over the unsigned transaction (none without the chain profile's field)
    match offline {
        Some(o) => with_l1_local(sdk, chain, &mut q, to, value, &data, (whole, bytes), o)?,
        None => {
            with_l1_by(
                sdk,
                chain,
                &mut q,
                to,
                value,
                &data,
                whole,
                registration,
                None,
            )
            .await?
        }
    }
    Ok(q)
}

/// The endpoints' nonce for `from` (under `strict_majority` the agreed committed one) is never below what this session signed
/// since (closing review P3; rpc F14): two self-relays from one payer before the first lands take two nonces.
fn floor(sdk: &Sdk, chain: &str, from: Address) -> u64 {
    sdk.sent_nonces
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&(chain.to_string(), format!("{from:#x}")))
        .copied()
        .unwrap_or(0)
}

/// A relayed self-relay payer `from`, checked now: `PayerDelegated` for a delegated account, else its nonce (the endpoints'
/// pending one, never below [`floor`]). `submit` asks it for a decrypting operation after the holder confirms (core-l0 G-1).
pub(crate) async fn payer_nonce(sdk: &Sdk, chain: &str, from: Address) -> Result<u64, SdkError> {
    let (_, _, pool) = evm(sdk, chain)?;
    if delegated(&pool.code(from).await.map_err(sim)?) {
        return Err(SdkError::PayerDelegated);
    }
    Ok(pool
        .pending_nonce(from, Purpose::Plain)
        .await?
        .max(floor(sdk, chain, from)))
}

/// The public inputs of a decrypting operation's review quote (core-l0 G-1, cx G-1 / cx D-1; ARCH-POS-0013): read by `prepare`
/// before the facade decrypts, so they are the same requests whatever the decryption gives; the quote of such an operation
/// makes no request. They are the block's gas limit and fee model, the fees, the signer's ML-DSA cache line, and on an
/// `OpStack` or `InEstimate` chain profile the L1 figure of two public probes ([`QuoteInputs::l1_of`]), on a `Linea` one the two
/// costs of the block's own header ([`linea_priority`]). `submit`, after the
/// holder confirms, checks freshness, the gateways, the payer's code and nonce, and prices the signed calldata again.
#[derive(Clone, Debug)]
pub(crate) struct QuoteInputs {
    /// the kind of the key they were read for
    #[cfg_attr(not(any(feature = "zether", feature = "pqz")), allow(dead_code))]
    pub(super) signer: u16,
    /// the kind of every slot an `msig` signs by, as [`msig_slots`] gives them: a pool's note leaves by a group's ragequit
    pub(super) slots: Vec<u16>,
    /// the execution of an operation whose gas is a sum of rows ([`super::gas::OpGas::sum`]), set once its form is known
    pub(super) sum: Option<super::gas::Sum>,
    /// what the check of its verdict adds, on an `OFFCHAIN` token
    pub(super) check: Check,
    block_limit: u64,
    base_fee: bool,
    fees: (u128, u128),
    precompiled: Vec<u16>,
    /// `getL1Fee` (`OpStack`) or `gasEstimateL1Component` (`InEstimate`) of [`probe`]s of `PROBE` and `2 × PROBE` bytes
    l1: Option<(U256, U256)>,
    /// the two costs of the newest block's `extraData`; `None`: not of a layout known here, or no `Linea` chain
    linea: Option<LineaCosts>,
}

/// The size of [`QuoteInputs`]'s first L1 probe.
const PROBE: usize = 1024;

/// `n` bytes of a public keccak stream: incompressible, so its L1 figure bounds that of any calldata of its size.
fn probe(n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n.saturating_add(32));
    let mut w = alloy::primitives::B256::ZERO;
    while out.len() < n {
        w = alloy::primitives::keccak256(w);
        out.extend_from_slice(w.as_slice());
    }
    out.truncate(n);
    out
}

#[cfg(any(feature = "pqz", feature = "zether", feature = "app-core"))]
/// [`QuoteInputs`] of an operation signed by a key of kind `signer` (an `msig`'s by its `slots`) and sent to `to` on `chain`.
pub(crate) async fn quote_inputs(
    sdk: &Sdk,
    chain: &str,
    signer: u16,
    slots: Vec<u16>,
    to: Address,
) -> Result<QuoteInputs, SdkError> {
    let (chain_profile, _, pool) = evm(sdk, chain)?;
    let block = pool.block_gas().await.map_err(sim)?;
    let fees = pool.fees(Purpose::Plain).await?;
    let null = serde_json::Value::Null;
    let precompiled =
        super::gas::precompiled_for(sdk, &chain_profile, signer, &slots, &null, &null).await?;
    let (a, b) = (probe(PROBE), probe(PROBE.saturating_mul(2)));
    let l1 = match chain_profile.l1_fee {
        Some(crate::L1Fee::OpStack) => Some((
            l1_fee(&chain_profile, &pool, &a).await?,
            l1_fee(&chain_profile, &pool, &b).await?,
        )),
        Some(crate::L1Fee::InEstimate) => Some((
            U256::from(l1_gas(&pool, to, &a).await?),
            U256::from(l1_gas(&pool, to, &b).await?),
        )),
        // priced by its header's own costs: a public probe's answer would be another call's
        Some(crate::L1Fee::Linea) | None => None,
    };
    Ok(QuoteInputs {
        signer,
        slots,
        sum: None,
        check: Check::None,
        block_limit: block.limit,
        base_fee: block.base_fee.is_some(),
        fees: (fees.max_fee_per_gas, fees.max_priority_fee_per_gas),
        precompiled,
        l1,
        linea: block
            .linea
            .filter(|_| chain_profile.l1_fee == Some(crate::L1Fee::Linea)),
    })
}

/// A chain's own limits on one transaction (EIP-8037, EIP-7825), as one read gave them, and the verifiers it runs.
#[cfg(any(feature = "pqz", feature = "zether"))]
pub(crate) struct Limits {
    /// on regular gas; `None`: the chain and the SDK's own `Limits` name none
    pub regular: Option<u64>,
    /// on regular and state gas together ([`total_cap`])
    pub block: u64,
    pub precompiled: Vec<u16>,
}

impl QuoteInputs {
    /// The block gas limit of this read.
    #[cfg(feature = "pqz")]
    pub(super) fn block(&self) -> u64 {
        self.block_limit
    }

    /// The limits of this read, the chain profile's and the SDK's own regular cap with them.
    #[cfg(any(feature = "pqz", feature = "zether"))]
    pub(crate) fn limits(&self, sdk: &Sdk, chain_profile: &crate::ChainProfile) -> Limits {
        Limits {
            regular: regular_cap(&sdk.limits, chain_profile),
            block: total_cap(&sdk.limits, self.block_limit),
            precompiled: self.precompiled.clone(),
        }
    }

    /// Whether the fee is known only once the call is made: on a `Linea` chain profile whose block header was not readable.
    pub(super) fn unpriced(&self, chain_profile: &crate::ChainProfile) -> bool {
        chain_profile.l1_fee == Some(crate::L1Fee::Linea) && self.linea.is_none()
    }

    /// The L1 figure of `n` bytes, computed locally: the first probe's up to its size, then the probes' slope per byte
    /// (rounded up) above it; 0 without probes.
    pub(crate) fn l1_of(&self, n: usize) -> U256 {
        let Some((a, b)) = self.l1 else {
            return U256::ZERO;
        };
        let over = U256::from(n.saturating_sub(PROBE));
        a.saturating_add(
            b.saturating_sub(a)
                .saturating_mul(over)
                .div_ceil(U256::from(PROBE)),
        )
    }
}

/// The gas limit of `q` whose L1 cost is `l1` gas ([`l1_gas`]) beside its figure `whole` ([`above_caps`]).
fn with_l1_gas(
    sdk: &Sdk,
    chain_profile: &crate::ChainProfile,
    q: &SubmitQuote,
    whole: u64,
    l1: u64,
    block: u64,
) -> Result<u64, SdkError> {
    let own = q.gas.unwrap_or(q.gas_limit);
    above_caps(
        &sdk.limits,
        chain_profile,
        q.regular_gas,
        whole.saturating_add(l1),
        own.saturating_add(super::gas::with_margin(l1)),
        block,
    )
}

/// What Linea's sequencer compresses of a transaction beside its calldata, at most: the sender's 20 bytes, then of the unsigned
/// envelope the type byte, the list's and the calldata's headers, the chain id, the nonce, the two fees and the gas limit, the
/// target, no value and an empty access list. The signature is no part of it.
const LINEA_ENVELOPE: usize = 20 + 1 + 4 + 4 + 5 * 9 + 21 + 1 + 1;

/// The most Linea's compressor takes: above it the chain prices nothing.
const LINEA_INPUT: usize = 262_144;

/// The size Linea's sequencer prices a transaction of `n` bytes by, its sender and its unsigned envelope together, where they do
/// not compress (docs/clients/scaas-sdk.md#linea-local-quote, point 3): with a header of three bytes, packed 254 bits to a
/// field element of 32 bytes. No content of that length is above it. `GasAboveTxCap`: longer than the chain prices.
fn linea_size(n: usize) -> Result<u128, SdkError> {
    if n > LINEA_INPUT {
        return Err(SdkError::GasAboveTxCap);
    }
    let bits = n.saturating_add(3).saturating_mul(8);
    Ok((bits.div_ceil(254) as u128).saturating_mul(32))
}

/// Linea's priority fee per gas of a transaction priced as `size` bytes that uses `gas`: 1.2 × (`variable` × `size` ÷ `gas` +
/// `fixed`), rounded up.
fn linea_priority(costs: LineaCosts, size: u128, gas: u64) -> u128 {
    let gas = u128::from(gas.max(1));
    let data = costs.variable.saturating_mul(size);
    let all = data.saturating_add(costs.fixed.saturating_mul(gas));
    all.saturating_mul(12).div_ceil(gas.saturating_mul(10))
}

/// [`with_l1`] from a decrypting operation's [`QuoteInputs`], with no request (core-l0 G-1).
#[allow(clippy::too_many_arguments)]
fn with_l1_local(
    sdk: &Sdk,
    chain: &str,
    q: &mut SubmitQuote,
    to: Address,
    value: U256,
    data: &[u8],
    (whole, bytes): (u64, u64),
    o: &QuoteInputs,
) -> Result<(), SdkError> {
    let (chain_profile, chain_id, _) = evm(sdk, chain)?;
    let estimated = q
        .gas_from
        .as_ref()
        .is_some_and(|f| f.base == GasFrom::Estimate);
    let l1 = match chain_profile.l1_fee {
        Some(crate::L1Fee::InEstimate) if !estimated => {
            let l1 = u64::try_from(o.l1_of(data.len())).unwrap_or(u64::MAX);
            q.gas_limit = with_l1_gas(sdk, &chain_profile, q, whole, l1, o.block_limit)?;
            U256::ZERO
        }
        Some(crate::L1Fee::OpStack) => {
            let unsigned =
                super::submit::evm_tx(chain_id, q, to.into_array(), value, data.to_vec())?
                    .unsigned()?;
            o.l1_of(unsigned.len())
        }
        Some(crate::L1Fee::Linea) => {
            let n = usize::try_from(bytes).unwrap_or(usize::MAX);
            let n = n.max(data.len()).saturating_add(LINEA_ENVELOPE);
            let size = linea_size(n)?;
            let Some(costs) = o.linea else {
                // the review says so, and the cost is confirmed once the signed call has one
                q.max_cost = String::new();
                return Ok(());
            };
            let own = |f: &str| f.parse::<u128>().map_err(|_| SdkError::Argument);
            let (max, priority) = (own(&q.max_fee_per_gas)?, own(&q.max_priority_fee_per_gas)?);
            let more = linea_priority(costs, size, whole).saturating_sub(priority);
            q.max_fee_per_gas = max.saturating_add(more).to_string();
            q.max_priority_fee_per_gas = priority.saturating_add(more).to_string();
            U256::ZERO
        }
        // the estimate holds it, or the chain has none
        Some(crate::L1Fee::InEstimate) | None => U256::ZERO,
    };
    let fee = q
        .max_fee_per_gas
        .parse::<u128>()
        .map_err(|_| SdkError::Argument)?;
    q.max_cost = check_cost(sdk, q.gas_limit, fee, l1)?.to_string();
    Ok(())
}

/// The two caps of a transaction (EIP-8037 under EIP-7825; ARCH-POS-0033, CLI-SDK-0009) and its gas limit: a regular gas `regular`
/// above the regular cap ([`regular_cap`]), or a whole figure `whole` (regular + state) above the total cap ([`total_cap`] of the
/// chain's block gas limit `block`), is `GasAboveTxCap`; else the gas limit `asked`, cut to the total cap. No margin decides
/// a refusal: `asked` never does. A `regular` of 0 is the whole figure (review R2-E-2: a record handed back with its regular gas
/// unfilled, as `signed_quote` reads it, M17).
pub(crate) fn above_caps(
    limits: &crate::Limits,
    chain_profile: &crate::ChainProfile,
    regular: u64,
    whole: u64,
    asked: u64,
    block: u64,
) -> Result<u64, SdkError> {
    let regular = if regular == 0 { whole } else { regular };
    let total = total_cap(limits, block);
    if regular_cap(limits, chain_profile).is_some_and(|c| regular > c) || whole > total {
        return Err(SdkError::GasAboveTxCap);
    }
    Ok(asked.min(total))
}

/// The block share a registration step is held to (owner 2026-12-02, was half; ARCH-POS-0033): 66 % of the block gas limit
/// `limit`, rounded down, in integers that cannot overflow.
pub(crate) fn block_share(limit: u64) -> u64 {
    limit / 100 * 66 + limit % 100 * 66 / 100
}

/// The total cap: the block gas limit `block`, or a lower `Limits::max_gas`.
pub(crate) fn total_cap(limits: &crate::Limits, block: u64) -> u64 {
    limits.max_gas.map_or(block, |m| m.min(block))
}

/// The regular cap (ARCH-POS-0033): the lower of `Limits::max_regular_gas` and the chain profile's `tx_gas_cap`; `None` where
/// neither names one.
pub(crate) fn regular_cap(
    limits: &crate::Limits,
    chain_profile: &crate::ChainProfile,
) -> Option<u64> {
    match (limits.max_regular_gas, chain_profile.tx_gas_cap) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// The signer kind of `p`'s quote: a UA key's kind, else the native EVM key (the reference signer).
pub(crate) async fn signer_kind(sdk: &Sdk, p: &Prepared) -> Result<u16, SdkError> {
    key_kind(sdk, &p.signer(), p.t.signed.as_ref().map(|(_, k)| *k)).await
}

/// The kind of `signer`'s key; `signed`: an imported operation's signer kind, as its blob names it.
pub(crate) async fn key_kind(
    sdk: &Sdk,
    signer: &KeyRef,
    signed: Option<u16>,
) -> Result<u16, SdkError> {
    Ok(match signer.clone() {
        KeyRef::Ua { kind, .. } => kind,
        KeyRef::BlsMulti { .. } => scaas_ua::bls_multi::KIND,
        KeyRef::Native { .. } | KeyRef::Imported { .. } => super::gas::NATIVE_EVM,
        KeyRef::Msig { .. } => MSIG,
        // an imported operation's signer, as its blob names it (spec §27.5 (c))
        KeyRef::Signed { .. } => signed.ok_or(SdkError::Internal)?,
        KeyRef::Key { .. } => match super::key_opened(sdk, signer).await? {
            super::Key::External(row, _) => row.kind,
            _ => return Err(SdkError::Internal),
        },
    })
}

/// The kind of every slot that signs `p` where an `msig` signs it ([`crate::account::msig::signing_kinds`]); empty: another
/// signer, or a build without the module that signs as one.
pub(crate) async fn msig_slots(sdk: &Sdk, p: &Prepared) -> Result<Vec<u16>, SdkError> {
    #[cfg(feature = "account")]
    return crate::account::msig::signing_kinds(sdk, p).await;
    #[cfg(not(feature = "account"))]
    {
        let _ = (sdk, p);
        Ok(vec![])
    }
}

/// The kind of every slot that an attached `msig` signature carries ([`super::gas::attached_msig`]), as [`msig_slots`] gives a
/// signer's; empty: none is attached, or a build without the module that reads an `msig` (the quote is then `GasCountUnknown`).
pub(crate) async fn attached_slots(
    sdk: &Sdk,
    chain: &str,
    extra: &serde_json::Value,
    message: &serde_json::Value,
) -> Result<Vec<u16>, SdkError> {
    #[cfg(feature = "account")]
    if let Some((sig, ua)) = super::gas::attached_msig(extra, message) {
        return crate::account::msig::carried_kinds(sdk, chain, ua, sig).await;
    }
    #[cfg(not(feature = "account"))]
    let _ = (sdk, chain, extra, message);
    Ok(vec![])
}

/// The amount an operation's relayer takes (a PERCENT envelope's computed fee, never its rate: P2-4); "0" without an envelope.
pub(crate) fn fee_of(name: &str, message: &serde_json::Value) -> Result<String, SdkError> {
    Ok(match envelope(message) {
        Some(_) => scaas_ua::wallet::fee_due(name, message)?,
        None => "0".to_string(),
    })
}

/// The gas figure of an operation's key `(entry, domain kind, signer kind, fresh lane)` on `chain_profile`'s tables, with what it
/// reads of the operation (`extra`, `message`: ruling B, rulings 1-4, I1, PR A review finding 4) and its relayer `fee`, its
/// calldata `len`, a group signer's `members`, an `msig`'s `slots` ([`msig_slots`]) and an attached one's ([`attached_slots`]), over the rows of `variants` ([`super::gas::quoted_over`]) or over the `sum` of rows its prepare made, with the `check` of its verdict; shared by the quote and a gateway row's self-relay `resend`
/// (PR A review, finding 2).
#[allow(clippy::too_many_arguments)]
pub(crate) fn figure(
    sdk: &Sdk,
    chain_profile: &crate::ChainProfile,
    key: (&str, &str, u16, bool),
    extra: &serde_json::Value,
    message: &serde_json::Value,
    fee: &str,
    app: Option<u64>,
    len: super::gas::Calldata,
    members: Option<u64>,
    slots: &[u16],
    attached_slots: &[u16],
    precompiled: &[u16],
    variants: &[String],
    sum: Option<&super::gas::Sum>,
    check: Check,
) -> Result<Option<Figure>, SdkError> {
    // a debit's row is its path's (one of a token with the opening comes with its own sum or variant, [`super::prepared::Reads::debits`]); a pool entry's variant and a taxed payment's sum name theirs
    let path = [super::gas::offchain(true, false).to_owned()];
    let variants = match check {
        Check::None => variants,
        _ if sum.is_some() || !variants.is_empty() => variants,
        _ => &path,
    };
    let op = super::gas::OpGas {
        variant: None,
        sum,
        check,
        len: &|input| super::gas::input_len(extra, message, input),
        // I1: the count a per-item part names; a group signer's n (bls-multi plan Task 17: `members`, from its key data)
        count: &|item| match (item, members) {
            ("members", Some(n)) => Some(n),
            _ => super::gas::item_count(extra, message, item),
        },
        // ruling 1: the record saved (`PayMeta.save`)
        saves: extra
            .get("meta")
            .is_some_and(|m| scaas_ua::wallet::entries::pay_meta_of(m).is_ok_and(|m| m.save)),
        // ruling 3: a fee > 0 (the amount the relayer takes)
        fee: fee.bytes().any(|b| b != b'0'),
        // ruling 4: the second signature attached
        attached: super::gas::attached_kind(extra, message),
        attached_slots,
        // CLI-SDK-0009's second Change of 2026-12-27: a PQZ debit's statement beside its envelope
        statement: super::gas::statement(key.0, key.1),
        // PR A review, finding 4: a third party's derived holder debited
        holder: super::gas::holder_derived(key.0, message),
        // CTR-UA-0065: the verify rows of the registry the operation's contract binds (the chain profile's)
        registry: chain_profile.registry.as_deref(),
        // review X-1, KP-13: each PQ kind's verify row read on its own verifier's path
        precompiled,
        slots,
    };
    // a direct transfer's own row: with the auditor's copy, or without one; a form its prepare named says which itself
    let own = [super::gas::AUDITED.to_owned()];
    let variants = match variants.is_empty() && super::gas::audited((key.0, key.1), message) {
        true => &own,
        false => variants,
    };
    super::gas::quoted_over(
        &chain_profile.gas,
        &chain_profile.gas_opt_in,
        &sdk.gas_tables,
        app,
        key,
        variants,
        len,
        &op,
    )
}

/// A self-relay quote `q` of an operation on `chain` by a signer of kind `signer` (an `msig`'s `slots`: [`msig_slots`]), whose unsigned calldata is `unsigned` bytes,
/// once signed into the calldata `signed` to `to` (owner 2026-11-19, G3 at `submit`, Q5 at a gateway operation's self-relay
/// `resend`, from the row's stored signed calldata): its figures at the real signature's length ([`super::gas::signed_gas`]),
/// never below `q`'s (`q` itself when nothing grew); a whole figure above `Limits::max_gas` `SignedGasAboveCap`, one above the
/// regular or the total cap ([`above_caps`]) `GasAboveTxCap` (PR A review, finding 3: as `self_relay` checks it), a cost above the
/// caps `FeeAboveCap`; on a `Linea` chain profile a cost above the one `q` names `QuoteRaised` with the new quote. `q`'s own whole figure is read back from its `gas`, never from its gas limit, which a cap may have cut.
/// `statement` and `check`: the operation's ([`super::gas::statement`], [`Check`]). `own`: the operation's own figure at the signed calldata where the
/// caller recomputed it (a gateway row's `resend`, PR A review finding 2): the larger of it and `q`'s, so a quote of another entry,
/// kind or lane state never lowers it.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn signed_quote(
    sdk: &Sdk,
    chain: &str,
    (signer, statement, check): (u16, Option<bool>, Check),
    slots: &[u16],
    unsigned: usize,
    q: &SubmitQuote,
    to: Address,
    signed: &[u8],
    own: Option<Figure>,
) -> Result<SubmitQuote, SdkError> {
    let calldata = signed;
    let signed = calldata.len();
    let c = sdk.chain(chain)?;
    // M17 (review 2026-11-20): the caller's quote never lowers the regular bound either: a quote naming no regular part (0)
    // is read as whole, and the operation's own bound (`own`) is the floor
    let asked = q.gas.unwrap_or(q.gas_limit);
    // a simulated figure, or one of no source, was asked as it is
    let whole = match &q.gas_from {
        Some(f) if f.base != GasFrom::Estimate => super::gas::without_margin(asked),
        _ => asked,
    };
    let regular = match q.regular_gas {
        0 => whole,
        r => r.min(whole),
    };
    // review X-1: the signer's row read on the chain's verify path, as the quote read it
    let precompiled = super::gas::precompiled_for(
        sdk,
        &c.chain_profile,
        signer,
        slots,
        &serde_json::Value::Null,
        &serde_json::Value::Null,
    )
    .await?;
    let counted = super::gas::counted_bytes(
        &c.chain_profile.gas,
        &c.chain_profile.gas_opt_in,
        &sdk.gas_tables,
        signer,
        slots,
        c.chain_profile.registry.as_deref(),
        &precompiled,
        q.gas_from.as_ref(),
        unsigned,
        (statement, check),
    );
    let tx = super::gas::tx_gas(
        &c.chain_profile.gas,
        &c.chain_profile.gas_opt_in,
        &sdk.gas_tables,
    )
    .ok_or(SdkError::GasUnquoted)?;
    // the signature's growth is calldata: regular gas
    let split = matches!(&q.gas_from, Some(f) if f.base != GasFrom::App);
    let mut now = super::gas::signed_gas((regular, whole), counted, signed, &tx, split);
    let mut gas_from = q.gas_from.clone();
    if let Some(f) = own {
        if f.whole > now.1 {
            gas_from = Some(f.from);
        }
        now = (now.0.max(f.regular), now.1.max(f.whole));
    }
    if sdk.limits.max_gas.is_some_and(|m| now.1 > m) {
        return Err(SdkError::SignedGasAboveCap);
    }
    // what the person confirmed stays the limit where the figure did not grow
    let (gas, limit) = match now.1 > whole {
        true => {
            let gas = super::gas::with_margin(now.1).max(asked);
            (gas, gas)
        }
        false => (asked, asked.min(q.gas_limit)),
    };
    // the caps held whether or not anything grew (M17)
    let (_, _, pool) = evm(sdk, chain)?;
    let block = pool.block_gas().await.map_err(sim)?;
    let (regular, whole) = now;
    let gas_limit = above_caps(
        &sdk.limits,
        &c.chain_profile,
        regular,
        whole,
        limit,
        block.limit,
    )?;
    // an L1 data fee is of the signed calldata's length (plan T38): read again even when the gas did not move
    if gas_limit == q.gas_limit && regular == q.regular_gas && c.chain_profile.l1_fee.is_none() {
        return Ok(q.clone());
    }
    let mut out = SubmitQuote {
        gas_limit,
        regular_gas: regular,
        gas: Some(gas),
        gas_from,
        ..q.clone()
    };
    // asked over as many public bytes: no row binds the signed ones yet. Linea's estimate runs the call and refuses one that
    // reverts, so it alone is asked over the call itself
    let asked = match c.chain_profile.l1_fee {
        Some(crate::L1Fee::Linea) => calldata.to_vec(),
        _ => probe(signed),
    };
    with_l1_confirmed(sdk, chain, &mut out, to, &asked, whole, &q.max_cost).await?;
    Ok(out)
}

pub(crate) use crate::wallet::families::{check_gateways, kept_gateways};

impl Op {
    /// The quote of `prepared` on `path` (spec §13.3). `PreparedUnknown`, `PreparedStale` (expired or its lane nonce moved),
    /// `SubmitPathNone`, `PayerDelegated`, `GasUnquoted` (a self-relay with no gas figure for the operation's key; a gateway
    /// quote reports `gas: None` instead), `GasCountUnknown` (a row of the operation's key grows with a count the SDK cannot
    /// read from it, on every path; owner 2026-11-19, I1), `GasAboveTxCap`, `FeeAboveCap`. A decrypting operation's quote
    /// (a confidential debit, core-l0 G-1, ARCH-POS-0013) makes no request: its inputs were read by `prepare` before the
    /// decryption, its gateways are the chain profile's, its payer's nonce this session's floor; `submit` checks its
    /// freshness, the gateways and the payer (`PayerDelegated`, the nonce) after the holder confirms.
    pub async fn quote(
        &self,
        prepared: Arc<Prepared>,
        path: SubmitPath,
    ) -> Result<SubmitQuote, SdkError> {
        self.quote_inner(prepared, path, None).await
    }

    /// [`Op::quote`] with the app's own gas figure for the operation (execution gas, one total for base and verify), used only
    /// when the tables lack its base or its verify row (owner 2026-11-19); the quote names it `App` for both. For
    /// `mtxExecute` (owner 2026-11-19, ruling 5) the figure is instead its inner call's, added to the wallet's rows (never a
    /// total; without the rows the operation is unquoted, and `quote` without a figure leaves it unquoted: a self-relay is
    /// `GasUnquoted`, a relayed quote reports `gas: None`). A figure above `Limits::max_gas` is `GasAboveTxCap`.
    pub async fn quote_with_gas(
        &self,
        prepared: Arc<Prepared>,
        path: SubmitPath,
        gas: u64,
    ) -> Result<SubmitQuote, SdkError> {
        if self.sdk.limits.max_gas.is_some_and(|m| gas > m) {
            return Err(SdkError::GasAboveTxCap);
        }
        self.quote_inner(prepared, path, Some(gas)).await
    }

    async fn quote_inner(
        &self,
        prepared: Arc<Prepared>,
        path: SubmitPath,
        app: Option<u64>,
    ) -> Result<SubmitQuote, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                Op::known(&sdk, &prepared)?;
                // core-l0 G-1: a decrypting operation's quote makes no request (its inputs were read before the decryption;
                // `submit` checks its freshness after the holder confirms)
                let offline = prepared.t.quote.as_ref();
                if offline.is_none() {
                    super::submit::fresh(&sdk, &prepared).await?;
                }
                // a pool entry's own account is only ever chosen (ZAP-0059)
                super::pool_door::has_path(&sdk, &prepared, &path)?;
                // the amount the relayer takes (a PERCENT envelope's computed fee, never its rate: P2-4)
                let fee = fee_of(prepared.t.name, &prepared.t.message)?;
                // a pool entry's envelope names none: its relayer's is the one confirmed with it
                let paid = prepared.t.pool.get().and_then(|p| p.paid.as_ref());
                let paid = paid.map(|(_, f)| *f);
                #[cfg(feature = "pqz")]
                let paid = paid.or(prepared.t.pqz_pool.get().and_then(|p| p.paid()));
                let paid = paid.map_or(fee.clone(), |f| f.to_string());
                let chain = sdk.chain(&prepared.chain())?;
                let gateways = chain.gateways.as_ref().map_or(0, |g| g.len());
                // no signature here (ruling 1): the gas figure of the operation's key (ruling B, the gas-table rulings), on
                // every path
                let unsigned = super::submit::unsigned(&prepared)?;
                let signer = signer_kind(&sdk, &prepared).await?;
                // a Zether pool entry: a pool's nonce is no lane, each of its rows a fresh one's
                let variants = prepared.t.gas_variants.get();
                let fresh = variants.is_some()
                    || prepared
                        .t
                        .lane
                        .as_ref()
                        .is_some_and(|(_, _, n)| n.is_zero());
                let entry = prepared.entry();
                // a group signer's n (plan Task 17): `members`, read from its key data
                let members = super::bls_multi::members(&prepared.signer());
                // an `msig`'s: the kinds of the slots that sign, a decrypting operation's read before the decryption
                let slots = match offline {
                    Some(o) => o.slots.clone(),
                    None => msig_slots(&sdk, &prepared).await?,
                };
                let (extra, message) = (&prepared.t.extra, &prepared.t.message);
                let attached = match offline {
                    Some(_) => vec![],
                    None => attached_slots(&sdk, &prepared.chain(), extra, message).await?,
                };
                // review X-1, KP-13: the chain's verify path of the signer's (and an attached signature's) PQ kind
                let precompiled = match offline {
                    Some(o) => o.precompiled.clone(),
                    None => {
                        super::gas::precompiled_for(
                            &sdk,
                            &chain.chain_profile,
                            signer,
                            &[slots.as_slice(), &attached].concat(),
                            extra,
                            message,
                        )
                        .await?
                    }
                };
                let figure = figure(
                    &sdk,
                    &chain.chain_profile,
                    (&entry, prepared.t.kind, signer, fresh),
                    extra,
                    message,
                    &fee,
                    app,
                    super::gas::Calldata::Unsigned(unsigned.calldata.len()),
                    members,
                    &slots,
                    &attached,
                    &precompiled,
                    variants.map_or(&[], Vec::as_slice),
                    offline.and_then(|o| o.sum.as_ref()),
                    offline.map_or(Check::None, |o| o.check),
                )?;
                let gateway = || SubmitQuote {
                    path: SubmitPath::Gateway,
                    payer: None,
                    gas_limit: 0,
                    regular_gas: 0,
                    gas: figure.as_ref().map(|f| f.gas),
                    gas_from: figure.as_ref().map(|f| f.from.clone()),
                    max_fee_per_gas: "0".into(),
                    max_priority_fee_per_gas: "0".into(),
                    max_cost: "0".into(),
                    fee_to_relayer: paid.clone(),
                    gateways: (0..gateways as u32).collect(),
                    tx_nonce: 0,
                    tx_type: 0,
                };
                let asked = !matches!(path, SubmitPath::SelfRelay { .. });
                let at = match gateways > 0 && door_a(&prepared) && asked {
                    true => Some(super::pool_door::quoted(&sdk, &prepared).await),
                    false => None,
                };
                let payer = match path {
                    SubmitPath::Gateway | SubmitPath::Auto { .. }
                        if gateways > 0 && door_a(&prepared) =>
                    {
                        // a pool entry's: where its post goes and no other
                        if let Some(at) = at.transpose()?.flatten() {
                            return Ok(SubmitQuote {
                                gateways: at,
                                ..gateway()
                            });
                        }
                        // a decrypting operation's: every gateway of the chain profile, `submit` keeps those that
                        // announce the chain after the holder confirms
                        let kept = match offline {
                            Some(_) => (0..gateways as u32).collect(),
                            None => check_gateways(&sdk, &prepared.chain()).await?,
                        };
                        return Ok(SubmitQuote {
                            gateways: kept,
                            ..gateway()
                        });
                    }
                    SubmitPath::Gateway => return Err(SdkError::SubmitPathNone),
                    SubmitPath::Auto { payer: None } => return Err(SdkError::SubmitPathNone),
                    SubmitPath::Auto { payer: Some(p) } | SubmitPath::SelfRelay { payer: p } => p,
                };
                self_relay(
                    &sdk,
                    &prepared.chain(),
                    &payer,
                    Address::from(prepared.t.entry_contract()),
                    U256::ZERO,
                    Bytes::from(unsigned.calldata),
                    paid,
                    true,
                    figure,
                    offline,
                )
                .await
            })
            .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod quote_inputs_tests {
    use super::{QuoteInputs, PROBE, U256};

    /// core-l0 G-1: a decrypting operation's L1 figure, computed locally from the two probes.
    #[test]
    fn l1_of_bounds_by_the_probes() {
        let o = |l1| QuoteInputs {
            signer: 0,
            slots: Vec::new(),
            sum: None,
            check: super::Check::None,
            block_limit: 0,
            base_fee: true,
            fees: (0, 0),
            precompiled: Vec::new(),
            l1,
            linea: None,
        };
        assert_eq!(o(None).l1_of(5000), U256::ZERO);
        let q = o(Some((U256::from(100), U256::from(300))));
        assert_eq!(
            q.l1_of(10),
            U256::from(100),
            "the first probe's up to its size"
        );
        assert_eq!(q.l1_of(PROBE), U256::from(100));
        assert_eq!(q.l1_of(PROBE + 1), U256::from(101), "the slope rounded up");
        assert_eq!(q.l1_of(3 * PROBE), U256::from(500));
    }

    /// Point 3 of docs/clients/scaas-sdk.md#linea-local-quote: the size of bytes that do not compress, as the live chain's own answers
    /// gave it (the sender and the unsigned envelope were 60 bytes beside the calldata), and the longest input it prices.
    #[test]
    fn linea_size_is_the_chains() {
        use super::{linea_size, LINEA_INPUT};
        let live = [
            (1_000, 1_088),
            (8_000, 8_128),
            (30_000, 30_304),
            (60_000, 60_544),
            (100_000, 100_864),
        ];
        for (data, size) in live {
            assert_eq!(linea_size(data + 60).unwrap(), size, "{data} bytes");
        }
        // the control: what is sent, its signature with it (67 bytes more, the sender 20 less), is no bound
        assert!(live[2..]
            .iter()
            .all(|(n, size)| (*n + 60 + 67) < *size as usize));
        assert!(linea_size(LINEA_INPUT).is_ok());
        let over = linea_size(LINEA_INPUT + 1).map_err(|e| e.code());
        assert_eq!(over, Err("GasAboveTxCap"));
        assert_eq!(LINEA_INPUT, 262_144);
    }

    /// The envelope counted is that of the longest fields a call without value has, its sender with it, to the byte.
    #[test]
    fn linea_envelope_is_the_longest() {
        let max = u64::MAX;
        let mut q = crate::op::SubmitQuote {
            path: crate::op::SubmitPath::Gateway,
            payer: None,
            gas_limit: max,
            regular_gas: 0,
            gas: None,
            gas_from: None,
            max_fee_per_gas: max.to_string(),
            max_priority_fee_per_gas: max.to_string(),
            max_cost: "0".into(),
            fee_to_relayer: "0".into(),
            gateways: vec![],
            tx_nonce: max,
            tx_type: 2,
        };
        let long = |q: &crate::op::SubmitQuote, chain| {
            let data = vec![1; 70_000];
            let tx = crate::op::submit::evm_tx(chain, q, [1; 20], U256::ZERO, data).unwrap();
            tx.unsigned().unwrap().len() + 20 - 70_000
        };
        assert_eq!(long(&q, max), super::LINEA_ENVELOPE);
        q.tx_nonce = 7;
        assert!(long(&q, 59_144) < super::LINEA_ENVELOPE, "a usual one");
    }

    /// Never below what the chain asks of a call of that length, whatever its bytes compress to, at the gas counted: every size from
    /// nothing to the length with the header, packed as the chain packs it, in its own integer division.
    #[test]
    fn linea_figure_covers_every_compressed_size() {
        use super::{linea_priority, linea_size, LineaCosts};
        let costs = LineaCosts {
            fixed: 30_000_000,
            variable: 1_000_000_000,
        };
        // at 5,048 bytes the three of the header begin another element
        for (n, gas) in [(97, 21_000), (5_048, 700_000), (33_333, 9_999_999)] {
            let own = linea_priority(costs, linea_size(n).unwrap(), gas);
            for c in 0..=n + 3 {
                let size = (c as u128 * 8).div_ceil(254) * 32;
                let asked = costs.variable * size / u128::from(gas) + costs.fixed;
                assert!(own >= (asked * 12).div_ceil(10), "{c} of {n} bytes");
            }
        }
        // by hand: 1.2 × (10 × 32 ÷ 7 + 3) = 58.45…, rounded up; no gas divides by one
        let small = LineaCosts {
            fixed: 3,
            variable: 10,
        };
        assert_eq!(linea_priority(small, 32, 7), 59);
        assert_eq!(linea_priority(small, 32, 0), 388);
    }

    #[cfg(any(feature = "pqz", feature = "zether"))]
    #[test]
    fn probe_incompressible() {
        let p = super::probe(PROBE);
        assert_eq!(p.len(), PROBE);
        let words: Vec<&[u8]> = p.chunks(32).collect();
        assert!(
            words.windows(2).all(|w| w.first() != w.get(1)),
            "no repeated word"
        );
    }
}
