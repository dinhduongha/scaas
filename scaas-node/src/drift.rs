//! Drift C (R56, GA 2.2#7): mỗi giờ (gọi từ vòng `indexer::run`) đọc `balanceOf(ví nhận)` tại đúng khối ExternalPull đã index (đã final) và báo
//! `blockchain.chain.balance_report`. ExternalPull so tổng với số dư sổ của journal token; node không phán xét gì.
use std::time::Duration;

use alloy::primitives::{Address, U256};
use anyhow::Result;
use serde_json::{json, Value};
use tracing::{info, warn};

use crate::abi::IToken;
use crate::chain::{Chain, SimError};
use crate::external_pull::ExternalPull;
use crate::indexer::receiving_pairs;

pub const EVERY: Duration = Duration::from_secs(3600);

/// Thân báo cáo cho ExternalPull — số dư là chuỗi thập phân (uint256 vượt JSON number).
pub fn report_rows(rows: &[(Address, Address, U256)]) -> Vec<Value> {
    rows.iter()
        .map(|(t, a, b)| json!({"token": format!("{t:#x}"), "address": format!("{a:#x}"), "balance": b.to_string()}))
        .collect()
}

/// Một lần đo. `Ok(false)` = cursor đã chạy trước lúc đọc xong (thử lại); `Ok(true)` = xong (kể cả không có ví).
pub async fn step(chain: &Chain, external_pull: &ExternalPull, chain_key: &str) -> Result<bool> {
    let nc = external_pull.node_config(chain.number, None).await?;
    let pairs = receiving_pairs(&nc);
    let height = nc.indexed_block;
    if pairs.is_empty() || height == 0 {
        return Ok(true);
    }
    let rows = balances(chain, &pairs, height).await?;
    let r = external_pull
        .balance_report(chain_key, height, &report_rows(&rows))
        .await?;
    if !r.stale {
        info!(
            chain = chain.number,
            height,
            mismatch = r.mismatch,
            "balance drift reported"
        );
    }
    Ok(!r.stale)
}

/// The balances at `height` of the tokens that give every one of theirs: a token's own odd answer stops no other token.
async fn balances(
    chain: &Chain,
    pairs: &[(Address, Address)],
    height: u64,
) -> Result<Vec<(Address, Address, U256)>> {
    let mut rows = Vec::new();
    let mut odd = Vec::new();
    for &(token, who) in pairs {
        // at a fixed height, so a stale endpoint answers the same
        let of = IToken::balanceOfCall { who };
        match chain.call_view_at(token, of, height.into()).await {
            Ok(balance) => rows.push((token, who, balance)),
            Err(SimError::Revert(e)) => {
                warn!("{token:#x} gives no balance of {who:#x}: not reported: {e}");
                odd.push(token);
            }
            Err(e) => anyhow::bail!("{e}"),
        }
    }
    // the client adds a token's rows up: a part of them would be a false difference
    rows.retain(|(token, ..)| !odd.contains(token));
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review C-1: a token that does not give a balance has no row, its other wallets' neither, and stops no other token; an endpoint
    /// that fails stops the round.
    #[tokio::test]
    async fn balances_outlive_a_bad_token() {
        use alloy::signers::local::PrivateKeySigner;
        let t = Address::repeat_byte;
        fn answer(r: &Value) -> Value {
            let (p, error) = (
                &r["params"][0],
                |m: &str| json!({"error": {"code": -32000, "message": m}}),
            );
            let input = p["input"].as_str().unwrap();
            match p["to"].as_str().unwrap().get(2..4).unwrap() {
                "01" => json!({"result": U256::from(7)}),
                "02" => error("execution reverted"),
                "03" => error("out of gas"),
                "04" => json!({"result": "0x"}),
                // the first wallet's balance alone
                "05" if input.ends_with("a1") => json!({"result": U256::from(7)}),
                "05" => error("execution reverted"),
                _ => error("busy"),
            }
        }
        let (url, _) = crate::chain::tests::fake_rpc(|r| {
            let mut a = answer(r);
            if let Some(w) = a["result"].as_str().filter(|w| *w != "0x") {
                a["result"] = json!(format!("0x{:0>64}", &w[2..]));
            }
            a
        })
        .await;
        let cfg = crate::config::ChainCfg {
            evm_chain_number: 296,
            rpc_urls: vec![url],
            ..Default::default()
        };
        let chain = Chain::with_signer(&cfg, PrivateKeySigner::random()).unwrap();
        let (a, b) = (t(0xa1), t(0xa2));
        let pairs = [
            (t(5), a),
            (t(5), b),
            (t(2), a),
            (t(3), a),
            (t(4), a),
            (t(1), a),
        ];
        let rows = balances(&chain, &pairs, 9).await.unwrap();
        assert_eq!(rows, [(t(1), a, U256::from(7))]);
        let down = balances(&chain, &[(t(1), a), (t(6), a)], 9).await;
        assert!(
            format!("{:#}", down.unwrap_err()).contains("busy"),
            "the control"
        );
    }

    #[test]
    fn report_rows_are_decimal_strings() {
        let big = U256::from(10u64).pow(U256::from(30u64));
        let rows = report_rows(&[(Address::repeat_byte(1), Address::repeat_byte(2), big)]);
        assert_eq!(rows[0]["balance"], "1000000000000000000000000000000");
        assert_eq!(rows[0]["token"], format!("{:#x}", Address::repeat_byte(1)));
        assert_eq!(
            rows[0]["address"],
            format!("{:#x}", Address::repeat_byte(2))
        );
    }
}
