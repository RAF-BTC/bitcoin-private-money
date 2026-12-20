//! Minimal JSON-RPC client for Bitcoin Core (cookie authentication), spec §7 / plan "pbit-btc".

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use bitcoin::BlockHash;
use serde_json::{json, Value};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

/// A connection to one bitcoind RPC endpoint, optionally scoped to a wallet.
#[derive(Clone)]
pub struct Rpc {
    base: String,
    url: String,
    auth: String,
    agent: ureq::Agent,
}

impl Rpc {
    /// `url` like `http://127.0.0.1:18501`; `cookie_file` is `<datadir>/regtest/.cookie`.
    /// The cookie is read once: restart the node => build a new `Rpc`.
    pub fn new(url: &str, cookie_file: &Path) -> Result<Self> {
        let cookie = std::fs::read_to_string(cookie_file)
            .with_context(|| format!("reading cookie file {}", cookie_file.display()))?;
        let cookie = cookie.trim();
        if !cookie.contains(':') {
            bail!("malformed cookie file {}", cookie_file.display());
        }
        let auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(cookie)
        );
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(600))
            .build();
        let base = url.trim_end_matches('/').to_string();
        Ok(Self {
            url: base.clone(),
            base,
            auth,
            agent,
        })
    }

    /// Same node, requests routed to wallet `name` (`/wallet/<name>`).
    pub fn wallet(&self, name: &str) -> Rpc {
        Rpc {
            url: format!("{}/wallet/{}", self.base, name),
            ..self.clone()
        }
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value> {
        self.call_inner(method, params)?
            .map_err(|e| anyhow!("rpc {method} error: {e}"))
    }

    /// Like [`Rpc::call`], but `None` when the node answers RPC_INVALID_ADDRESS_OR_KEY (-5), its
    /// "not found" error (for example a transaction that has just left the mempool).
    pub fn call_opt(&self, method: &str, params: Value) -> Result<Option<Value>> {
        match self.call_inner(method, params)? {
            Ok(v) => Ok(Some(v)),
            Err(e) if e["code"] == -5 => Ok(None),
            Err(e) => bail!("rpc {method} error: {e}"),
        }
    }

    /// The result, or the node's JSON error object.
    fn call_inner(&self, method: &str, params: Value) -> Result<std::result::Result<Value, Value>> {
        let body = json!({"jsonrpc": "1.0", "id": "pbit", "method": method, "params": params});
        let resp = match self
            .agent
            .post(&self.url)
            .set("Authorization", &self.auth)
            .send_json(body)
        {
            Ok(r) => r,
            // bitcoind answers RPC-level errors with HTTP 500 and a JSON body
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => return Err(anyhow!("rpc transport error calling {method}: {e}")),
        };
        let status = resp.status();
        let v: Value = resp
            .into_json()
            .map_err(|e| anyhow!("rpc {method}: HTTP {status}, body is not JSON ({e})"))?;
        if !v["error"].is_null() {
            return Ok(Err(v["error"].clone()));
        }
        Ok(Ok(v["result"].clone()))
    }

    /// Refuses to continue unless the node reports `chain == "regtest"` (charter §5, plan rule 1).
    pub fn assert_regtest(&self) -> Result<()> {
        let info = self.call("getblockchaininfo", json!([]))?;
        match info["chain"].as_str() {
            Some("regtest") => Ok(()),
            other => bail!(
                "node reports chain {:?}, expected \"regtest\": refusing to continue",
                other
            ),
        }
    }

    pub fn block_count(&self) -> Result<u32> {
        let v = self.call("getblockcount", json!([]))?;
        let n = v
            .as_u64()
            .ok_or_else(|| anyhow!("getblockcount: not a number"))?;
        u32::try_from(n).map_err(|_| anyhow!("block count out of range"))
    }

    pub fn block_hash(&self, h: u32) -> Result<BlockHash> {
        let v = self.call("getblockhash", json!([h]))?;
        let s = v
            .as_str()
            .ok_or_else(|| anyhow!("getblockhash: not a string"))?;
        BlockHash::from_str(s).map_err(|e| anyhow!("getblockhash: bad hash {s}: {e}"))
    }
}
