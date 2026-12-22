//! Minimal JSON-RPC client for Bitcoin Core (cookie authentication), spec §7 / plan "pbit-btc".

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use bitcoin::BlockHash;
use serde_json::{json, Value};
use std::io::Read;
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

fn new_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(600))
        .build()
}

/// A request body that records whether the HTTP client has started to read it. The client reads the
/// body only after it has written the request headers, so an untouched body means that no complete
/// request left this process.
struct TrackedBody<'a> {
    bytes: &'a [u8],
    touched: &'a mut bool,
}

impl Read for TrackedBody<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        *self.touched = true;
        self.bytes.read(buf)
    }
}

/// True if `e` says that the peer closed the connection (a refused connection or a timeout does not).
fn connection_lost(e: &ureq::Error) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, UnexpectedEof};
    std::error::Error::source(e)
        .and_then(|s| s.downcast_ref::<std::io::Error>())
        .is_some_and(|io| {
            matches!(
                io.kind(),
                BrokenPipe | ConnectionAborted | ConnectionReset | UnexpectedEof
            )
        })
}

/// Methods used here that change nothing on the node: asking twice gives the answer of asking once.
fn is_read_only(method: &str) -> bool {
    matches!(
        method,
        "getbestblockhash"
            | "getblock"
            | "getblockchaininfo"
            | "getblockcount"
            | "getblockhash"
            | "getmempoolentry"
            | "getrawmempool"
            | "getrawtransaction"
            | "gettransaction"
            | "gettxout"
            | "testmempoolaccept"
    )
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
        let agent = new_agent();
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

    /// The result, or the node's JSON error object. `Err` means that the node gave no answer.
    ///
    /// bitcoind closes a connection after 30 s without requests, so the next call can find the kept
    /// connection dead. The call is then repeated once, on a new connection, if that cannot execute
    /// it twice: the request had not been sent, or the method is read-only. In the other cases the
    /// error says that the node may have executed the request. A send is not repeated there, because
    /// the second answer can be a wrong refusal: a reveal that was mined in between comes back as
    /// "missing inputs".
    pub(crate) fn call_inner(
        &self,
        method: &str,
        params: Value,
    ) -> Result<std::result::Result<Value, Value>> {
        let body =
            json!({"jsonrpc": "1.0", "id": "pbit", "method": method, "params": params}).to_string();
        let mut sent = false;
        let mut answer = self.post(&self.agent, body.as_bytes(), &mut sent);
        if matches!(&answer, Err(e) if connection_lost(e)) && (!sent || is_read_only(method)) {
            sent = false;
            answer = self.post(&new_agent(), body.as_bytes(), &mut sent);
        }
        let (status, bytes) = answer.map_err(|e| {
            let doubt = if sent && !is_read_only(method) {
                " (the request was sent: the node may have executed it)"
            } else {
                ""
            };
            anyhow!("rpc transport error calling {method}{doubt}: {e}")
        })?;
        let v: Value = serde_json::from_slice(&bytes)
            .map_err(|e| anyhow!("rpc {method}: HTTP {status}, body is not JSON ({e})"))?;
        if !v["error"].is_null() {
            return Ok(Err(v["error"].clone()));
        }
        Ok(Ok(v["result"].clone()))
    }

    /// One HTTP exchange: status and body of the answer. `sent` is set once the client has started to
    /// send the body of the request.
    fn post(
        &self,
        agent: &ureq::Agent,
        body: &[u8],
        sent: &mut bool,
    ) -> std::result::Result<(u16, Vec<u8>), Box<ureq::Error>> {
        let request = agent
            .post(&self.url)
            .set("Authorization", &self.auth)
            .set("Content-Type", "application/json")
            .set("Content-Length", &body.len().to_string());
        let resp = match request.send(TrackedBody {
            bytes: body,
            touched: sent,
        }) {
            Ok(r) => r,
            // bitcoind answers RPC-level errors with HTTP 500 and a JSON body
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => return Err(Box::new(e)),
        };
        let status = resp.status();
        let mut bytes = Vec::new();
        resp.into_reader()
            .read_to_end(&mut bytes)
            .map_err(|e| Box::new(e.into()))?;
        Ok((status, bytes))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_node::{Reply, TestNode};

    #[test]
    fn a_connection_closed_while_idle_is_replaced_and_the_request_runs_once() {
        for reset in [false, true] {
            for method in ["getblockcount", "sendrawtransaction", "sendtoaddress"] {
                let node = TestNode::start(move |_, _, before| match (before, reset) {
                    (0, false) => Reply::ResultThenClose(json!(1)),
                    (0, true) => Reply::ResultThenReset(json!(1)),
                    _ => Reply::Result(json!(2)),
                });
                assert_eq!(node.rpc.call(method, json!([])).unwrap(), 1);
                node.wait_closed(1);
                let second = node.rpc.call(method, json!([]));
                assert_eq!(second.unwrap(), 2, "{method}, reset {reset}");
                assert_eq!(node.seen(), [method, method], "{method}, reset {reset}");
            }
        }
    }

    #[test]
    fn a_request_that_may_have_run_is_repeated_only_if_read_only() {
        // the node takes the request and closes the connection without an answer
        let node = TestNode::start(|_, _, before| match before {
            0 => Reply::Close,
            _ => Reply::Error(-27, "Transaction outputs already in utxo set"),
        });
        let e = node.rpc.call("sendrawtransaction", json!(["00"]));
        let e = e.unwrap_err().to_string();
        assert!(e.contains("the node may have executed it"), "{e}");
        assert_eq!(node.seen(), ["sendrawtransaction"], "sent once");

        let node = TestNode::start(|_, _, before| match before {
            0 => Reply::Close,
            _ => Reply::Result(json!(7)),
        });
        assert_eq!(node.rpc.block_count().unwrap(), 7);
        assert_eq!(node.seen(), ["getblockcount", "getblockcount"]);

        // one repetition, not more
        let node = TestNode::start(|_, _, _| Reply::Close);
        assert!(node.rpc.block_count().is_err());
        assert_eq!(node.seen().len(), 2);
    }
}
