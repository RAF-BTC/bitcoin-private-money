//! pbit-btc — Bitcoin side of PrivateBIT v0 (spec/PBIT-v0.md §7, §8.2 V-1). Owner: A
//! (decisions/02-wave2-plan.md).
//!
//! - [`Rpc`]: bitcoind JSON-RPC with cookie auth and [`Rpc::assert_regtest`];
//! - [`fetch_block`]: `getblock` verbosity 3 with prevouts, fee and BIP141 vsize per tx;
//! - [`extract_envelopes`] / [`envelope_leaf`]: strict canonical envelope (§7.1);
//! - [`mempool_envelopes`]: the same envelopes, read from transactions still in the mempool;
//! - [`publish`] / [`recover_commit`]: commit `P2TR(K, leaf)`, reveal via the leaf, cancel via
//!   the key path (§7.2, DRAFT 0.3).

pub mod block;
pub mod envelope;
pub mod mempool;
pub mod publish;
pub mod rpc;
#[cfg(test)]
mod test_node;

pub use block::{fetch_block, BlockData, CarrierTx};
pub use envelope::{envelope_leaf, extract_envelopes, parse_envelope_leaf};
pub use mempool::mempool_envelopes;
pub use publish::{
    prepare_publish, prepare_publish_from, publish, publish_with, recover_commit, CannotFund,
    Coins, CommitInfo, Prepared, Published, SubmitError, SubmitMode, V0_MIN_CARRIER_FEERATE,
};
pub use rpc::Rpc;
