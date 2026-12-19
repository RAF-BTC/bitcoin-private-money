//! Chain-side types used by the ledger: `BlockData`, `CarrierTx`, `extract_envelopes` come from
//! `pbit-btc` (owner A); `ChainSource` abstracts where blocks come from (RPC or an in-memory chain).
use bitcoin::BlockHash;
pub use pbit_btc::{extract_envelopes, BlockData, CarrierTx, Rpc};

/// Source of active-chain blocks for `Ledger::sync_from`.
pub trait ChainSource {
    /// Height of the active-chain tip.
    fn tip_height(&self) -> anyhow::Result<u32>;
    fn hash_at(&self, height: u32) -> anyhow::Result<BlockHash>;
    fn block(&self, height: u32) -> anyhow::Result<BlockData>;
}

impl ChainSource for Rpc {
    fn tip_height(&self) -> anyhow::Result<u32> {
        self.block_count()
    }
    fn hash_at(&self, height: u32) -> anyhow::Result<BlockHash> {
        self.block_hash(height)
    }
    fn block(&self, height: u32) -> anyhow::Result<BlockData> {
        pbit_btc::fetch_block(self, height)
    }
}
