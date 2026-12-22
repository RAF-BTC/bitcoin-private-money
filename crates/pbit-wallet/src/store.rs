//! Local wallet files. One directory per user (`--home`); nothing is shared between wallets.
//!
//! - `wallet.json`  persistent: mnemonic, birth height, deployment, record counter, records not yet final
//!   and the raw Bitcoin transactions of self-publications whose commit is not yet spent.
//! - `cache.json`   disposable: everything learned by scanning. Deleting it and running `pbit sync`
//!   rebuilds it from the seed and the blocks (spec §10 "Restore").
//! - `ledger.json`  disposable: the in-process ledger state (owned by pbit-ledger's save/load). A file
//!   this version cannot use is replaced by reading the chain again.
//!
//! Files are written atomically (temp file + rename) with mode 0600: `wallet.json` holds the seed words
//! in clear. Encryption at rest is not implemented (regtest test wallet).
use anyhow::{bail, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const WALLET_FORMAT: &str = "pbit-wallet/1";

pub struct Home {
    dir: PathBuf,
}

impl Home {
    pub fn new(dir: PathBuf) -> Self {
        Home { dir }
    }
    pub fn dir(&self) -> &Path {
        &self.dir
    }
    pub fn wallet_path(&self) -> PathBuf {
        self.dir.join("wallet.json")
    }
    pub fn cache_path(&self) -> PathBuf {
        self.dir.join("cache.json")
    }
    pub fn ledger_path(&self) -> PathBuf {
        self.dir.join("ledger.json")
    }
    pub fn exists(&self) -> bool {
        self.wallet_path().exists()
    }

    pub fn create(&self, w: &WalletFile) -> Result<()> {
        if self.exists() {
            bail!(
                "A wallet already exists in {}. Use another --home.",
                self.dir.display()
            );
        }
        fs::create_dir_all(&self.dir)
            .with_context(|| format!("cannot create {}", self.dir.display()))?;
        restrict_dir(&self.dir)?;
        self.save_wallet(w)
    }

    pub fn load_wallet(&self) -> Result<WalletFile> {
        if !self.exists() {
            bail!(
                "No wallet in {}. Run `pbit init` or `pbit restore` first.",
                self.dir.display()
            );
        }
        let w: WalletFile = read_json(&self.wallet_path())?;
        if w.format != WALLET_FORMAT {
            bail!("Unsupported wallet file format {:?}.", w.format);
        }
        Ok(w)
    }
    pub fn save_wallet(&self, w: &WalletFile) -> Result<()> {
        write_json(&self.wallet_path(), w)
    }

    /// Missing cache = fresh scan from the birth height.
    pub fn load_cache(&self) -> Result<Cache> {
        let p = self.cache_path();
        if !p.exists() {
            return Ok(Cache::default());
        }
        read_json(&p)
    }
    pub fn save_cache(&self, c: &Cache) -> Result<()> {
        write_json(&self.cache_path(), c)
    }
    pub fn remove_cache(&self) -> Result<()> {
        let p = self.cache_path();
        match fs::remove_file(&p) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(e).with_context(|| format!("cannot remove {}", p.display()))
            }
            _ => Ok(()),
        }
    }
}

/// Persistent part of the wallet.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct WalletFile {
    pub format: String,
    pub network: String,
    /// BIP-39 words. Secret.
    pub mnemonic: String,
    pub birth_height: u32,
    /// Path of the deployment file (manifest and node). See `config.rs`.
    pub deployment: Option<PathBuf>,
    pub next_record_id: u32,
    /// Records this wallet built that are not yet final on chain, and self-publications whose commit
    /// output is not yet spent. Kept here, not in the cache, so that deleting the cache never loses a
    /// record that still has to be published or a commit that still has to be swept (spec 0.9 §3.2 Δ9).
    pub outbox: Vec<Outgoing>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Outgoing {
    pub id: u32,
    pub kind: String,
    pub created_at_height: u32,
    pub expiry_height: u32,
    pub amount: u64,
    pub to: String,
    pub relayer_fee: u64,
    /// LE hex of the two nullifiers this record spends.
    pub nullifiers: [String; 2],
    pub record_hex: String,
    /// Human-readable state, refreshed at every `pbit sync`.
    pub status: String,
    /// Tip when the record was first exported for a relayer (`pbit export-record`).
    #[serde(default)]
    pub exported_at_height: Option<u32>,
    /// Our own self-publication of this record, if any. The commit key is derived from the record
    /// (spec 0.9 §3.2 `commit_key(P)`), so it is not stored.
    #[serde(default)]
    pub publication: Option<Publication>,
}

/// Raw transactions of a self-publication, kept until the commit output is spent by a transaction
/// with `FINAL_CONFIRMATIONS` (spec 0.9 §3.2 Δ9), even after the record expires: after a reorg Core
/// drops them (anti-fee-sniping nLockTime) and the wallet sends them again; an unrevealed commit can
/// only be swept with the record bytes.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Publication {
    pub commit: SignedTx,
    pub commit_vout: u32,
    pub reveal: SignedTx,
    /// Key-path cancellation (`pbit cancel`), if the user asked for one.
    pub cancel: Option<SignedTx>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SignedTx {
    pub txid: String,
    pub hex: String,
}

/// Disposable part: rebuilt by scanning.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Cache {
    pub synced_height: Option<u32>,
    pub synced_hash: Option<String>,
    pub notes: Vec<OwnedNote>,
    pub events: Vec<Event>,
    /// Heights of all valid records seen in the last scan window, for the anonymity-set hint.
    pub recent_record_heights: Vec<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct OwnedNote {
    pub cm: String,
    pub position: u64,
    pub v: u64,
    pub rho: String,
    pub rcm: String,
    pub nf: String,
    pub height: u32,
    pub txid: String,
    pub output: u8,
    pub spent_height: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Event {
    pub height: u32,
    pub txid: String,
    /// "received", "sent", "minted", "burned"
    pub kind: String,
    pub amount: u64,
}

fn read_json<T: DeserializeOwned>(p: &Path) -> Result<T> {
    let text = fs::read_to_string(p).with_context(|| format!("cannot read {}", p.display()))?;
    serde_json::from_str(&text).with_context(|| format!("{} is damaged", p.display()))
}

fn write_json<T: Serialize>(p: &Path, v: &T) -> Result<()> {
    let text = serde_json::to_string_pretty(v)? + "\n";
    write_private(p, text.as_bytes())
}

/// Atomic write with owner-only permissions.
pub fn write_private(p: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = p.with_extension("tmp");
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("cannot write {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, p).with_context(|| format!("cannot replace {}", p.display()))?;
    Ok(())
}

fn restrict_dir(d: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(d, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("pbit-store-test-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }
    fn wallet() -> WalletFile {
        WalletFile {
            format: WALLET_FORMAT.into(),
            network: "regtest".into(),
            mnemonic: "test words".into(),
            birth_height: 7,
            deployment: None,
            next_record_id: 0,
            outbox: vec![],
        }
    }

    #[test]
    fn create_load_and_refuse_overwrite() {
        let h = Home::new(tmpdir("create"));
        assert!(h.load_wallet().is_err());
        h.create(&wallet()).unwrap();
        assert_eq!(h.load_wallet().unwrap(), wallet());
        assert!(
            h.create(&wallet()).is_err(),
            "never overwrite an existing wallet"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(h.wallet_path()).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(h.dir()).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        fs::remove_dir_all(h.dir()).unwrap();
    }

    #[test]
    fn deleting_the_cache_keeps_the_wallet_and_outbox() {
        let h = Home::new(tmpdir("cache"));
        let mut w = wallet();
        w.outbox.push(Outgoing {
            id: 0,
            kind: "transfer".into(),
            created_at_height: 10,
            expiry_height: 154,
            amount: 37,
            to: "pbrt1..".into(),
            relayer_fee: 0,
            nullifiers: ["00".into(), "01".into()],
            record_hex: "00".into(),
            status: "ready".into(),
            exported_at_height: Some(12),
            publication: Some(Publication {
                commit: SignedTx {
                    txid: "c0".into(),
                    hex: "02c0".into(),
                },
                commit_vout: 1,
                reveal: SignedTx {
                    txid: "e0".into(),
                    hex: "02e0".into(),
                },
                cancel: None,
            }),
        });
        h.create(&w).unwrap();
        let c = Cache {
            synced_height: Some(99),
            ..Cache::default()
        };
        h.save_cache(&c).unwrap();
        assert_eq!(h.load_cache().unwrap().synced_height, Some(99));
        fs::remove_file(h.cache_path()).unwrap();
        assert_eq!(h.load_cache().unwrap(), Cache::default());
        assert_eq!(
            h.load_wallet().unwrap().outbox,
            w.outbox,
            "records and raw transactions survive"
        );
        fs::remove_dir_all(h.dir()).unwrap();
    }
}
