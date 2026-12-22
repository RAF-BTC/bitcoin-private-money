//! Refusals of the command line that need no node: a state directory of the earlier relayer, and a
//! manifest that this build cannot serve.
use bitcoin::hashes::{sha256, Hash};
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch_dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Runs the relayer, which must fail, and returns its error text.
fn refusal(state: &Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_pbit-relayer"))
        .arg("--state")
        .arg(state)
        .args(args)
        .output()
        .unwrap();
    assert!(!out.status.success(), "{args:?} must fail");
    String::from_utf8(out.stderr).unwrap()
}

#[test]
fn an_old_state_directory_gives_an_instruction() {
    let state = scratch_dir("A-core-relayer-old-state");
    // config.json as the relayer of the 664-byte records wrote it
    std::fs::write(
        state.join("config.json"),
        r#"{"rpc_url":"http://127.0.0.1:9","cookie":"none","wallet":"w","min_fee":1,"vk_count":1,"manifest_id":"00","accept_unpaid":false,"unpaid_budget":{"max_per_block":1,"max_sat_per_day":5000,"max_queued":10}}"#,
    )
    .unwrap();
    for args in [
        &["address"][..],
        &["status"],
        &["submit", "record.hex"],
        &["publish", "--max-batch", "8"],
        &["recover", "--commit", &format!("{}:0", "00".repeat(32))],
    ] {
        let e = refusal(&state, args);
        assert!(
            e.contains("not made by this version") && e.contains("init") && e.contains("mnemonic"),
            "{args:?}: {e}"
        );
    }
    std::fs::remove_dir_all(&state).unwrap();
}

#[test]
fn init_refuses_a_manifest_it_cannot_serve_and_leaves_no_state() {
    let dir = scratch_dir("A-core-relayer-init");
    let (state, manifest) = (dir.join("state"), dir.join("manifest.json"));
    let system = "groth16-bls12-381/arkworks-0.6/R_transfer-v0.1";
    let text = format!(r#"{{"protocol":"PBIT","vks":[{{"index":0,"system":"{system}"}}]}}"#);
    std::fs::write(&manifest, &text).unwrap();
    let init = |sha256: &str| {
        refusal(
            &state,
            &[
                "init",
                "--rpc-url",
                "http://127.0.0.1:9",
                "--cookie",
                "none",
                "--wallet",
                "w",
                "--manifest",
                manifest.to_str().unwrap(),
                "--manifest-id",
                &"07".repeat(36),
                "--manifest-sha256",
                sha256,
                "--min-fee",
                "1",
            ],
        )
    };
    let e = init(&"00".repeat(32));
    assert!(e.contains("does not match --manifest-sha256"), "{e}");
    let e = init(&sha256::Hash::hash(text.as_bytes()).to_string());
    assert!(
        e.contains(system) && e.contains("implements only \"halo2-ipa-vesta/"),
        "{e}"
    );
    assert!(!state.exists());
    std::fs::remove_dir_all(&dir).unwrap();
}
