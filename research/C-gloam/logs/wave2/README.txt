Wave 2 (C) — regtest end-to-end, 2026-12-17 ~11:10–11:25 UTC
Node: bitcoind v32.1.0 -regtest, datadir research/C-gloam/w2/regtest, rpc 18503, p2p 18513, -listen=0 -connect=0,
      chain=regtest checked before use; stopped at height 142 (99_final_chain.json).
ord 0.29.2 server 127.0.0.1:18523 (data research/C-gloam/w2/ord), stopped.
Binaries: target/release/pbit (C), pbit-ledger (B), pbit-relayer (A), examples/regtest_deployment (C).
Deployment: INSECURE single-party Groth16 keys (seed = SHA256 of a label, not logged); VK inscribed
  d34c3cc0…i0; manifest inscribed 6319681417e8…26cai0, activation 115; ord serves manifest bytes with the same
  SHA256 (f6e3beb3…). Issuer test key kept in w2/deploy/issuer.key (0600), never printed.
Files:
  10_inscribe_vk.json, 11_inscribe_manifest.json   ord outputs (mnemonic field removed)
  20_scenario.log      init x4 (backup words filtered out), mint 100, Alice->Bob 37, Bob->Carla 12, feerate floor
  21_restore.log       cache+ledger deleted; restore from words+birth; late birth; bad words
  22_digests.log       state digests of 6 wallet ledgers agree (2f387320… at 126)
  23_relayer_burn.log  fee note to relayer address, export-record (664 B), self-publish fallback; burn 5 with warnings
  24_reorg.log         invalidate/reconsider block 130; outbox finality under reorg
  25_relayer_e2e.log   payment through A's pbit-relayer; Bob's Core wallet not involved; digests agree (31044a19…)
  30_tests.log         cargo test pbit-core (encryption, address) + pbit-wallet; Node vector cross-check

Later additions (2026-12-17/19):
  31_tests_draft07.log            cargo test pbit-wallet after DRAFT 0.6/0.7 changes: 18/18 (shared workspace, before the ledger break)
  32_carrier_sighash_fee.log      4 self-published carriers: 1 input, 64-byte (SIGHASH_DEFAULT) signature, fee inside the carrier, 2 sat/vB
  33_tests_scratch_ledgerpatch.log  cargo test pbit-wallet in a scratch copy where only pbit-ledger/src/lib.rs:317 is patched
                                  to the new pbit-btc extract_envelopes(tx, prevouts) signature (URGENT W2-3)
  ../review-A-code/               attacks for REVIEW-of-A-code.md (non-canonical envelopes, relayer fee note, batch void by reorg)
  34_tests_anchor6.log            cargo test pbit-wallet, DRAFT 0.8 (anchor depth 6): 20/20 (scratch copy)
  35_c123_regtest.{sh,log}        DRAFT 0.9 C1/C2/C3 (A REVIEW-of-C-code), 2026-12-19, node w2 (rpc 18503), stopped at 313:
                                  forged manifest refused by the pin; self-published mint dropped by a 1-block reorg and
                                  sent again by `pbit sync`; cancel of a revealed payment refused; commit dropped, then
                                  `pbit cancel` (commit sent alone, key-path sweep, witness = one 64 B signature);
                                  republish of the cancelled record refused; entry kept until expiry, then released.
                                  Deployment note: deploy/manifest.json (inscribed 12-17) predates the Δ7 pk_sha256 field
                                  and no longer parses; deploy/manifest-0.9.json = same fields + pk_sha256 of pk.bin, NOT
                                  re-inscribed (manifest_id unchanged); deploy/*.json pin its SHA256 (cd3a1230…).
  36_tests_c123.log               cargo test --locked -p pbit-wallet in the shared workspace after C1/C2/C3
  37_tests_wave3_part1.log        cargo test --locked -p pbit-wallet after wave 3 part 1 (F URGENT 19/20 wallet side,
                                  fmt + clippy); paths shown relative to the repo, target dir as <scratchpad>
  38_manifest010_regtest.{sh,log} DRAFT 0.10 deployment from scratch on node w2 (rpc 18503, -txindex for ord;
                                  ord server on 127.0.0.1:18523): new insecure keys (random seed, not printed),
                                  pk.bin compressed with SHA256(file) = pk_sha256; VK, Poseidon parameters, spec and
                                  manifest inscribed, each ord content matches its pin; mint 50 to Alice, Alice pays
                                  Bob 20 (30/20); a pk.bin with one changed byte is refused before deserializing.
                                  The older deploy/ (manifest 0.9, uncompressed pk) no longer loads and is superseded.
  39_tests_wave3_part2.log        cargo test --locked -p pbit-wallet after part 2
  40_w4_regtest.{sh,log}          wave 4, F URGENT 24 and 23 on node w2 (-txindex for ord, ord on 127.0.0.1):
                                  keys of the public seed 0x46 and F's subverted PK (acceptance/tools/f-attack-w3,
                                  built from a scratch copy); a manifest pinning the subverted PK: mint refused,
                                  nothing stored or published; same VK with the honest PK: mint accepted.
                                  Alice's record published by A's pbit-relayer: `pbit publish --id` refused while it
                                  is in the mempool and once it is in a block; final balances 39 / 10.
  41_tests_wave4.log              cargo test --locked -p pbit-wallet after wave 4
  42_tests_pkcheck.log            cargo test --locked -p pbit-wallet after the load-time PK check (D pk_load_verified)
