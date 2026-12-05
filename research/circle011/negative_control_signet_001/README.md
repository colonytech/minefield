# NEGATIVE-CONTROL-SIGNET-001

Native Bitcoin Core 28.1 OP_TRUE custom-signet baseline plus independent negative-control Minefield work-and-payout protocol oracle. Both executed in ChatGPT's internal Linux workspace.

`python3 negative_control_signet_lab.py` replays SHA256d work identities, source binding, exact payouts, invalid controls, five-of-seven witness intersection, censorship counterexample, and modeled snapshot/reorganization.

To rerun the native Core journey, build Bitcoin Core 28.1 with `bitcoind`, `bitcoin-cli`, and `bitcoin-util`, then copy `native_signet_journey.py` to `test/functional/minefield_signet_journey.py` in that source tree. Run it using a new `--tmpdir`. It invokes real independent Core processes and uses Core's native PoW grinder.

The complete accepted results are `NEGATIVE_CONTROL_RESULT.json`, `NATIVE_SIGNET_RESULT.json`, and `NATIVE_SIGNET_LOG.txt`. `EXPERIMENT_REPORT.md` distinguishes the native five-node signet baseline from the BIP rule-oracle evidence and records the next integration. The native signet network here uses an OP_TRUE challenge. The separate signer-authenticated and patched-node tests are the next gate.
