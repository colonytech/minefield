# negative-control-signet-001

native bitcoin core 28.1 op_true custom-signet baseline plus independent negative-control minefield work-and-payout protocol oracle. both executed in chatgpt's internal linux workspace.

`python3 negative_control_signet_lab.py` replays sha256d work identities, source binding, exact payouts, invalid controls, five-of-seven witness intersection, censorship counterexample, and modeled snapshot/reorganization.

to rerun the native core journey, build bitcoin core 28.1 with `bitcoind`, `bitcoin-cli`, and `bitcoin-util`, then copy `native_signet_journey.py` to `test/functional/minefield_signet_journey.py` in that source tree. run it using a new `--tmpdir`. it invokes real independent core processes and uses core's native pow grinder.

the complete accepted results are `NEGATIVE_CONTROL_RESULT.json`, `NATIVE_SIGNET_RESULT.json`, and `NATIVE_SIGNET_LOG.txt`. `EXPERIMENT_REPORT.md` distinguishes the native five-node signet baseline from the bip rule-oracle evidence and records the next integration. the native signet network here uses an op_true challenge. the separate signer-authenticated and patched-node tests are the next gate.
