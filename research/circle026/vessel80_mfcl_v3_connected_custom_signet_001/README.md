# Connected custom signet: Vessel80 → MFCL v3 → peer

Run from this package on the M1 host:

    python3 run.py

The runner reads the live height-five template from an MFCL v3 Core 28.1 node. It runs the native Metal job, completes two emitted coordinates with exact SHA256d at the current signet target, builds the source and MF01 root, signs and solves the full block, and submits it to unmodified stock Core. The connected MFCL v3 peer receives the exact block over P2P. The runner then signs, solves, submits, and relays the height-six settlement block. Both peers use a disposable deterministic test key from circle013. They stop after the run.

A new timestamped output directory receives RESULT.json, native-raw.json, block5.hex, block6.hex, and node logs. Set MFCL_SIGNET_OUT to choose a fresh output directory. Set CORE_FUNCTIONAL_DIR, MFCL_V3_STOCK_BITCOIND, MFCL_V3_PATCHED_BITCOIND, and PA_VESSEL80_BINARY to use other local installations. The default paths identify the installed M1 binaries used for this receipt. The repo-relative helper imports and height-one through height-four signed fixtures come from circle010 and circle013.

The saved proof is in proof/. The exact nonce search counts and full job time are in SCOPE.json and proof/RESULT.json. The native YH/s figure measures represented header coordinates in the reversible domain. The signet blocks use exact Bitcoin SHA256d and the custom challenge signature. This lab runs over loopback on a connected private custom signet; public signet requires its own signer.
