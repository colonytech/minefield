# minefield

Shared-state cooperative Bitcoin mining firmware, deterministic next-block payback consensus verifier, keyless `pricklypair` BIP 360 Pay-to-Merkle-Root (`P2MR`) payout builder, and uniform `httpc` conjugate admission relay for `softspace` networks.

Legacy reusable private-key signing (ECDSA, Schnorr, Ed25519) is retired across `minefield`. Every share admission receipt, authority epoch transition, and payout script uses keyless one-time witness preimages (`dice` physical rolls, `fido` hardware presence witnesses, or capped `phone` convenience checkpoints) committed inside depth $\ge 1$ BIP 360 `P2MR` (`bc1z`) script trees with zero on-chain public keys.

## Four-Repository Protocol Stack

- **minefield** (consensus verifier, BIP specification, keyless `pricklypair` authority adapter, `httpc` relay, and `CIRCLE011` hardware receipts): `https://github.com/colony-technology/minefield`
- **particleaccelerator** (native Apple M1 Metal and NVIDIA CUDA spinnable virtual particle ASICs and `pa` CLI): `https://github.com/colony-technology/particleaccelerator`
- **pricklypair** (self-hosted keyless checkpoint socket and mirror policy algebra): `https://github.com/colony-technology/pricklypair`
- **httpc** (conjugate state transfer and uniform-geometry admission envelopes): `https://github.com/colony-technology/httpc`
- **aquarius** (`softspace` reversible interior engine): `https://github.com/aquariuslab/aquarius`

## Quickstart

Verify the `189 / 189` monotone policy mirror involutions ($M(M(A)) = A$), keyless `dice` / `fido` / `phone` BIP 360 `P2MR` script trees, and fail-closed anti-rollback epoch ledger:

```sh
python3 firmware/pricklypair_authority.py --self-test
```

Run the deterministic soft-fork consensus verifier (`17` cooperative contributors conserving `5,000,000,000` satoshis and rejecting `7 / 7` adversarial controls):

```sh
python3 firmware/minefield_node.py --verify
```

Run the full live end-to-end integration against isolated `bitcoind v31.3.0` regtest (`port 18543`) and `4` real Apple M1 Metal virtual particle engines (`particleaccelerator`):

```sh
python3 firmware/regtest_e2e.py
```

## Observed Hardware and Consensus Receipts

| Verification Surface | Observed Metric | Receipt File |
|---|---|---|
| Live `bitcoind v31.3.0` regtest + Apple M1 Metal (`4` engines) | `29` shares mined (`191.13 MH/s`), `5,000,000,000` sats settled (`39f6b63f...`), `5/5` attacks rejected | `receipts/E2E-MINEFIELD-PA-REGTEST.json` |
| Live keyless sovereign `dice` preimage spend | Confirmed in block `105` (`b126ba35...`), `100` base-6 rolls (`258.496` bits), `0` signatures, `0` pubkeys | `receipts/E2E-MINEFIELD-PA-REGTEST.json` |
| Deterministic BIP soft-fork test vectors | `17` contributors, `33` shares, exact `5,000,000,000` sats, `7/7` adversarial rejections | `receipts/bip_test_vectors.json` |
| Metered GTX 1050 Ti SHA256d energy (`STONEMINER-HARDWARE-001`) | `65.32%` energy reduction (`9,001.5 J -> 3,121.6 J`), $\rho = 0.168..0.170$ | `research/circle011/stoneminer_hardware_001/STONEMINER_HARDWARE_RESULT.json` |

## Repository Layout

- `bip/bip-softspace-minefield.md`: BIP 3 compliant specification (`BSD-2-Clause`).
- `firmware/pricklypair_authority.py`: Mirror policy algebra, keyless `dice` / `fido` / `phone` checkpoints, BIP 360 `P2MR` builder, and anti-rollback epoch ledger.
- `firmware/httpc_relay.py`: Fixed `4,096`-byte conjugate admission envelopes (`HTTPC01`).
- `firmware/minefield_node.py`: Loopback `minefield` node (`127.0.0.1:18550`) and soft-fork block validator.
- `firmware/regtest_e2e.py`: Isolated `bitcoind 31.3` regtest + Apple M1 Metal E2E verification harness.
- `research/`: `CIRCLE011` proofs, `STONEMINER-HARDWARE-001`, `ADVERSARIAL-SIGNET-001`, and `BUFFER-CLOSURE-001`.

## License

Firmware code is licensed under MIT (`LICENSE`), the BIP specification under `BSD-2-Clause`, and research documentation under CC BY 4.0.
