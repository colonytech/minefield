# minefield

Shared-state cooperative Bitcoin mining firmware, Universal Dual-Lens Stratum V1/V2 ASIC Junction, `Q64.64` sub-satoshi carry-forward and node microjoule settlement ledger, stateless sub-watt particle full-node verifier, keyless `pricklypair` `WOTS-SHA256` and BIP 360 `P2MR` authority builder (including autonomous agent grants and multi-tier organizational governance), and bidirectional `4,096`-byte `HTTPC02` protocol air-gap for `softspace` networks.

Legacy reusable private-key signing (ECDSA, Schnorr, Ed25519) is retired across `minefield`. Every full node, ASIC junction, GPU particle engine, wallet, and autonomous agent operates air-gapped by default through `HTTPC02` conjugate frames and keyless `WOTS-SHA256` commitments inside depth $\ge 1$ BIP 360 `P2MR` (`bc1z`) script trees with zero on-chain public keys.

## Protocol Stack

- **minefield** (consensus verifier, BIP v0.4.1, Dual-Lens ASIC junction, `Q64.64` carry ledger, sub-watt node verifier, `WOTS-SHA256` + agent/org `P2MR` authority, `HTTPC02` air-gap, and `CIRCLE011` receipts): `https://github.com/colony-technology/minefield`
- **particleaccelerator** (native Apple M1 Metal and NVIDIA CUDA spinnable virtual particle ASICs and `pa` CLI): `https://github.com/colony-technology/particleaccelerator`
- **pricklypair** (self-hosted keyless checkpoint socket and `189`-policy mirror algebra): `https://github.com/colony-technology/pricklypair`
- **httpc** (conjugate state transfer and uniform-geometry air-gap envelopes, v0.3.0): `https://github.com/colony-technology/httpc`
- **softspace** (IETF `draft-lmtlssss-softspace-00`, Zenodo DOI `10.5281/zenodo.24782017`): `https://github.com/colony-technology/softspace`
- **aquarius** (`softspace` reversible interior engine, Paper 1.9.0, `159` Lean 4.35.0 proofs across `19` modules, DOI `10.5281/zenodo.24807975`): `https://github.com/aquariuslab/aquarius`

## Quickstart

Run the keyless `pricklypair` suite (`189/189` mirror involutions, `67`-chain `WOTS-SHA256` mempool-snipe immunity, bounded autonomous agent grants, and `6`-leaf organizational `P2MR` tree):

```sh
python3 firmware/pricklypair_authority.py --self-test
```

Run the bidirectional `4,096`-byte `HTTPC02` protocol air-gap verifier across `wallet`, `miner`, and `node` roles:

```sh
python3 firmware/httpc_relay.py --self-test
```

Run the Universal Dual-Lens Stratum V1/V2 Harmonic Oscillator Junction against `3` BIOS-locked legacy ASIC sessions (`Antminer S9`, `Avalon 841`, `WhatsMiner M20`) and unified node microjoule settlement:

```sh
python3 firmware/dual_lens_junction.py --self-test
```

Run the full deterministic `v0.4.0` soft-fork consensus suite (`4,096` bijective 3D Hilbert cells, `Q64.64` sub-satoshi solar-node carry over `8` blocks, `6,864`-byte SRAM sub-watt full-node verifier, `10,000`-GPU `P2MR` rollup, and `7/7` adversarial rejections):

```sh
python3 firmware/minefield_node.py --verify
```

Run the live end-to-end integration against isolated `bitcoind v31.3.0` regtest (`port 18543`), `4` Apple M1 Metal virtual particle engines, live `HTTPC02` air-gap exchanges, and the live Dual-Lens Stratum ASIC bridge:

```sh
python3 firmware/regtest_e2e.py
```

## Observed Hardware and Consensus Receipts (`v0.4.1`)

| Verification Surface | Observed Metric | Receipt File |
|---|---|---|
| Universal Dual-Lens BIOS-locked ASIC junction | `3` stock Stratum V1 ASICs (`Antminer S9`, `Avalon 841`, `WhatsMiner M20`) phase-coupled into `4,096` B `HTTPC02`; `0` overlaps/gaps across `2^36` states; `9.3e-15` max `D_12` residual; `1,451,589.99x` ripple suppression vs random phase and `14,443.56x` vs `0.1 rad` | `receipts/E2E-MINEFIELD-PA-REGTEST.json` |
| Sub-watt particle full node and `Q64.64` carry | `6,864` B SRAM (`< 32 KiB` MCU), `682` SHA-256 ops, `0` `secp256k1` ops, `543.33 us` verify (`0.0341 uJ/block`, `0.000057 uW` avg); `0.42` sat/block node settles `3` sats + exact carry over `8` epochs; `312,500,000` sats unified settlement conserved | `receipts/bip_test_vectors.json` |
| Keyless `WOTS-SHA256`, agent grants, and org `P2MR` | `67`-chain mempool immunity (`ERR_MEMPOOL_OUTPUT_SNIPE`); bounded agent cap/dest/expiry/revocation; `6`-leaf Org `P2MR` (`bc1zegjn...`) with `0` keys | `receipts/bip_test_vectors.json` |
| Live `bitcoind v31.3.0` regtest + Apple M1 Metal (`4` engines) | `31` shares, parent `MF01` (`72e338a2...`), child `5,000,000,000`-sat settlement (`ab5b36d8...`), keyless `dice` spend (`502a8074...`, `0` sigs), live `HTTPC02` + 3-ASIC Stratum V1 junction + `5/5` attacks rejected | `receipts/E2E-MINEFIELD-PA-REGTEST.json` |
| Planetary `10,000`-GPU `P2MR` cooperative rollup | `1,957` direct outputs + `8,043` rollup leaves = `312,500,000` sats conserved in `84,297` vB (`< 8.5%` block weight) | `receipts/bip_test_vectors.json` |
| Metered GTX 1050 Ti SHA256d energy (`STONEMINER-HARDWARE-001`) | `65.32%` energy reduction (`9,001.5 J -> 3,121.6 J`), $\rho = 0.168..0.170$ | `research/circle011/stoneminer_hardware_001/STONEMINER_HARDWARE_RESULT.json` |
| Softspace v2 Tesla T4 saturation & `LOP3` (`particleaccelerator`) | `853,876,080` resident `57.585`-bit particles (`12.72 GiB` GDDR6, `4.917e10` state bits, `8.5388e23` reversible A17 steps in `122.33 ms` at `223.36 GB/s`, `0` inverse errors); **`1,596.52 MH/s` (`1.60 GH/s`, `5.56x` naive)** at `37.64 J/GH` gross / `31.02 J/GH` net; `16.78M` embedded-clock `tau: 0->128->0` Block-1 fibers (`0` restore errors) | `particleaccelerator:receipts/COLAB-SOFTSPACE-V2-SATURATION.json` |
| Softspace v2 Apple M1 Metal (`particleaccelerator`) | **`240.83 MH/s` (`2.93x` naive)** at `N = 16` shared headers (`28.16 MiB` RSS); `4.19M` embedded-clock reversible Block-1 fibers (`0` restore errors, `0` interior bits erased) | `particleaccelerator:receipts/SOFTSPACE-V2-M1-METAL.json` |
| Unified 14-particle Pass H cavity (`particleaccelerator`) | **`88,969,984` simultaneous `776`-bit SHA-256d cavities** inside **`1,245,579,776` continuous Pass H particles** (`18.56 GiB` NVIDIA L4 VRAM, `707.16 ms` 3-dispatch roundtrip, `281.62 MH/s` forward, `0` decode / `0` uncompute / `0` IEEE-754 restore / `0` CPU errors on Block 1); `58.72M` particles (`896 MiB`) verified `0/0/0/0` on Apple M1 Metal | `particleaccelerator:receipts/UNIFIED-CAVITY-14P-COLAB-CUDA.json` |

## Repository Layout

- `bip/bip-softspace-minefield.md`: BIP 3 compliant specification (`v0.4.1`, `BSD-2-Clause`, SHA-256 `83c0f4c488463f49e75f1fb685457881cbd3f45a1da2f53842b8db6236cfd7e7`, Bitcoin mainnet `MF01` anchor `a66207d17c3c0e04fc55c16b7b5ec345a9dfcb76f23ec1875c773fae77013d08`, Zenodo DOI `10.5281/zenodo.24793002`).
- `firmware/dual_lens_junction.py`: Universal Stratum V1/V2 grab point, counter-rotating dual-lens fractal zoom, harmonic piston wave coupling, and unified node microjoule settlement.
- `firmware/pricklypair_authority.py`: Mirror policy algebra, keyless `dice` / `fido` / `phone` checkpoints, `67`-chain `WOTS-SHA256`, autonomous agent capability leaves, org `P2MR` delegation, and anti-rollback epoch ledger.
- `firmware/httpc_relay.py`: Uniform `4,096`-byte `HTTPC01` and bidirectional `HTTPC02` endpoint-to-server air-gap frames.
- `firmware/minefield_node.py`: Loopback `minefield` node (`127.0.0.1:18550`), 3D Skilling Hilbert manifold, `Q64.64` carry engine, stateless sub-watt full-node verifier, and soft-fork block validator.
- `firmware/regtest_e2e.py`: Isolated `bitcoind 31.3` regtest + Apple M1 Metal + Dual-Lens Stratum + `HTTPC02` E2E verification harness.
- `research/`: `CIRCLE011` proofs, `STONEMINER-HARDWARE-001`, `ADVERSARIAL-SIGNET-001`, and `BUFFER-CLOSURE-001`.

## Archival Provenance

- **Bitcoin Mainnet Full Ordinal Inscription (`v0.4.1`):** Inscription ID `15baad0290675fc49527480fe0623ea6130197db014feff40bc33cb3a90d623bi0` (`text/html;charset=utf-8`, Brotli `11,694` B / `39,732` B HTML, commit `ed5b9f34058af10ec20681ec16aac2f431ad03f63b25c4d037bb081b158a51b6`, reveal `15baad0290675fc49527480fe0623ea6130197db014feff40bc33cb3a90d623b`, `receipts/MAINNET-BIP-INSCRIPTION.json`).
- **Bitcoin Mainnet Anchor (`v0.4.1`):** `txid` `a66207d17c3c0e04fc55c16b7b5ec345a9dfcb76f23ec1875c773fae77013d08` (`MF01` + SHA-256 `83c0f4c488463f49e75f1fb685457881cbd3f45a1da2f53842b8db6236cfd7e7` + `Memento mori.` signature, `receipts/MAINNET-BIP-ANCHOR.json`).
- **Zenodo Archival DOI:** `10.5281/zenodo.24793002` (`receipts/ZENODO-BIP-RECEIPT.json`).

## License

Firmware code is licensed under MIT (`LICENSE`), the BIP specification under `BSD-2-Clause`, and research documentation under CC BY 4.0.
