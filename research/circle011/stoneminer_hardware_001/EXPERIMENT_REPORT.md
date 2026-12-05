# Minefield / CIRCLE011 / First hardware confirmation: retained state and order on a metered GPU

**Experiment:** STONEMINER-HARDWARE-001  
**Date:** 2026-11-16  
**Device:** NVIDIA GeForce GTX 1050 Ti (Pascal, sm_61, 6 multiprocessors, 4 GB), driver 580.178.04, VBIOS 86.07.39.40.99, CUDA 12.4.131, Linux 7.0.0-43, graphics clock offset +160 MHz as the machine boots, fans at fixed speed (wired to 12 V)  
**Meter:** the card's own power samples (`nvidia-smi -q -d POWER`, "Power Samples", read every 5 s under load), its temperature and its clock. GPU board power only, uncalibrated; no wall meter  
**Parent:** NEGATIVE-CONTROL-SIGNET-001 (cursor). Predictions addressed: P01 (reuse law), P09 (joules per distinct verified work). New entry: P16 (order alone on a power-limited device)  
**Source:** branch `stoneminer` of this repository at `1180b57b94fb603769705f11181e24c04abf667a` (snapshot of the private StoneMiner laboratory, branch `fast-path`, at `540702182a35b0e1ffb1ec523b6ac98c38cde43a`); scripts and logs in this folder

## Results

### 1. Equal work, identical verified output, metered

Candidate set: the 80-byte header of Bitcoin block 1 in five versions (its own and four with rolled version bits), every nonce of each: 5 x 2^32 = 21,474,836,480 distinct headers. Each path scans the whole set at the difficulty-1 target. Each reported hit carries its full 256-bit hash, recomputed on the CPU by the scanner. All three paths return the same four hits (sha256 of the sorted list begins `193f6c90d0f7b074`), block 1's own nonce 2573394689 among them.

| Path | Kernel time | Wall time, setup included | Mean power | Energy | J per million distinct verified candidates |
| --- | ---: | ---: | ---: | ---: | ---: |
| First kernel (`ring`: midstate retained, both compressions in full, one nonce per thread) | 126.574 s | 131.2 s | 68.60 W | 9,001.5 J | 0.4192 |
| Retained, one header per nonce, one block of 768 threads per multiprocessor | 47.254 s | 50.4 s | 69.33 W | 3,496.2 J | 0.1628 |
| Retained, five headers per nonce sharing one message schedule, same grouping | 40.842 s | 45.4 s | 68.80 W | 3,121.6 J | 0.1454 |

Energy for the same distinct verified work: 65.3% lower from the first path to the third (9,001.5 J to 3,121.6 J), process start and job preparation included.

### 2. Steady load, 20 s each

| Path | Rate | Power (mean of samples at 10, 15, 20 s) | Clock under load | J per million candidates |
| --- | ---: | ---: | ---: | ---: |
| First kernel | 169.03 MH/s | 68.31 W | 1,695 MHz | 0.4041 |
| Retained, one header, 1 block of 768 | 460.03 MH/s | 69.24 W | 1,936 MHz | 0.1505 |
| Retained, five headers, 1 block of 768 | 529.61 MH/s | 68.91 W | 1,923 MHz | 0.1301 |
| the same, repeated after the other loads | 527.86 MH/s | 68.69 W | 1,923 MHz | 0.1301 |

Every load reads 67 to 69 W. The card holds its power and moves its clock: 1,695 MHz under the first kernel, 1,923 to 1,949 MHz under the retained ones. On this device the rate is the energy efficiency: 3.11 times fewer joules per verified candidate is 3.13 times the rate.

### 3. The reuse law on hardware (P01)

N headers that differ only in rolled version bits have different first blocks and an identical second block, so the 46 nonce-dependent words of that block's message schedule are computed once for all N. All at one block of 768 threads per multiprocessor, every N verified exact on the card against a CPU SHA256d before timing.

| N | Rate | Power | J per million candidates | S(N) in time | rho | S(N) in joules | rho |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 455.21 MH/s (458.10, mean of three runs) | 69.06 W | 0.1517 (0.1511, mean of three) | | | | |
| 2 | 499.99 MH/s | 69.14 W | 0.1383 | 8.4% | 0.168 | 8.5% | 0.170 |
| 3 | 512.04 MH/s | 68.72 W | 0.1342 | 10.5% | 0.158 | 11.2% | 0.168 |
| 4 | 521.01 MH/s | 68.83 W | 0.1321 | 12.1% | 0.161 | 12.6% | 0.168 |
| 5 | 527.69 MH/s | 68.95 W | 0.1307 | 13.2% | 0.165 | 13.5% | 0.169 |
| 6 | 523.01 MH/s | 68.73 W | 0.1314 | 12.4% | 0.149 | 13.0% | 0.156 |

`S(N) = 1 - c(N)/c(1)` with c the cost per candidate. The law `S(N) = rho (1 - 1/N)` fits with rho between 0.158 and 0.168 in time and between 0.168 and 0.170 in joules for N = 2 to 5. The compiled kernels give rho = 0.156 by instruction count at N = 5 (2,480 instructions per candidate at N = 1, 2,170 at N = 5). N = 6 leaves the law: its kernel needs more registers than fit in the grouping and spills 64 bytes to memory.

### 4. Order alone (P16)

The five-header kernel, identical instructions (the register cap changes how many threads fit, not the compiled code), identical candidates. Only the grouping of the same 24 warps on a multiprocessor changes: blocks of one kernel launch run the same instruction together, separate blocks do not.

| Grouping on one multiprocessor | Rate | Power | Clock | J per million candidates |
| --- | ---: | ---: | ---: | ---: |
| 1 block of 768 threads | 529.61 MH/s | 68.91 W | 1,923 MHz | 0.1301 |
| 3 blocks of 256 | 463.57 MH/s | 68.58 W | 1,936 to 1,949 MHz | 0.1479 |
| 6 blocks of 128 | 417.93 MH/s | 67.28 W | 1,936 to 1,949 MHz | 0.1610 |
| 12 blocks of 64 | 417.13 MH/s | 67.48 W | 1,936 to 1,949 MHz | 0.1618 |

From 12 blocks to 1 block: 19.6% less energy per verified candidate and 27.0% more candidates per second, from order and nothing else. Within one block the rate is a straight line in the number of warps up to 24 (21.8 MH/s per warp: 12 warps 261, 16 349, 20 440, 22 488, 24 525) and falls beyond it (25: 452 to 466; 28: 476 to 489; 32: 472). 24 warps is 6 for each of the 4 schedulers of a multiprocessor.

### 5. Order of the candidates

The one-header kernel, one block of 768, the same candidates in two orders. "Far": lane t takes start + t, then start + t + threads, and so on, so neighbouring lanes hold adjacent candidates and one lane's successive candidates are far apart. "Near": lane t takes a run of consecutive candidates, so one lane's successive candidates differ in their low bits.

| Order | Rate | Power | J per million candidates |
| --- | ---: | ---: | ---: |
| far | 459.77 MH/s | 69.29 W | 0.1507 |
| near | 457.12 MH/s | 68.39 W | 0.1496 |
| far | 459.31 MH/s | 69.31 W | 0.1509 |
| near | 459.73 MH/s | 69.46 W | 0.1511 |

No effect: 0.1508 against 0.1504 on the means, inside the 1% spread between repeats. Both orders report the same 5 hits. SHA-256 leaves nothing of the difference between two candidates after a few rounds, so the order of candidates carries no retained state on this device; the order of execution (section 4) does.

### 6. Live network

Bitcoin mainnet, Stratum V1, `public-pool.io:3333`, the client of MAINNET-001 (`tools/live_stratum.py`):

| Session | Kernel | Candidates | Wall rate | Shares found / accepted / rejected |
| --- | --- | ---: | ---: | --- |
| MAINNET-001, sessions 1 and 2 | first kernel | 30,358,372,352 | 177.6 to 177.9 MH/s | 1 / 1 / 0 |
| 120 s | retained, one header (4,096 blocks of 256, before the grouping was found) | 47,949,283,328 | 398.8 MH/s | 7 / 7 / 0 |
| 120 s | retained, five headers, 1 block of 768; the pool granted version rolling (mask `1fffe000`) | 62,746,787,840 | 522.4 MH/s | 15 / 15 / 0, rolled bits 0000 to e000 |

### 7. External reference: the open kernels

ccminer 2.3.1's Bitcoin kernel (`sha256d_gpu_hash_shared`, tpruvot/ccminer at `6ff4e50987e59a70056324a94ed8667cc0bf598d`, GPLv3), its device code copied unchanged into a bench harness: one nonce per thread, 126 round steps per nonce. Same card, same clock offset. It passes its own check on the card (the header's nonce reported; CPU and kernel lists equal over 4,194,304 nonces).

| Launch geometry | Rate by the card's timer |
| --- | ---: |
| its own: 256 threads per block, 2^25 nonces per launch | 404.4 MH/s with this lab's compiler flags, 412.2 MH/s with its own |
| 512 threads per block, 2^22 to 2^28 nonces per launch | 413.9 to 417.3 MH/s |
| 128 threads per block | 397.1 to 398.7 MH/s |

Power under its load: 68.3 W at 1,923 MHz, about 0.166 J per million candidates.

A second, stronger kernel sits on an unmerged branch of the same project (`sha256/cuda_bitcoin.cu` at `b6422c763e9993e17430f8973bbeb9a3ddb9554e`, 2015, credited to KlausT): 32 nonces per thread, three rounds and part of the schedule precomputed on the host, the second hash cut after round 60, a 32-bit test. Device code copied unchanged; it passes its own check on the card.

| Launch geometry | Rate by the card's timer | Power | J per million candidates |
| --- | ---: | ---: | ---: |
| its own: 512 threads per block, 32 nonces per thread | 430.4 MH/s with this lab's flags, 433.3 MH/s with its own | 69.2 W | 0.1613 |
| 384, 256, 128 threads per block | 425.9, 420.3, 416.5 MH/s | | |
| experiment, not the incumbent: two launch lines changed to give one block of 768 threads per multiprocessor | 451.5 to 457.0 MH/s, own check PASS | 69.1 W | 0.1508 |

Against the best outside kernel as shipped (433.3 MH/s): the lab's first kernel was 2.5 times slower (169 to 178 MH/s). The retained one-header path is 6% faster (460.8 MH/s). The retained five-header path, which needs a pool that grants version rolling, is 22% faster (528.7 MH/s) and takes 19% less energy per candidate. The 65% of table 1 is a reduction against the lab's own first kernel; it is not a claim against the field.

The grouping of section 4 carries to this kernel, which this lab did not write: 431.0 MH/s in its own geometry and 457.0 MH/s in one block of 768 in the same minute, 6% more rate and 6.5% less energy per candidate from two changed launch lines. With that change it equals the retained one-header path; the shared schedule across versions is what remains beyond it.

## What was retained

Per job, once: the state after the first block; the state after rounds 0 to 2 of the second block; round 3 as two additions, linear in the nonce; six values of the second block's schedule that depend on the job alone. Per nonce: rounds 4 to 63 of the first hash, the second hash to round 60 (word 7 of the digest is fixed there), with constant padding folded. Per candidate in SHA's own units: the first kernel runs 128 rounds and 96 schedule words; the retained kernel 121 rounds, four of them half, and 54 schedule words at N = 5. A count of the shifts that must be computed per nonce gives 1,176; the compiled kernel has 1,177.

## What this confirms, and what it does not

- **P01.** The law's form holds on a physical device, in time and in card-metered joules, on exact outputs, for N = 2 to 5 with rho 0.158 to 0.168 in time and 0.168 to 0.170 in joules. This is one reuse (a shared message schedule), one device.
- **P09.** A first measured joules per distinct verified work item: 0.1454 J per million candidates complete, 0.1301 at steady load, against 0.4192 and 0.4041 for the first kernel. The figure is GPU board power by the card's own sensor. Host CPU, conversion losses, cooling, network and validation are outside it.
- **P16 (new).** Order alone changes cost on real hardware: same instructions, same data, 19.6% less energy per verified candidate. The mechanism is the device's instruction issue, not its supply rail. It supports the lab's principle that order is a resource; it is not a test of P06, P08, P11 or P12.
- **Not tested.** Lane currents, rail spectrum, phase offsets, voltage margin, buffer capacity. A GPU exposes none of them. The only rail observable is the clock the card will hold, and raising it failed (below).

## Negative cases

- Raising the clock offset hung the card twice: at +280 MHz (the maximum clock, 2,088 MHz), and at +240 MHz started cold (2,050 MHz at 29 C) after +240 had passed two full exactness checks warm (1,999 MHz at 43 C). An offset sets no ceiling on the real clock, which rises as the card cools. All figures here are at the +160 the machine boots with.
- Six or more headers per nonce are slower than five (registers).
- 25, 26 and 30 warps in a block are slower than 24 and 28: counts that do not divide by 4.
- A first occupancy sweep assumed 65,536 shared bytes per multiprocessor; the device has 98,304. That sweep is withdrawn.
- Wall time in table 1 includes about 4.5 s of process start per path, which weighs most on the shortest path.
- The first kernel was far below the standard open kernel (section 7), so the factor of 3 measures this lab's path from its own start, not a margin over the field (the margin over the best outside kernel is 6% with one header and 22% with five).

## Method

`equal_work.sh` writes the scan commands for one path, runs the scanner, samples the card every 5 s, collects the hits and prints time, mean power, energy and the hash of the hit list. `heat_set.sh` and `law_set.sh` run 20 s loads with the same sampling. `sweep3.sh` and `occ2.sh` vary the grouping. Before any timing each kernel is checked on the card against a plain CPU SHA256d (`verify`: 3,145,728 values and a 786,432-nonce relaxed-target scan for one header; 2,621,440 values and 196,608 nonces x 5 headers for five; 0 mismatches). The first kernel was checked for completeness the same way (`ring_check.sh`: six ranges of 4,194,304 nonces, 94 hits, scanner and CPU lists identical). Exact commands are at the head of each script; logs are in `logs/`.

## Next

STONEMINER-HARDWARE-002, beside the cursor's consensus experiment: (1) the same three paths with a wall meter on the whole machine, so the figure becomes complete joules; (2) a second device of another generation, to see whether the grouping law is this card's or the family's; (3) a device that exposes lane currents (FPGA or instrumented board) for P06 to P12, which a GPU cannot test.
