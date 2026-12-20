# minefield / circle011 / first hardware confirmation: retained state and order on a metered gpu

**experiment:** stoneminer-hardware-001  
**date:** 2026-11-16  
**device:** nvidia geforce gtx 1050 ti (pascal, sm_61, 6 multiprocessors, 4 gb), driver 580.178.04, vbios 86.07.39.40.99, cuda 12.4.131, linux 7.0.0-43, graphics clock offset +160 mhz as the machine boots, fans at fixed speed (wired to 12 v)  
**meter:** the card's own power samples (`nvidia-smi -q -d POWER`, "power samples", read every 5 s under load), its temperature and its clock. gpu board power only, uncalibrated; no wall meter  
**parent:** negative-control-signet-001 (cursor). predictions addressed: p01 (reuse law), p09 (joules per distinct verified work). new entry: p16 (order alone on a power-limited device)  
**source:** branch `stoneminer` of this repository at `1180b57b94fb603769705f11181e24c04abf667a` (snapshot of the private stoneminer laboratory, branch `fast-path`, at `540702182a35b0e1ffb1ec523b6ac98c38cde43a`); scripts and logs in this folder

## results

### 1. equal work, identical verified output, metered

candidate set: the 80-byte header of bitcoin block 1 in five versions (its own and four with rolled version bits), every nonce of each: 5 x 2^32 = 21,474,836,480 distinct headers. each path scans the whole set at the difficulty-1 target. each reported hit carries its full 256-bit hash, recomputed on the cpu by the scanner. all three paths return the same four hits (sha256 of the sorted list begins `193f6c90d0f7b074`), block 1's own nonce 2573394689 among them.

| path | kernel time | wall time, setup included | mean power | energy | j per million distinct verified candidates |
| --- | ---: | ---: | ---: | ---: | ---: |
| first kernel (`ring`: midstate retained, both compressions in full, one nonce per thread) | 126.574 s | 131.2 s | 68.60 w | 9,001.5 j | 0.4192 |
| retained, one header per nonce, one block of 768 threads per multiprocessor | 47.254 s | 50.4 s | 69.33 w | 3,496.2 j | 0.1628 |
| retained, five headers per nonce sharing one message schedule, same grouping | 40.842 s | 45.4 s | 68.80 w | 3,121.6 j | 0.1454 |

energy for the same distinct verified work: 65.3% lower from the first path to the third (9,001.5 j to 3,121.6 j), process start and job preparation included.

### 2. steady load, 20 s each

| path | rate | power (mean of samples at 10, 15, 20 s) | clock under load | j per million candidates |
| --- | ---: | ---: | ---: | ---: |
| first kernel | 169.03 mh/s | 68.31 w | 1,695 mhz | 0.4041 |
| retained, one header, 1 block of 768 | 460.03 mh/s | 69.24 w | 1,936 mhz | 0.1505 |
| retained, five headers, 1 block of 768 | 529.61 mh/s | 68.91 w | 1,923 mhz | 0.1301 |
| the same, repeated after the other loads | 527.86 mh/s | 68.69 w | 1,923 mhz | 0.1301 |

every load reads 67 to 69 w. the card holds its power and moves its clock: 1,695 mhz under the first kernel, 1,923 to 1,949 mhz under the retained ones. on this device the rate is the energy efficiency: 3.11 times fewer joules per verified candidate is 3.13 times the rate.

### 3. the reuse law on hardware (p01)

n headers that differ only in rolled version bits have different first blocks and an identical second block, so the 46 nonce-dependent words of that block's message schedule are computed once for all n. all at one block of 768 threads per multiprocessor, every n verified exact on the card against a cpu sha256d before timing.

| n | rate | power | j per million candidates | s(n) in time | rho | s(n) in joules | rho |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 455.21 mh/s (458.10, mean of three runs) | 69.06 w | 0.1517 (0.1511, mean of three) | | | | |
| 2 | 499.99 mh/s | 69.14 w | 0.1383 | 8.4% | 0.168 | 8.5% | 0.170 |
| 3 | 512.04 mh/s | 68.72 w | 0.1342 | 10.5% | 0.158 | 11.2% | 0.168 |
| 4 | 521.01 mh/s | 68.83 w | 0.1321 | 12.1% | 0.161 | 12.6% | 0.168 |
| 5 | 527.69 mh/s | 68.95 w | 0.1307 | 13.2% | 0.165 | 13.5% | 0.169 |
| 6 | 523.01 mh/s | 68.73 w | 0.1314 | 12.4% | 0.149 | 13.0% | 0.156 |

`S(N) = 1 - c(N)/c(1)` with c the cost per candidate. the law `S(N) = rho (1 - 1/N)` fits with rho between 0.158 and 0.168 in time and between 0.168 and 0.170 in joules for n = 2 to 5. the compiled kernels give rho = 0.156 by instruction count at n = 5 (2,480 instructions per candidate at n = 1, 2,170 at n = 5). n = 6 leaves the law: its kernel needs more registers than fit in the grouping and spills 64 bytes to memory.

### 4. order alone (p16)

the five-header kernel, identical instructions (the register cap changes how many threads fit, not the compiled code), identical candidates. only the grouping of the same 24 warps on a multiprocessor changes: blocks of one kernel launch run the same instruction together, separate blocks do not.

| grouping on one multiprocessor | rate | power | clock | j per million candidates |
| --- | ---: | ---: | ---: | ---: |
| 1 block of 768 threads | 529.61 mh/s | 68.91 w | 1,923 mhz | 0.1301 |
| 3 blocks of 256 | 463.57 mh/s | 68.58 w | 1,936 to 1,949 mhz | 0.1479 |
| 6 blocks of 128 | 417.93 mh/s | 67.28 w | 1,936 to 1,949 mhz | 0.1610 |
| 12 blocks of 64 | 417.13 mh/s | 67.48 w | 1,936 to 1,949 mhz | 0.1618 |

from 12 blocks to 1 block: 19.6% less energy per verified candidate and 27.0% more candidates per second, from order and nothing else. within one block the rate is a straight line in the number of warps up to 24 (21.8 mh/s per warp: 12 warps 261, 16 349, 20 440, 22 488, 24 525) and falls beyond it (25: 452 to 466; 28: 476 to 489; 32: 472). 24 warps is 6 for each of the 4 schedulers of a multiprocessor.

### 5. order of the candidates

the one-header kernel, one block of 768, the same candidates in two orders. "far": lane t takes start + t, then start + t + threads, and so on, so neighbouring lanes hold adjacent candidates and one lane's successive candidates are far apart. "near": lane t takes a run of consecutive candidates, so one lane's successive candidates differ in their low bits.

| order | rate | power | j per million candidates |
| --- | ---: | ---: | ---: |
| far | 459.77 mh/s | 69.29 w | 0.1507 |
| near | 457.12 mh/s | 68.39 w | 0.1496 |
| far | 459.31 mh/s | 69.31 w | 0.1509 |
| near | 459.73 mh/s | 69.46 w | 0.1511 |

no effect: 0.1508 against 0.1504 on the means, inside the 1% spread between repeats. both orders report the same 5 hits. sha-256 leaves nothing of the difference between two candidates after a few rounds, so the order of candidates carries no retained state on this device; the order of execution (section 4) does.

### 6. live network

bitcoin mainnet, stratum v1, `public-pool.io:3333`, the client of mainnet-001 (`tools/live_stratum.py`):

| session | kernel | candidates | wall rate | shares found / accepted / rejected |
| --- | --- | ---: | ---: | --- |
| mainnet-001, sessions 1 and 2 | first kernel | 30,358,372,352 | 177.6 to 177.9 mh/s | 1 / 1 / 0 |
| 120 s | retained, one header (4,096 blocks of 256, before the grouping was found) | 47,949,283,328 | 398.8 mh/s | 7 / 7 / 0 |
| 120 s | retained, five headers, 1 block of 768; the pool granted version rolling (mask `1fffe000`) | 62,746,787,840 | 522.4 mh/s | 15 / 15 / 0, rolled bits 0000 to e000 |

### 7. external reference: the open kernels

ccminer 2.3.1's bitcoin kernel (`sha256d_gpu_hash_shared`, tpruvot/ccminer at `6ff4e50987e59a70056324a94ed8667cc0bf598d`, gplv3), its device code copied unchanged into a bench harness: one nonce per thread, 126 round steps per nonce. same card, same clock offset. it passes its own check on the card (the header's nonce reported; cpu and kernel lists equal over 4,194,304 nonces).

| launch geometry | rate by the card's timer |
| --- | ---: |
| its own: 256 threads per block, 2^25 nonces per launch | 404.4 mh/s with this lab's compiler flags, 412.2 mh/s with its own |
| 512 threads per block, 2^22 to 2^28 nonces per launch | 413.9 to 417.3 mh/s |
| 128 threads per block | 397.1 to 398.7 mh/s |

power under its load: 68.3 w at 1,923 mhz, about 0.166 j per million candidates.

a second, stronger kernel sits on an unmerged branch of the same project (`sha256/cuda_bitcoin.cu` at `b6422c763e9993e17430f8973bbeb9a3ddb9554e`, 2015, credited to klaust): 32 nonces per thread, three rounds and part of the schedule precomputed on the host, the second hash cut after round 60, a 32-bit test. device code copied unchanged; it passes its own check on the card.

| launch geometry | rate by the card's timer | power | j per million candidates |
| --- | ---: | ---: | ---: |
| its own: 512 threads per block, 32 nonces per thread | 430.4 mh/s with this lab's flags, 433.3 mh/s with its own | 69.2 w | 0.1613 |
| 384, 256, 128 threads per block | 425.9, 420.3, 416.5 mh/s | | |
| experiment, not the incumbent: two launch lines changed to give one block of 768 threads per multiprocessor | 451.5 to 457.0 mh/s, own check pass | 69.1 w | 0.1508 |

against the best outside kernel as shipped (433.3 mh/s): the lab's first kernel was 2.5 times slower (169 to 178 mh/s). the retained one-header path is 6% faster (460.8 mh/s). the retained five-header path, which needs a pool that grants version rolling, is 22% faster (528.7 mh/s) and takes 19% less energy per candidate. the 65% of table 1 is a reduction against the lab's own first kernel; it is not a claim against the field.

the grouping of section 4 carries to this kernel, which this lab did not write: 431.0 mh/s in its own geometry and 457.0 mh/s in one block of 768 in the same minute, 6% more rate and 6.5% less energy per candidate from two changed launch lines. with that change it equals the retained one-header path; the shared schedule across versions is what remains beyond it.

## what was retained

per job, once: the state after the first block; the state after rounds 0 to 2 of the second block; round 3 as two additions, linear in the nonce; six values of the second block's schedule that depend on the job alone. per nonce: rounds 4 to 63 of the first hash, the second hash to round 60 (word 7 of the digest is fixed there), with constant padding folded. per candidate in sha's own units: the first kernel runs 128 rounds and 96 schedule words; the retained kernel 121 rounds, four of them half, and 54 schedule words at n = 5. a count of the shifts that must be computed per nonce gives 1,176; the compiled kernel has 1,177.

## what this confirms, and what it does not

- **p01.** the law's form holds on a physical device, in time and in card-metered joules, on exact outputs, for n = 2 to 5 with rho 0.158 to 0.168 in time and 0.168 to 0.170 in joules. this is one reuse (a shared message schedule), one device.
- **p09.** a first measured joules per distinct verified work item: 0.1454 j per million candidates complete, 0.1301 at steady load, against 0.4192 and 0.4041 for the first kernel. the figure is gpu board power by the card's own sensor. host cpu, conversion losses, cooling, network and validation are outside it.
- **p16 (new).** order alone changes cost on real hardware: same instructions, same data, 19.6% less energy per verified candidate. the mechanism is the device's instruction issue, not its supply rail. it supports the lab's principle that order is a resource; it is not a test of p06, p08, p11 or p12.
- **not tested.** lane currents, rail spectrum, phase offsets, voltage margin, buffer capacity. a gpu exposes none of them. the only rail observable is the clock the card will hold, and raising it failed (below).

## negative cases

- raising the clock offset hung the card twice: at +280 mhz (the maximum clock, 2,088 mhz), and at +240 mhz started cold (2,050 mhz at 29 c) after +240 had passed two full exactness checks warm (1,999 mhz at 43 c). an offset sets no ceiling on the real clock, which rises as the card cools. all figures here are at the +160 the machine boots with.
- six or more headers per nonce are slower than five (registers).
- 25, 26 and 30 warps in a block are slower than 24 and 28: counts that do not divide by 4.
- a first occupancy sweep assumed 65,536 shared bytes per multiprocessor; the device has 98,304. that sweep is withdrawn.
- wall time in table 1 includes about 4.5 s of process start per path, which weighs most on the shortest path.
- the first kernel was far below the standard open kernel (section 7), so the factor of 3 measures this lab's path from its own start, not a margin over the field (the margin over the best outside kernel is 6% with one header and 22% with five).

## method

`equal_work.sh` writes the scan commands for one path, runs the scanner, samples the card every 5 s, collects the hits and prints time, mean power, energy and the hash of the hit list. `heat_set.sh` and `law_set.sh` run 20 s loads with the same sampling. `sweep3.sh` and `occ2.sh` vary the grouping. before any timing each kernel is checked on the card against a plain cpu sha256d (`verify`: 3,145,728 values and a 786,432-nonce relaxed-target scan for one header; 2,621,440 values and 196,608 nonces x 5 headers for five; 0 mismatches). the first kernel was checked for completeness the same way (`ring_check.sh`: six ranges of 4,194,304 nonces, 94 hits, scanner and cpu lists identical). exact commands are at the head of each script; logs are in `logs/`.

## next

stoneminer-hardware-002, beside the cursor's consensus experiment: (1) the same three paths with a wall meter on the whole machine, so the figure becomes complete joules; (2) a second device of another generation, to see whether the grouping law is this card's or the family's; (3) a device that exposes lane currents (fpga or instrumented board) for p06 to p12, which a gpu cannot test.
