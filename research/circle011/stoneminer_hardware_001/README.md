# STONEMINER-HARDWARE-001

First hardware confirmation in the lab: exact SHA256d on a physical GPU (GTX 1050 Ti), the same 21,474,836,480 distinct candidates through three execution paths, identical verified hits, the card's own power metered.

- [Report](EXPERIMENT_REPORT.md)
- [Result record](STONEMINER_HARDWARE_RESULT.json)
- [Manifest](EXPERIMENT_MANIFEST.json): source commit, file hashes, evidence paths
- [Scripts](scripts/): the measurement programs as run
- [Logs](logs/): hit lists, power samples, load sets

Source: branch `stoneminer` of this repository.

| Quantity | First kernel | Retained, five headers, in step |
| --- | ---: | ---: |
| Energy for the candidate set, setup included | 9,001.5 J | 3,121.6 J |
| J per million distinct verified candidates, steady load | 0.4041 | 0.1301 |
| Rate, steady load | 169.0 MH/s | 529.6 MH/s |
| Live on mainnet, shares accepted / found | 1 / 1 at 177.6 MH/s | 15 / 15 at 522.4 MH/s |

External reference on the same card: ccminer's kernels, 404 to 417 MH/s (released 2.3.1) and 430 to 433 MH/s (the stronger unmerged one), 0.166 and 0.161 J per million. The first kernel was 2.5 times slower than the best of them; the retained five-header path is 22% faster. The grouping of this record, applied to their stronger kernel by two launch lines, takes it from 431 to 457 MH/s.

Meter: GPU board power by the card's own sensor. A wall meter, a second device and lane currents are the next experiment.
