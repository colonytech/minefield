# stoneminer-hardware-001

first hardware confirmation in the lab: exact sha256d on a physical gpu (gtx 1050 ti), the same 21,474,836,480 distinct candidates through three execution paths, identical verified hits, the card's own power metered.

- [report](experiment_report.md)
- [result record](stoneminer_hardware_result.json)
- [manifest](experiment_manifest.json): source commit, file hashes, evidence paths
- [scripts](scripts/): the measurement programs as run
- [logs](logs/): hit lists, power samples, load sets

source: branch `stoneminer` of this repository.

| quantity | first kernel | retained, five headers, in step |
| --- | ---: | ---: |
| energy for the candidate set, setup included | 9,001.5 j | 3,121.6 j |
| j per million distinct verified candidates, steady load | 0.4041 | 0.1301 |
| rate, steady load | 169.0 mh/s | 529.6 mh/s |
| live on mainnet, shares accepted / found | 1 / 1 at 177.6 mh/s | 15 / 15 at 522.4 mh/s |

external reference on the same card: ccminer's kernels, 404 to 417 mh/s (released 2.3.1) and 430 to 433 mh/s (the stronger unmerged one), 0.166 and 0.161 j per million. the first kernel was 2.5 times slower than the best of them; the retained five-header path is 22% faster. the grouping of this record, applied to their stronger kernel by two launch lines, takes it from 431 to 457 mh/s.

meter: gpu board power by the card's own sensor. a wall meter, a second device and lane currents are the next experiment.
