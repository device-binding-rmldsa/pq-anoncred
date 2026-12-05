# Timings on a Raspberry Pi 4

**Device:**
- **Model:** Raspberry Pi 4 Model B (Rev 1.5), 4 GB RAM.
- **Chip:** Broadcom BCM2711 with 4× Cortex-A72 at 1.8 GHz.
- **Software:** Debian 12 (bookworm), Linux 6.12, gcc 12.2, Python 3.11.2.

**Build:**
- lazer `aarch64` a605132: the ARM port with NEON code for Lazer's hot spots (see the fork's
  `docs/AARCH64.md`);
- the device-binding code in this repository.

**Measurement:** with `src/protocol_bench.py`, on 2026-12-01:
- Falcon-1024 with 8 and 32 attributes; 3 attributes disclosed;
- one core (`taskset -c 3`), at 1.8 GHz in every clock sample taken while the reported runs
  were running (see [Appendix B](#b-clock-and-temperature));
- 1 warm-up iteration, then 100 iterations, with fresh keys and parties in each;
- single-threaded; median, with the p10–p90 range in parentheses.

The numbers below are from one run of the whole set. A second, identical run is in
[Appendix A](#a-repeat-run).

The raw output is in [`rpi4-results/`](rpi4-results/): the files `bench_A_opt_*.txt` are
the runs reported here. [`rpi4-results/status.log`](rpi4-results/status.log) is the run log.
The script is [`scripts/arm/run_pi.sh`](../scripts/arm/run_pi.sh), and the builds were made
with [`scripts/arm/build.sh`](../scripts/arm/build.sh).

## Timings

All timings are in ms: median, with the p10–p90 range in parentheses. The rows follow the
steps of `protocol_bench.py`.

| Operation | 8 attr. | 32 attr. |
|---|---|---|
| **Issuance** | **53.2** (48.0–68.2) | **56.7** (52.5–62.5) |
| &nbsp;&nbsp;User (request + attestation + check credential) | 30.7 (25.4–45.6) | 32.2 (27.9–37.8) |
| &nbsp;&nbsp;Issuer (check request + issue credential) | 22.5 (22.4–22.7) | 24.6 (24.5–24.7) |
| **Precomputation** (RandVK + c_P + π_P) | **2855.2** (1920.7–5430.4) | **3205.4** (2087.8–5598.1) |
| &nbsp;&nbsp;π_P prove | 2815.8 (1881.7–5391.6) | 3165.0 (2047.3–5557.4) |
| **Presentation** (challenge + user + verifier) | **1732.2** (1665.6–1866.4) | **1927.3** (1846.6–2119.0) |
| &nbsp;&nbsp;User (π_o + RandSK + sign) | 247.9 (180.0–383.0) | 364.2 (286.7–558.8) |
| &nbsp;&nbsp;&nbsp;&nbsp;π_o prove | 236.3 (169.4–365.6) | 348.1 (275.0–538.2) |
| &nbsp;&nbsp;&nbsp;&nbsp;SE signature (RandSK + sign) | 5.9 (2.1–15.1) | 5.6 (1.7–15.2) |
| &nbsp;&nbsp;Verifier (π_P + π_o + σ) | 1486.5 (1479.4–1493.1) | 1560.0 (1555.1–1568.5) |
| &nbsp;&nbsp;&nbsp;&nbsp;π_P verify | 1348.1 (1340.7–1354.2) | 1351.7 (1347.0–1360.2) |
| &nbsp;&nbsp;&nbsp;&nbsp;π_o verify | 123.3 (122.9–123.9) | 189.6 (188.9–190.7) |
| &nbsp;&nbsp;&nbsp;&nbsp;σ verify | 0.5 | 0.5 |

**Notes on the rows:**
- **Parts that aren't timed separately:** the indented rows don't add up exactly to their
  totals. (Medians of parts don't add up exactly to the median of the total.)
  - Precomputation: 39–40 ms is RandVK and computing c_P.
  - User: 6–10 ms.
  - Verifier: 15–18 ms, decoding the presentation and checking c_P.
- **Where the verifier runs:** in practice on a server; here it ran on the Pi too.
- **π_P:** it doesn't depend on the number of attributes, so the differences between the
  columns are noise.
- **Wide p10–p90 ranges of the provers:** both provers use rejection sampling. A proof attempt
  is sometimes rejected and redone, and how often varies from iteration to iteration.

**Online phase with the verifier on a server:** the Pi's user part plus the x86-64 verifier
from [`x86-results/bench_t1_attr8.txt`](x86-results/bench_t1_attr8.txt), for 8 attributes:
247.9 + 339.9 ≈ 588 ms.

## Message sizes

The sizes don't depend on the platform; these are from the same Pi runs. They are the
maximum over the iterations, because π_P and π_o vary by a few bytes between iterations.

| Object | 8 attr. | 32 attr. |
|---|---|---|
| **Presentation** | **103.6 KiB** | **107.6 KiB** |
| &nbsp;&nbsp;Key vk (ML-DSA-65 public key) | 1.9 KiB (1 952 B) | 1.9 KiB |
| &nbsp;&nbsp;Auxiliary info aux (t'_0) | 2.4 KiB (2 496 B) | 2.4 KiB |
| &nbsp;&nbsp;Commitment c_P | 1.8 KiB (1 793 B) | 1.8 KiB |
| &nbsp;&nbsp;Precomputation proof π_P | 72.9 KiB (74 638 B) | 72.9 KiB (74 658 B) |
| &nbsp;&nbsp;Online proof π_o | 21.4 KiB (21 929 B) | 25.4 KiB (26 007 B) |
| &nbsp;&nbsp;Signature σ (ML-DSA-65) | 3.2 KiB (3 309 B) | 3.2 KiB |
| **Issuance** | 10.3 KiB | 10.5 KiB |

Each row is its own maximum, so the parts' maxima, which may come from different iterations,
can add up to slightly more than the largest presentation.

`protocol_bench.py` reports vk + aux + c_P together (6 241 B), and π_o + σ together. The split
uses the fixed sizes of vk (1 952 B), aux (2 496 B) and σ (3 309 B) in `src/rmldsa.py`.

Over all Pi runs, π_P is 74 629–74 659 B (always 72.9 KiB), and the 32-attribute
presentation is always 107.6 KiB.

## Compared to an x86-64 laptop (8 attributes)

The laptop numbers are from [`x86-results/bench_t1_attr8.txt`](x86-results/bench_t1_attr8.txt).
That laptop has an Intel i7-11850H with AVX-512 and turbo up to 4.8 GHz, and ran upstream
Lazer on 1 thread with n = 100.

| | x86-64 laptop | Raspberry Pi 4 |
|---|---|---|
| Precomputation | 572.1 ms | 2855.2 ms |
| π_P prove | 564.4 ms | 2815.8 ms |
| π_o prove | 43.9 ms | 236.3 ms |
| π_P verify | 307.9 ms | 1348.1 ms |
| π_o verify | 28.4 ms | 123.3 ms |

## Correctness on the Pi

All checks are in [`rpi4-results/check/`](rpi4-results/check/) and were run with
[`scripts/arm/check.sh`](../scripts/arm/check.sh) before the timings, with the same builds.
- **Tests:** `tests/test_device_binding.py` (8 and 32 attributes),
  `tests/test_offline_params.py` and `tests/test_com_P_identity.py` pass.
- **Golden transcript:** with deterministic OS randomness (`scripts/arm/detrand.c`, seed 7, 8
  attributes), the golden transcript of `scripts/arm/golden.py` is byte-identical to the one
  from the plain ARM port of Lazer without the NEON code (see
  [Appendix C](#c-plain-arm-port-without-the-neon-code)). The transcript hashes every issuance
  message, c_P, π_P, π_o and σ.

## Memory

`protocol_bench.py` calls `gc.collect()` between iterations, outside the timed calls. Each
iteration creates new parties, and their Lazer objects keep their memory in C.
Python's cycle collector doesn't see that memory, so it runs too rarely. Without the explicit
collection, the benchmark grew by about 150 MB per iteration on the phone.

---

## Appendices

### A. Repeat run

Right after the run above, the whole set ran a second time, under the same conditions (files
`bench_B_opt_*.txt`). Medians, in ms:

| attributes | User precompute | π_P prove | Online user | π_o prove | Verifier, total | π_P verify | π_o verify | Show time | Issue time |
|---|---|---|---|---|---|---|---|---|---|
| 8 | 3254.8 | 3215.8 | 246.1 | 229.1 | 1498.2 | 1359.4 | 123.9 | 1745.4 | 52.2 |
| 32 | 3014.0 | 2973.4 | 355.0 | 332.4 | 1557.4 | 1349.6 | 189.4 | 1914.3 | 55.5 |

**How the two runs compare:**
- **Verifier:** the times agree within 0.8% (π_P verify with 8 attributes: 1348.1 vs 1359.4 ms).
- **Provers:** the medians differ by up to 14% (π_P prove with 8 attributes: 2815.8 vs 3215.8 ms).
  The provers use rejection sampling, and how many attempts each iteration needs varies.
- **Deterministic runs:** with deterministic OS randomness (`scripts/arm/detrand.c`, seed 11),
  every run does exactly the same work. Two such runs agree within 0.3%:

| deterministic, 32 attributes, n = 15 | precompute | π_P prove | π_o prove | π_o verify | π_P verify |
|---|---|---|---|---|---|
| run 1 | 3006.5 ms | 2966.5 ms | 283.3 ms | 191.1 ms | 1356.6 ms |
| run 2 | 3007.9 ms | 2967.6 ms | 283.1 ms | 190.6 ms | 1353.6 ms |

### B. Clock and temperature

Before each run, the script waited until the SoC was below 55 °C. During the run it sampled
every second the SoC temperature and the clock of core 3. The full traces are in
`rpi4-results/sampler_*.txt`. Each line has the Unix time, the SoC temperature in m°C and the
core-3 clock in kHz.

| run | samples | median clock of core 3 | share at 1.8 GHz | max SoC temperature |
|---|---|---|---|---|
| bench_A_opt_attr8 | 766 | 1.80 GHz | 100% | 62.8 °C |
| bench_A_opt_attr32 | 834 | 1.80 GHz | 100% | 62.3 °C |
| bench_B_opt_attr8 | 796 | 1.80 GHz | 100% | 61.3 °C |
| bench_B_opt_attr32 | 800 | 1.80 GHz | 100% | 61.8 °C |
| det_opt_1 | 126 | 1.80 GHz | 99% | 61.3 °C |
| det_opt_2 | 127 | 1.80 GHz | 99% | 59.9 °C |
| bench_A_unopt_attr8 | 994 | 1.80 GHz | 100% | 61.8 °C |
| bench_A_unopt_attr32 | 1085 | 1.80 GHz | 100% | 61.8 °C |
| bench_B_unopt_attr8 | 1080 | 1.80 GHz | 100% | 62.8 °C |
| bench_B_unopt_attr32 | 1087 | 1.80 GHz | 100% | 62.3 °C |
| det_unopt_1 | 168 | 1.80 GHz | 99% | 61.8 °C |
| det_unopt_2 | 167 | 1.80 GHz | 99% | 60.9 °C |

The median clock was 1.8 GHz in every run. The SoC stayed at or below 62.8 °C, far below
the 80 °C at which the Pi 4 starts throttling.

Samples below 1.8 GHz:
- **The first sample of a run:** every run has one. It is taken before the benchmark process
  has started, while the core idles at 0.6–0.8 GHz.
- **During a run:** none.

### C. Plain ARM port without the NEON code

The same runs were made with lazer `aarch64` 6e1dfc8, the port alone, without the NEON code
(files `*_unopt_*`). Medians, in ms, first run / repeat run:

| attributes | User precompute | π_P prove | Online user | π_o prove | Verifier, total | π_P verify | π_o verify |
|---|---|---|---|---|---|---|---|
| 8 | 4068.6 / 4610.6 | 4023.2 / 4565.4 | 362.7 / 361.1 | 351.2 / 351.0 | 2044.3 / 2048.7 | 1849.3 / 1853.8 | 179.0 / 179.2 |
| 32 | 4604.3 / 4376.2 | 4557.6 / 4329.5 | 523.3 / 523.5 | 510.0 / 510.4 | 2149.2 / 2152.4 | 1853.0 / 1856.8 | 277.0 / 276.4 |

Deterministic, 32 attributes, n = 15, two runs (ms):

| precompute | π_P prove | π_o prove | π_o verify | π_P verify |
|---|---|---|---|---|
| 4372.2 / 4346.0 | 4325.3 / 4299.2 | 418.7 / 419.1 | 276.3 / 276.6 | 1845.0 / 1844.4 |
