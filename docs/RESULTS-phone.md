# Timings on an Android phone (Galaxy A34 5G)

**Phone:**
- **Model:** Samsung Galaxy A34 5G (SM-A346B), Android 14.
- **Chip:** MediaTek Dimensity 1080, with 2× Cortex-A78 at 2.6 GHz (cpu6–7) and 6× Cortex-A55
  at 2.0 GHz.
- **Software:** the code ran in Termux (clang 21, Python 3.14).

**Build:**
- lazer `aarch64` a605132: the ARM port with NEON code for Lazer's hot spots (see the fork's
  `docs/AARCH64.md`);
- the device-binding code in this repository.

**Measurement:** with `src/protocol_bench.py`, on 2026-12-03, with the phone plugged in:
- Falcon-1024 with 8 and 32 attributes; 3 attributes disclosed;
- one fast core (`taskset -c 7`), full clock 2.6 GHz. In the reported runs it was at 2.6 GHz in
  59–99% of the clock samples (mean clock 2.44–2.59 GHz); see
  [Throttling](#throttling) and [Appendix B](#b-clock-and-temperature);
- 1 warm-up iteration, then 100 iterations, with fresh keys and parties in each;
- single-threaded; median, with the p10–p90 range in parentheses.

The numbers below are from one run of the whole set. A second, identical run is in
[Appendix A](#a-repeat-run). An earlier campaign with the same builds ran while the phone was
charging and throttling hard; it was repeated (see [Appendix D](#d-throttled-campaign)).

### Throttling

The phone did not throttle as much as in the earlier campaign, but in some runs it still capped
the core below 2.6 GHz. Runs with a mean clock below 2.55 GHz: `bench_B_unopt_attr32` (2.41 GHz), `bench_A_opt_attr32` (2.44 GHz), `bench_B_unopt_attr8` (2.49 GHz).
Their timings can be pessimistic by at most the clock deficit (7% for `bench_B_unopt_attr32`).
The verifier, whose work hardly varies, took 801.4 ms in `bench_B_unopt_attr32` and 800.7 ms in
`bench_A_unopt_attr32` (mean clock 2.59 GHz); see [Appendix B](#b-clock-and-temperature).

The raw output is in [`phone-results/`](phone-results/): the files `bench_A_opt_*.txt` are
the runs reported here. [`phone-results/status.log`](phone-results/status.log) is the run log.

The scripts are:
- [`scripts/arm/campaign_phone.sh`](../scripts/arm/campaign_phone.sh), which drives the runs
  from the host over adb;
- [`scripts/arm/run_one.sh`](../scripts/arm/run_one.sh), which runs in Termux;
- [`scripts/arm/build.sh`](../scripts/arm/build.sh), which made the builds.

## Timings

All timings are in ms: median, with the p10–p90 range in parentheses. The rows follow the
steps of `protocol_bench.py`.

| Operation | 8 attr. | 32 attr. |
|---|---|---|
| **Issuance** | **26.7** (25.3–30.4) | **30.6** (28.1–35.9) |
| &nbsp;&nbsp;User (request + attestation + check credential) | 14.5 (13.1–18.0) | 16.6 (14.7–20.4) |
| &nbsp;&nbsp;Issuer (check request + issue credential) | 12.4 (12.1–12.8) | 13.8 (13.3–15.9) |
| **Precomputation** (RandVK + c_P + π_P) | **1075.6** (768.6–1807.6) | **1033.8** (765.4–2274.6) |
| &nbsp;&nbsp;π_P prove | 1055.8 (749.0–1787.0) | 1012.6 (744.6–2249.3) |
| **Presentation** (challenge + user + verifier) | **643.7** (623.2–693.9) | **720.4** (670.0–894.5) |
| &nbsp;&nbsp;User (π_o + RandSK + sign) | 94.5 (74.0–142.7) | 132.0 (101.9–205.8) |
| &nbsp;&nbsp;&nbsp;&nbsp;π_o prove | 88.5 (67.6–138.6) | 125.8 (95.6–199.7) |
| &nbsp;&nbsp;&nbsp;&nbsp;SE signature (RandSK + sign) | 1.7 (0.6–4.5) | 1.9 (0.7–5.4) |
| &nbsp;&nbsp;Verifier (π_P + π_o + σ) | 549.7 (547.0–552.3) | 568.9 (564.1–690.2) |
| &nbsp;&nbsp;&nbsp;&nbsp;π_P verify | 494.0 (491.4–496.2) | 490.0 (486.5–592.4) |
| &nbsp;&nbsp;&nbsp;&nbsp;π_o verify | 47.1 (46.1–48.5) | 67.4 (66.2–85.5) |
| &nbsp;&nbsp;&nbsp;&nbsp;σ verify | 0.2 | 0.2 |

**Notes on the rows:**
- **Parts that aren't timed separately:** the indented rows don't add up exactly to their
  totals. (Medians of parts don't add up exactly to the median of the total.)
  - Precomputation: 20–21 ms is RandVK and computing c_P.
  - User: 4 ms.
  - Verifier: 8–11 ms, decoding the presentation and checking c_P.
- **Where the verifier runs:** in practice on a server; here it ran on the phone too.
- **π_P:** it doesn't depend on the number of attributes, so the differences between the
  columns are noise.
- **Wide p10–p90 ranges of the provers:** both provers use rejection sampling. A proof attempt
  is sometimes rejected and redone, and how often varies from iteration to iteration.

**Online phase with the verifier on a server:** the phone's user part plus the x86-64
verifier from [`x86-results/bench_t1_attr8.txt`](x86-results/bench_t1_attr8.txt), for 8
attributes: 94.5 + 339.9 ≈ 434 ms.

## Message sizes

The sizes don't depend on the platform; these are from the same phone runs. They are the
maximum over the iterations, because π_P and π_o vary by a few bytes between iterations.

| Object | 8 attr. | 32 attr. |
|---|---|---|
| **Presentation** | **103.6 KiB** | **107.6 KiB** |
| &nbsp;&nbsp;Key vk (ML-DSA-65 public key) | 1.9 KiB (1 952 B) | 1.9 KiB |
| &nbsp;&nbsp;Auxiliary info aux (t'_0) | 2.4 KiB (2 496 B) | 2.4 KiB |
| &nbsp;&nbsp;Commitment c_P | 1.8 KiB (1 793 B) | 1.8 KiB |
| &nbsp;&nbsp;Precomputation proof π_P | 72.9 KiB (74 632 B) | 72.9 KiB (74 648 B) |
| &nbsp;&nbsp;Online proof π_o | 21.4 KiB (21 920 B) | 25.4 KiB (26 004 B) |
| &nbsp;&nbsp;Signature σ (ML-DSA-65) | 3.2 KiB (3 309 B) | 3.2 KiB |
| **Issuance** | 10.3 KiB | 10.5 KiB |

Each row is its own maximum, so the parts' maxima, which may come from different iterations,
can add up to slightly more than the largest presentation.

`protocol_bench.py` reports vk + aux + c_P together (6 241 B), and π_o + σ together. The split
uses the fixed sizes of vk (1 952 B), aux (2 496 B) and σ (3 309 B) in `src/rmldsa.py`.

Over all phone runs, π_P is 74 630–74 649 B (always 72.9 KiB), and the 32-attribute
presentation is always 107.6 KiB.

## Compared to an x86-64 laptop (8 attributes)

The laptop numbers are from [`x86-results/bench_t1_attr8.txt`](x86-results/bench_t1_attr8.txt).
That laptop has an Intel i7-11850H with AVX-512 and turbo up to 4.8 GHz, and ran upstream
Lazer on 1 thread with n = 100.

| | x86-64 laptop | phone |
|---|---|---|
| Precomputation | 572.1 ms | 1075.6 ms |
| π_P prove | 564.4 ms | 1055.8 ms |
| π_o prove | 43.9 ms | 88.5 ms |
| π_P verify | 307.9 ms | 494.0 ms |
| π_o verify | 28.4 ms | 47.1 ms |

## Correctness on the phone

All checks are in [`phone-results/check/`](phone-results/check/) and were run with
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
collection, the benchmark grew by about 150 MB per iteration, until Android stopped Termux.

---

## Appendices

### A. Repeat run

Right after the run above, the whole set ran a second time, under the same conditions (files
`bench_B_opt_*.txt`). Medians, in ms:

| attributes | User precompute | π_P prove | Online user | π_o prove | Verifier, total | π_P verify | π_o verify | Show time | Issue time |
|---|---|---|---|---|---|---|---|---|---|
| 8 | 1108.4 | 1088.2 | 90.6 | 84.9 | 549.4 | 493.6 | 47.1 | 643.2 | 27.0 |
| 32 | 1049.2 | 1027.0 | 135.4 | 124.9 | 569.3 | 489.8 | 68.1 | 707.3 | 29.8 |

**How the two runs compare:**
- **Verifier:** the times agree within 1.0% (π_o verify with 32 attributes: 67.4 vs 68.1 ms).
- **Provers:** the medians differ by up to 4% (online user with 8 attributes: 94.5 vs 90.6 ms).
  The provers use rejection sampling, and how many attempts each iteration needs varies.
- **Deterministic runs:** with deterministic OS randomness (`scripts/arm/detrand.c`, seed 11),
  every run does exactly the same work.

| deterministic, 32 attributes, n = 15 | precompute | π_P prove | π_o prove | π_o verify | π_P verify |
|---|---|---|---|---|---|
| run 1 | 1123.7 ms | 1102.1 ms | 130.6 ms | 67.9 ms | 489.7 ms |
| run 2 | 1114.6 ms | 1093.8 ms | 132.1 ms | 67.5 ms | 488.3 ms |

The two deterministic runs agree within 0.8%, except π_o prove (1%). These short
runs were the last of the campaign, and only 72–79% of their clock samples were at 2.6 GHz
(see [Appendix B](#b-clock-and-temperature)).

### B. Clock and temperature

Before each run, the host waited until the phone was not throttling:
- the overall thermal status and the surface ("skin") sensor's status were both 0;
- the SoC (AP sensor) was below 38 °C.

During the run it sampled every 2 s, over adb, the AP and skin temperatures, the thermal
status and the clock of cpu7. The full traces are in `phone-results/sampler_*.txt`. Each line
has the Unix time, AP °C, skin °C, thermal status and the cpu7 clock in kHz.

| run | samples | median clock of cpu7 | mean clock | share at 2.6 GHz | max SoC (AP) | max skin | max thermal status |
|---|---|---|---|---|---|---|---|
| bench_A_opt_attr8 | 137 | 2.60 GHz | 2.59 GHz | 99% | 37.5 °C | 36.4 °C | 0 |
| bench_A_opt_attr32 | 158 | 2.60 GHz | 2.44 GHz | 59% | 42.6 °C | 39.2 °C | 1 |
| bench_B_opt_attr8 | 144 | 2.60 GHz | 2.55 GHz | 83% | 39.9 °C | 38.1 °C | 1 |
| bench_B_opt_attr32 | 144 | 2.60 GHz | 2.56 GHz | 81% | 40.5 °C | 38.4 °C | 1 |
| det_opt_1 | 29 | 2.60 GHz | 2.47 GHz | 79% | 38.9 °C | 37.2 °C | 0 |
| det_opt_2 | 29 | 2.60 GHz | 2.44 GHz | 72% | 40.4 °C | 37.7 °C | 0 |
| bench_A_unopt_attr8 | 195 | 2.60 GHz | 2.58 GHz | 97% | 35.7 °C | 35.1 °C | 0 |
| bench_A_unopt_attr32 | 195 | 2.60 GHz | 2.59 GHz | 95% | 39.7 °C | 37.7 °C | 0 |
| bench_B_unopt_attr8 | 194 | 2.60 GHz | 2.49 GHz | 68% | 42.1 °C | 38.8 °C | 1 |
| bench_B_unopt_attr32 | 215 | 2.40 GHz | 2.41 GHz | 48% | 43.1 °C | 39.1 °C | 1 |
| det_unopt_1 | 37 | 2.60 GHz | 2.50 GHz | 84% | 38.5 °C | 36.8 °C | 0 |
| det_unopt_2 | 37 | 2.60 GHz | 2.49 GHz | 81% | 39.4 °C | 37.5 °C | 0 |

The median clock was the full 2.6 GHz in every run except `bench_B_unopt_attr32` (2.40 GHz):
- **Runs reported in the main part** (`bench_A_opt_*`): 59–99% of the samples were at 2.6 GHz.
- **Below 2.6 GHz:** the phone capped the core at lower clocks for stretches of up to 136 s.
  Among the benchmark runs, the one with the most capping is `bench_B_unopt_attr32`: 48% of its samples at 2.6 GHz.
- The thermal status reached at most 1, and the SoC stayed at or below 43.1 °C.

### C. Plain ARM port without the NEON code

The same runs were made with lazer `aarch64` 6e1dfc8, the port alone, without the NEON code
(files `*_unopt_*`). Medians, in ms, first run / repeat run:

| attributes | User precompute | π_P prove | Online user | π_o prove | Verifier, total | π_P verify | π_o verify |
|---|---|---|---|---|---|---|---|
| 8 | 1622.1 / 1524.9 | 1599.7 / 1502.9 | 142.5 / 143.4 | 138.3 / 138.2 | 764.2 / 760.3 | 684.5 / 680.3 | 70.7 / 71.2 |
| 32 | 1719.8 / 1717.2 | 1696.9 / 1694.0 | 206.5 / 226.0 | 198.8 / 219.6 | 800.7 / 801.4 | 684.8 / 684.6 | 105.1 / 108.7 |

Deterministic, 32 attributes, n = 15, two runs (ms):

| precompute | π_P prove | π_o prove | π_o verify | π_P verify |
|---|---|---|---|---|
| 1721.0 / 1704.1 | 1697.9 / 1680.8 | 216.9 / 216.3 | 105.7 / 105.5 | 680.1 / 673.5 |

### D. Throttled campaign

On 2026-12-01 (09:52–11:33), the same campaign ran with the same builds, right after
the correctness checks, while the battery charged from 21%. The phone capped the core's clock much more
often: in the runs corresponding to the reported ones (`bench_A_opt_*`), only 30–58% of the clock
samples were at 2.6 GHz. Most of its timings were slower. The clearest case is the verifier,
whose work hardly varies: in `bench_B_opt_attr32` it took 729.7 ms, against 569.3 ms above.
So the campaign was repeated with a full battery and a cool phone, and its numbers are not used
above. Its raw output is in [`phone-results/throttled-run/`](phone-results/throttled-run/).

| run (8 attributes, optimized) | share at 2.6 GHz | precompute | online user | π_o prove | verifier |
|---|---|---|---|---|---|
| throttled campaign, run A | 58% | 1160.7 ms | 96.3 ms | 91.6 ms | 549.3 ms |
| reported campaign, run A | 99% | 1075.6 ms | 94.5 ms | 88.5 ms | 549.7 ms |

The deterministic runs of the throttled campaign agree with those above within 1.8% for precompute, π_P prove and both verify times.
