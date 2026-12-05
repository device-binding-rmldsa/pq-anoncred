# Device Binding for Post-Quantum Anonymous Credentials

Implementation and benchmarks for the paper

> Silvio Dragone, Sebastian Faller, Anja Lehmann, Vadim Lyubashevsky, Antonio Merino-Gallardo,
> Raphael Polig. *Don't Prove ML-DSA, Rerandomize It: Device Binding for Post-Quantum Anonymous
> Credentials*.

The credentials extend the BLNS anonymous credentials of [LaZer](https://github.com/lazer-crypto/lazer)
(Falcon-1024 preimage sampler, LNP proofs) with device binding: the credential is bound to the
key of a secure element (SE), which signs each presentation with key-rerandomizable ML-DSA-65.
A presentation consists of a precomputation, which the user can compute ahead of time
(rerandomized key, commitment c_P and its proof pi_P), and an online part (proof pi_o and the
SE's signature). Both proofs are LNP proofs of linear relations.

The protocol is in Python (`src/anon_cred.py`), on top of LaZer's Python bindings; the ML-DSA
part calls a C implementation through CFFI.

## Requirements

- Linux on x86-64 with AVX-512 and AES-NI (required by LaZer); for 64-bit ARM, see
  [below](#64-bit-arm)
- LaZer's build dependencies: gcc >= 13.2, make >= 4.2, cmake >= 3.26, git, GMP, MPFR, Python >= 3.10
  with its development headers (see LaZer's README), and an internet connection while building
  LaZer (its build fetches `cpu_features` from GitHub)
- Python packages: `cffi`, `pycryptodome`, `setuptools`
- `taskset` (util-linux) for the benchmark script

SageMath is only needed to regenerate the proof parameters; the generated ones are included.

## Setup

LaZer is expected next to this repository, in `../lazer`. From the directory that contains
this repository:

```sh
git clone https://github.com/lazer-crypto/lazer
git -C lazer checkout b958e24
git -C lazer submodule update --init --recursive
python3 -m venv .venv && . .venv/bin/activate
pip install cffi pycryptodome setuptools
pip install -e lazer      # builds LaZer (several minutes)
make -C device-binding
```

`make` builds the ML-DSA library (`native/librmldsa.so`) and the CFFI extensions in `src/`. If
LaZer is elsewhere, pass `LAZER_DIR=/path/to/lazer`.

### 64-bit ARM

Upstream LaZer builds only on x86-64. On 64-bit ARM (aarch64), e.g. a Raspberry Pi 4 or Termux
on an Android phone, use the `aarch64` branch of Sebastian Faller's LaZer fork instead:

```sh
git clone -b aarch64 https://github.com/SebastianFaller/lazer.git lazer
git -C lazer checkout a605132
```

The rest of the setup is the same. On x86-64 this branch compiles exactly upstream LaZer; on
aarch64 it adds the port and NEON code for LaZer's hot spots (see the fork's `docs/AARCH64.md`).
Proofs are bit-identical across both architectures, so an ARM device and an x86-64 machine can
run the protocol with each other. The scripts we used to build, test and benchmark on the Pi and
the phone are in [`scripts/arm/`](scripts/arm/).

## Running

All commands are run from this repository with the virtual environment active.

Tests: the end-to-end protocol with negative cases, the commitment identity behind the
precomputation proof, and a condition on its parameters:

```sh
PYTHONPATH=src python tests/test_device_binding.py
PYTHONPATH=src python tests/test_com_P_identity.py
PYTHONPATH=src python tests/test_offline_params.py
```

A single run of the protocol, without timings:

```sh
PYTHONPATH=src python src/anon_cred.py
```

The number of attributes is set by `ANON_CRED_NUM_ATTR` (default 8; parameters are included for
8 and 32), e.g. `ANON_CRED_NUM_ATTR=32 PYTHONPATH=src python tests/test_device_binding.py`. The
end-to-end test discloses attributes 0, 4 and 5, so it needs at least 6 attributes.

## Benchmarks

`src/protocol_bench.py` runs issuance, precomputation and presentation over several iterations
with fresh keys, and reports the median (and p10–p90 range) of each step in ms, then the
largest message sizes seen:

```sh
PYTHONPATH=src python src/protocol_bench.py -n 100 --attrs 8
```

Each iteration discloses 3 attributes at random positions; which ones does not change the cost.

The x86 numbers of the paper (performance figure, "Performance for 8 and 32 attributes") come
from

```sh
scripts/run_x86_bench.sh [iterations=100] [core=2]
```

which runs `protocol_bench.py` pinned to one core for 8 and 32 attributes (about 6 minutes) and
writes `results/bench_t1_attr{8,32}.txt`. Our logs, from one core of an Intel Core i7-11850H at
about 4.3 GHz, are in [`docs/x86-results/`](docs/x86-results/).

The headers of our logs (x86 and ARM) name the LaZer commit used. They were run in our
development repository, on code that works the same as this one, so their device-binding commit
is given as `device-binding (this repository)`.

How the log lines map to the figure:

| Figure                                       | Log line |
|----------------------------------------------|----------|
| (a) Issuance / User / Issuer                 | `Issue time`, `of which user`, `of which issuer` |
| (a) Precomputation / pi_P prove              | `User precompute`, `precomputation proof prove` |
| (a) Presentation                             | `Show time` |
| (a) User / pi_o prove / SE signature         | `Online user`, `online proof prove`, `device (RandSK + sign)` |
| (a) Verifier / pi_P / pi_o / sigma verify    | `Verifier`, `precomputation proof verify`, `online proof verify`, `signature verify` |
| (b) x86 proof / total                        | as in (a): `precomputation proof prove`, `User precompute` (precomputation column: 8-attribute log); `online proof prove`, `Online user` |
| (c) Presentation                             | `Presentation (total)` |
| (c) Key / Aux. info / Commitment             | `precomputation (vk, aux, c_P)`, the sum of the fixed sizes 1952 B (vk), 2496 B (aux) and 1793 B (c_P) |
| (c) pi_P                                     | `precomputation proof (pi_P)` |
| (c) pi_o / signature                         | `online part (pi_o, sigma)` minus the 3309 B signature |

Timings depend on the CPU, its frequency and the load. Proof sizes vary slightly between runs;
the logs report the maximum over the iterations.

The ARM timings of the paper's figure (b) (Raspberry Pi 4 and Samsung Galaxy A34 5G) are the runs
`bench_A_opt_attr8.txt` and `bench_A_opt_attr32.txt` in [`docs/rpi4-results/`](docs/rpi4-results/)
and [`docs/phone-results/`](docs/phone-results/); their log lines map to the figure as for x86.
They are described in [`docs/RESULTS-rpi4.md`](docs/RESULTS-rpi4.md) and
[`docs/RESULTS-phone.md`](docs/RESULTS-phone.md).

## Proof parameters

The LNP parameters are generated by LaZer's `scripts/lin-codegen.sage` from the specs in
`codegen/`:

- the precomputation proof's (`src/anon_cred_offline_params.h`), which do not depend on the
  number of attributes;
- the online proof's, one header per number of attributes N (`src/anon_cred_params_<N>.h`).

`make` joins all headers present and builds them into one CFFI extension. To add other numbers
of attributes (needs SageMath, about a minute each):

```sh
make NUM_ATTR_SET="16 64"
```

Headers are regenerated when `src/anon_cred_config.py` or their spec changes. `make clean-params`
removes them; `make` then regenerates those for 8 and 32 attributes, which gives the same headers
as those included.

The precomputation proof combines the credential relation (mod 12289) and the rerandomization of
the key (mod 8380417) into one LNP relation mod 12289 · 8380417 by CRT (see
`offline_statement_A` in `src/anon_cred.py`).

## Layout

```
src/       the protocol (anon_cred.py), its parameters (anon_cred_config.py, generated
           headers), the ML-DSA bindings (rmldsa.py) and the benchmark (protocol_bench.py)
codegen/   specs of the proof parameters and the CFFI build of the ML-DSA bindings
native/    key-rerandomizable ML-DSA-65 (C), built into native/librmldsa.so
tests/     tests
scripts/   x86 benchmark driver, ARM scripts (arm/), and SageMath estimators for the MLWE
           (hiding) and MSIS (binding, credential) assumptions, which need a checkout of the
           lattice-estimator (LATTICE_ESTIMATOR_PATH, default ../lattice-estimator)
docs/      benchmark results
```

## Third-party code

The C code in `native/rmldsa/` is the key-rerandomizable ML-DSA-65 implementation from the
artifact of Connell, Faller, Günther, Hesse, Lyubashevsky and Schmidt, *A Quantum-Safe Private
Group System for Signal from Key Re-Randomizable Signatures* (<https://eprint.iacr.org/2026/453>),
published at <https://doi.org/10.5281/zenodo.24844198>. It is unmodified; we only added the CFFI
wrapper `c/dilithium-rerand/ref/py_rmldsa.{c,h}` (see
[`native/rmldsa/README.md`](native/rmldsa/README.md)).

## License

Our code is under the MIT license (see [`LICENSE`](LICENSE)). The third-party code in
`native/rmldsa/` keeps its own licenses: AGPL-3.0-only for the rerandomization code, public
domain for the files from PQClean, and MIT for `randombytes.{c,h}` (see
[`native/rmldsa/README.md`](native/rmldsa/README.md)).
