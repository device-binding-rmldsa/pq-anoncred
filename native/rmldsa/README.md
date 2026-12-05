# Key-rerandomizable ML-DSA-65

The C implementation in `c/dilithium-rerand/` is taken unmodified from the artifact of

> Graeme Connell, Sebastian Faller, Felix Günther, Julia Hesse, Vadim Lyubashevsky,
> Rolfe Schmidt. *A Quantum-Safe Private Group System for Signal from Key Re-Randomizable
> Signatures*. <https://eprint.iacr.org/2026/453>

published at <https://doi.org/10.5281/zenodo.24844198>. Only this C implementation is included.
We added `ref/py_rmldsa.{c,h}`, a wrapper to call it from Python via CFFI.

## License

This directory corresponds to the root of the artifact, so its license files apply unchanged:

- `LICENSE` is the AGPL-3.0 text of the artifact;
- `c/dilithium-rerand/LICENSE` lists the license of each of its files: AGPL-3.0-only
  (Copyright 2026 Signal Messenger, LLC) for `dilithium_rerand.{c,h}`, `test_rerand.c` and the
  `Makefile`, MIT for `randombytes.{c,h}`, and public domain (from PQClean) for its other files
  in `ref/`.

Our wrapper `ref/py_rmldsa.{c,h}` is under the MIT license of this repository.

## Build

`native/Makefile` builds the C implementation and the wrapper into `native/librmldsa.so`. The
artifact's own test, from this directory:

```sh
make -C c/dilithium-rerand test
```
