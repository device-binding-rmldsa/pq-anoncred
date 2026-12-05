"""
Checks the lifting condition q > 2 (1 + psi) X (X = p * Bprime) of the precomputation proof's
params. lin-codegen sizes q with a fixed psi = 3358, below the computed psi (~3443), so it holds
only through the rounding of log2(q).

Run: python3 test_offline_params.py
"""
import os
import re

from anon_cred_config import OFFLINE_MOD

HEADER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "anon_cred_offline_params.h")


def test_offline_params_lifting_condition():
    with open(HEADER) as f:
        text = f.read()
    q = int(re.search(r"// modulus q = (\d+),", text).group(1))
    m = re.search(r"// approximate infinity: yes \(psi: ([0-9.]+), dimension: \d+, bound: ([0-9.]+)\)", text)
    psi, bprime = float(m.group(1)), float(m.group(2))
    # psi and Bprime are printed rounded
    needed = 2 * (1 + psi) * bprime * OFFLINE_MOD * (1 + 1e-6)
    assert q > needed, f"q ~ 2^{q.bit_length() - 1} does not exceed 2 (1 + psi) X = {needed:.3e}"
    print(f"test_offline_params_lifting_condition: OK  "
          f"(q ~ 2^{q.bit_length() - 1}, 2 (1 + psi) X ~ {needed:.3e}, psi = {psi}, margin {q / needed:.2f}x)")


if __name__ == "__main__":
    test_offline_params_lifting_condition()
