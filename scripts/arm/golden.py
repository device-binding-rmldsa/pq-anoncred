"""
    Golden-transcript fingerprint of the full device-binding flow.

    Must run under LD_PRELOAD=detrand.so (deterministic OS randomness), so that
    every coin (Python secrets/os.urandom, lazer getentropy, rmldsa getrandom,
    Falcon /dev/urandom) is reproducible. Prints a JSON dict of SHA-256 hashes
    of every protocol message. Two builds (e.g. lazer with and without its
    aarch64 optimizations) that produce the same JSON produced bit-identical
    protocol runs.

      LD_PRELOAD=.../detrand.so DETRAND_SEED=7 PYTHONPATH=src:$LAZER/python \
        LD_LIBRARY_PATH=$LAZER python3 scripts/arm/golden.py

    Needs at least 6 attributes (ANON_CRED_NUM_ATTR, default 8): it discloses
    attributes 0, 4, 5, and then attribute 1.
"""
import ctypes
import hashlib
import json
import os
import sys

from anon_cred import *


def h(b) -> str:
    return hashlib.sha256(bytes(b)).hexdigest()[:32]


def hobj(x) -> str:
    """hash of a protocol message: bytes, ints, lazer polyvec/polymat, or tuples of them"""
    if isinstance(x, (bytes, bytearray)):
        return h(x)
    if isinstance(x, (tuple, list)):
        return h("|".join(hobj(y) for y in x).encode())
    if isinstance(x, int):
        return h(str(x).encode())
    if hasattr(x, "dim") and hasattr(x, "get_elem"):          # polyvec_t
        c = [v for i in range(x.dim) for v in x.get_elem(i).to_list(in64bits=True)]
        return h(b"".join(int(v).to_bytes(8, "little", signed=True) for v in c))
    if hasattr(x, "rows") and hasattr(x, "get_row"):           # polymat_t
        return hobj([x.get_row(i) for i in range(x.rows)])
    if hasattr(x, "to_list"):                                  # poly_t
        return h(b"".join(int(v).to_bytes(8, "little", signed=True)
                          for v in x.to_list(in64bits=True)))
    from _lazer_cffi import ffi as lffi                        # cffi buffer with known size
    p = x.ptr if hasattr(x, "ptr") else x
    return h(lffi.buffer(p))


def run(attr_pub_idx):
    attr = os.urandom(NUM_ATTR * (FALCON_RING.deg // 8))
    attr_priv_idx = list(set(range(NUM_ATTR)) - set(attr_pub_idx))
    isk, ivk, _ = falcon1024_keygen()
    bsk, bvk = rmldsa_keygen()
    verifier_id = b"verifier.example"
    user = user_t(ivk, device_t(bsk, bvk))
    issuer = issuer_t(ivk, isk)
    verifier = verifier_t(ivk, verifier_id)
    out = {}

    request = user.create_issuance_request(attr)
    out["request"] = hobj(request)
    att_chal = issuer.receive_issuance_request(request)
    out["attestation_challenge"] = hobj(att_chal)
    att_sig = user.create_issuance_attestation(*att_chal)
    out["attestation_sig"] = hobj(att_sig)
    cred = issuer.issue_credential(att_sig)
    out["credential"] = hobj(cred)
    user.receive_credential(cred)

    user.precompute_presentation()
    chal = verifier.sample_challenge()
    out["chal"] = hobj(chal)
    presentation = user.create_presentation(attr_pub_idx, chal, verifier_id)
    vk, aux, (c_P, pi_P, pi_o), sigma = presentation
    out["vk"] = hobj(vk)
    out["aux"] = hobj(aux)
    out["c_P"] = hobj(c_P)
    out["pi_P"] = hobj(pi_P)
    out["pi_P_bytes"] = len(pi_P)
    out["pi_o"] = hobj(pi_o)
    out["pi_o_bytes"] = len(pi_o)
    out["sigma"] = hobj(sigma)
    attr_pub = zero_out_bytes(attr, attr_priv_idx, FALCON_RING.deg // 8)
    verifier.verify_presentation(attr_pub, attr_pub_idx, presentation)   # raises if invalid
    out["presentation_verifies"] = True
    return out


if __name__ == "__main__":
    if "detrand" not in os.environ.get("LD_PRELOAD", ""):
        sys.exit("golden.py must run with LD_PRELOAD=detrand.so")
    # keep anything the C code prints off stdout, so that only the JSON reaches it
    devnull = os.open(os.devnull, os.O_WRONLY)
    saved = os.dup(1)
    os.dup2(devnull, 1)
    try:
        res = {"disclose_0_4_5": run([0, 4, 5]), "disclose_1": run([1])}
    finally:
        sys.stdout.flush()
        ctypes.CDLL(None).fflush(None)
        os.dup2(saved, 1)
    print(json.dumps(res, indent=1, sort_keys=True))
