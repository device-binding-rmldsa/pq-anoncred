"""
    Benchmark of the full anonymous-credential protocol of anon_cred.py: issuance,
    offline precomputation and presentation, over several iterations, reporting the
    p10 / median / p90 timing of every step (with its sub-steps) and the message sizes.

    Sub-steps are timed by wrapping the helper methods of user_t / issuer_t / verifier_t
    on each instance, so anon_cred.py carries no timing code of its own.

    The number of attributes (--attrs) can be any for which the online-proof params have been
    generated (see the Makefile). Each iteration discloses min(3, N-1) of the N attributes, at
    random positions.
"""
import argparse
import gc
import os
import secrets
import statistics
import sys
import time


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("-n", "--iterations", type=int, default=100,
                        help="number of measured iterations (default: 100)")
    parser.add_argument("--warmup", type=int, default=1,
                        help="iterations run before measuring and discarded (default: 1)")
    parser.add_argument("--attrs", type=int,
                        help="number of attributes, among those whose online-proof params "
                             "have been generated (default: $ANON_CRED_NUM_ATTR, else 8)")
    args = parser.parse_args()
    if args.iterations < 2:
        parser.error("--iterations must be at least 2 to compute percentiles")
    if args.attrs is not None and args.attrs < 1:
        parser.error("--attrs must be at least 1")
    return args


# anon_cred fixes the number of attributes when imported (anon_cred_config reads it from
# ANON_CRED_NUM_ATTR), so the command line is parsed first
ARGS = parse_args()
if ARGS.attrs is not None:
    os.environ["ANON_CRED_NUM_ATTR"] = str(ARGS.attrs)

from anon_cred_config import MissingOnlineParams
from lazer import *
try:
    from anon_cred import *
except MissingOnlineParams as e:
    sys.exit(str(e))

# number of disclosed attributes, the same in every iteration (at least one stays hidden); which
# ones are disclosed does not affect the cost, the disclosed ones are zeroed in the witness
NUM_DISCLOSED = min(3, NUM_ATTR - 1)


class Recorder:
    """ Records the duration of every call of the wrapped methods, by label. """
    def __init__(self):
        self._durations = {}

    def wrap(self, obj, method_name: str, label: str):
        method = getattr(obj, method_name)
        def timed(*args, **kwargs):
            t0 = time.perf_counter()
            try:
                return method(*args, **kwargs)
            finally:
                self._durations.setdefault(label, []).append(time.perf_counter() - t0)
        setattr(obj, method_name, timed)

    def take(self, label: str):
        """ Pops the duration of the last call recorded under label. """
        return self._durations[label].pop()


def timed(fn, *args, **kwargs):
    t0 = time.perf_counter()
    result = fn(*args, **kwargs)
    return result, time.perf_counter() - t0


def run_once():
    """ Runs the protocol once with fresh keys and parties (key generation is not timed),
        disclosing NUM_DISCLOSED attributes at random positions.
        Returns (timings, sizes), two dicts keyed as in TIMING_ROWS and SIZE_ROWS.
    """
    attr_pub_idx = sorted(secrets.SystemRandom().sample(range(NUM_ATTR), NUM_DISCLOSED))
    attr_len = NUM_ATTR * (FALCON_RING.deg//8)
    attr = secrets.token_bytes(attr_len)
    attr_priv_idx = list(set(range(NUM_ATTR)) - set(attr_pub_idx))
    isk, ivk, _ = falcon1024_keygen()
    bsk, bvk = rmldsa_keygen()

    verifier_id = b"verifier.example"
    user = user_t(ivk, device_t(bsk, bvk))
    issuer = issuer_t(ivk, isk)
    verifier = verifier_t(ivk, verifier_id)

    rec = Recorder()
    rec.wrap(user, "_device_sign", "device")
    rec.wrap(user, "_online_prove", "online_prove")
    rec.wrap(user, "_offline_prove", "offline_prove")
    rec.wrap(verifier, "_verify_precomputation", "precomp_verify")
    rec.wrap(verifier, "_verify_online_proof", "online_verify")
    rec.wrap(verifier, "_verify_signature", "sig_verify")

    t, sz = {}, {}

    # issuance
    request, t["request"] = timed(user.create_issuance_request, attr)
    att_chal, t["receive_request"] = timed(issuer.receive_issuance_request, request)
    att_sig, t["attestation"] = timed(user.create_issuance_attestation, *att_chal)
    cred, t["issue_credential"] = timed(issuer.issue_credential, att_sig)
    _, t["receive_credential"] = timed(user.receive_credential, cred)

    # offline precomputation
    _, t["precompute"] = timed(user.precompute_presentation)
    t["offline_prove"] = rec.take("offline_prove")

    # presentation: challenge, then the user's single message (precomputation + online part)
    chal, t["sample_challenge"] = timed(verifier.sample_challenge)
    presentation, t["present"] = timed(user.create_presentation, attr_pub_idx, chal, verifier_id)
    t["online_prove"] = rec.take("online_prove")
    t["present_device"] = rec.take("device")
    attr_pub = zero_out_bytes(attr, attr_priv_idx, FALCON_RING.deg//8)
    _, t["verify_presentation"] = timed(verifier.verify_presentation,
                                        attr_pub, attr_pub_idx, presentation)
    t["precomp_verify"] = rec.take("precomp_verify")
    t["online_verify"] = rec.take("online_verify")
    t["sig_verify"] = rec.take("sig_verify")

    t["issue_user"] = t["request"] + t["attestation"] + t["receive_credential"]
    t["issue_issuer"] = t["receive_request"] + t["issue_credential"]
    t["issue"] = t["issue_user"] + t["issue_issuer"]
    t["show"] = t["sample_challenge"] + t["present"] + t["verify_presentation"]

    # message sizes
    _, _, (c_P, pi_P, pi_o), _ = presentation
    coder = coder_t()
    coder.enc_begin(22000)
    coder.enc_urandom(FALCON_MOD, c_P)
    # bvk = (rho_A, t_D), with t_D counted at 23 bits per coefficient
    sz["request"] = len(request[0]) + len(request[1][0]) + RMLDSA_T_PACKED_BYTES
    sz["attestation_challenge"] = sum(len(x) for x in att_chal)
    sz["attestation"] = RMLDSA_SIG_BYTES
    sz["credential"] = len(cred)
    sz["issuance"] = (sz["request"] + sz["attestation_challenge"] + sz["attestation"]
                      + sz["credential"])
    sz["precomp"] = len(coder.enc_end()) + RMLDSA_VK_BYTES + RMLDSA_T0_BYTES
    sz["precomp_proof"] = len(pi_P)
    sz["presentation_online"] = len(pi_o) + RMLDSA_SIG_BYTES
    sz["presentation"] = sz["precomp"] + sz["precomp_proof"] + sz["presentation_online"]

    return t, sz


# (label, key); None key is a blank line
TIMING_ROWS = [
    ("Issue time:", "issue"),
    ("  of which user (request + attestation + check credential):", "issue_user"),
    ("  of which issuer (check request + issue credential):", "issue_issuer"),
    (None, None),
    ("User precompute (RandVK + c_P + precomputation proof):", "precompute"),
    ("  of which precomputation proof prove:", "offline_prove"),
    (None, None),
    ("Show time:", "show"),
    ("  Online user (online proof + RandSK + sign):", "present"),
    ("    of which online proof prove:", "online_prove"),
    ("    of which device (RandSK + sign):", "present_device"),
    ("  Verifier (precomputation proof + online proof + sigma verify):", "verify_presentation"),
    ("    of which precomputation proof verify:", "precomp_verify"),
    ("    of which online proof verify:", "online_verify"),
    ("    of which signature verify:", "sig_verify"),
]

SIZE_ROWS = [
    ("Issuance (total):", "issuance"),
    ("  of which request (attr, bvk):", "request"),
    ("  of which attestation challenge (xi_I, rho_I):", "attestation_challenge"),
    ("  of which attestation (sigma_I):", "attestation"),
    ("  of which credential (tau, u1, u2):", "credential"),
    (None, None),
    ("Presentation (total):", "presentation"),
    ("  of which precomputation (vk, aux, c_P):", "precomp"),
    ("  of which precomputation proof (pi_P):", "precomp_proof"),
    ("  of which online part (pi_o, sigma):", "presentation_online"),
]
SIZE_TOTALS = {"issuance", "presentation"}  # reported in KiB, the other sizes in bytes


def report(timings, sizes):
    width = max(len(label) for label, _ in TIMING_ROWS if label) + 2

    print(f"\nTimings over {len(timings)} iterations with {NUM_ATTR} attributes, {NUM_DISCLOSED}"
          f" disclosed at random positions (median in ms, p10-p90 range)\n")
    for label, key in TIMING_ROWS:
        if key is None:
            print("")
            continue
        q = statistics.quantiles([t[key] * 1000 for t in timings], n=100, method="inclusive")
        print(f"{label:<{width}} {q[49]:7.1f} ms   ({q[9]:.1f} - {q[89]:.1f})")

    print(f"\nMessage sizes (max over the iterations; totals in KiB, their parts in bytes)\n")
    width = max(len(label) for label, _ in SIZE_ROWS if label) + 2
    for label, key in SIZE_ROWS:
        if key is None:
            print("")
            continue
        size = max(s[key] for s in sizes)
        if key in SIZE_TOTALS:
            print(f"{label:<{width}} {size / 1024:>8.1f} KiB")
        else:
            print(f"{label:<{width}} {size:>8} B")


def main():
    args = ARGS
    timings, sizes = [], []
    total = args.warmup + args.iterations
    for i in range(total):
        warm = i < args.warmup
        print(f"{'warmup' if warm else 'iteration'} {i + 1 if warm else i + 1 - args.warmup}"
              f"/{args.warmup if warm else args.iterations}", file=sys.stderr)
        t, sz = run_once()
        # the parties hold reference cycles (e.g. the Recorder's wrappers), and their
        # lazer objects' memory is in C, which the collector does not see: without this, each
        # iteration's states pile up (~140 MB per iteration with 8 attributes)
        gc.collect()
        if not warm:
            timings.append(t)
            sizes.append(sz)

    report(timings, sizes)


if __name__ == "__main__":
    main()
