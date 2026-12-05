"""
    Tests for the device-bound anonymous credentials of anon_cred.py, focused on the
    properties that the offline/online split makes into API contracts rather than
    automatic consequences of doing everything in one call.
"""
import secrets
import struct
import sys
from anon_cred import *

VERIFIER_ID = b"verifier.example"


def setup():
    attr = bytes.fromhex("0123456789abcdef" * NUM_ATTR)
    isk, ivk, _ = falcon1024_keygen()
    bsk, bvk = rmldsa_keygen()

    device = device_t(bsk, bvk)
    user = user_t(ivk, device)
    issuer = issuer_t(ivk, isk)

    xi_I, rho_I = issuer.receive_issuance_request(user.create_issuance_request(attr))
    cred = issuer.issue_credential(user.create_issuance_attestation(xi_I, rho_I))
    user.receive_credential(cred)
    return attr, ivk, user, cred


def setup_issuance(attr, ivk=None):
    """A fresh issuer and user (with its own device), up to the issuance request."""
    isk, ivk_issuer, _ = falcon1024_keygen()
    bsk, bvk = rmldsa_keygen()
    user = user_t(ivk if ivk is not None else ivk_issuer, device_t(bsk, bvk))
    issuer = issuer_t(ivk_issuer, isk)
    request = user.create_issuance_request(attr)
    return user, issuer, request


def perturb(polyvec, ring, dim):
    """Returns a copy of polyvec with one coefficient incremented."""
    coeffs = [x for i in range(dim) for x in polyvec.get_elem(i).to_list(in64bits=True)]
    coeffs[0] += 1
    return polyvec_t(ring, dim, coeffs)


def other_vk_aux():
    """(vk, aux) of a correctly rerandomized key of another device."""
    return rmldsa_rand_vk(rmldsa_keygen()[1], secrets.token_bytes(64))


def is_canonical(vk, aux):
    try:
        check_vk_aux(vk, aux)
    except InvalidPresentation:
        return False
    return True


def other_vk_canonical_with(aux):
    """The vk of another device that passes the checks on (vk, aux) with the given aux."""
    while True:
        vk, _ = other_vk_aux()
        if is_canonical(vk, aux):
            return vk


def non_canonical(vk, aux):
    """Another (vk, aux) with t'_0 in range and the same t'_D mod q, or None if there is none.
    As 2^d*1023 = -1 mod q, (t'_1, t'_0) = (0, x) and (1023, x + 1) give the same coefficient."""
    half = 1 << (RMLDSA_D - 1)
    t1 = centered_coeffs(rmldsa_unpack_vk(vk)[1], RMLDSA_MOD)
    t0 = centered_coeffs(aux, RMLDSA_MOD)
    for i, (x1, x0) in enumerate(zip(t1, t0)):
        if x1 == 0 and x0 + 1 <= half:
            y1, y0 = 1023, x0 + 1
        elif x1 == 1023 and x0 - 1 > -half:
            y1, y0 = 0, x0 - 1
        else:
            continue
        # t'_1 is packed after the seed with 10 bits per coefficient
        packed = int.from_bytes(vk[32:], "little") ^ ((x1 ^ y1) << (10 * i))
        t0[i] = y0
        return vk[:32] + packed.to_bytes(len(vk) - 32, "little"), polyvec_t(RMLDSA_RING, RMLDSA_K, t0)
    return None


def with_seed(vk, seed):
    return seed + vk[32:]


def test_precomp_binds_vk_aux_to_c_P(attr, ivk, user, cred, attr_pub_idx, attr_priv_idx):
    """The device-binding link: pi_P must tie t'_D = 2^d t'_1 + t'_0 to the tD_dec committed
    in c_P, and the verifier must check (vk, aux) before recomposing t'_D."""
    attr_pub = zero_out_bytes(attr, attr_priv_idx, FALCON_RING.deg//8)
    half = 1 << (RMLDSA_D - 1)
    def aux_coeff0(aux, value):
        coeffs = [x for i in range(RMLDSA_K) for x in aux.get_elem(i).to_list(in64bits=True)]
        coeffs[0] = value
        return polyvec_t(RMLDSA_RING, RMLDSA_K, coeffs)
    def aux_in_range(aux):
        x = aux.get_elem(0).to_list(in64bits=True)[0]
        return aux_coeff0(aux, x - 1 if x > -half + 1 else x + 1)
    for name, tamper, by in [
        ("perturbed aux = t'_0 (in range)", lambda vk, aux, c_P: (vk, aux_in_range(aux), c_P), "precomputation"),
        ("aux = t'_0 out of range", lambda vk, aux, c_P: (vk, aux_coeff0(aux, half + 1), c_P), "out of range"),
        ("vk of another device", lambda vk, aux, c_P: (other_vk_canonical_with(aux), aux, c_P), "precomputation"),
        ("(vk, aux) of another device", lambda vk, aux, c_P: (*other_vk_aux(), c_P), "precomputation"),
        ("vk with another seed", lambda vk, aux, c_P: (with_seed(vk, bytes(32)), aux, c_P), "global seed"),
        ("perturbed c_P", lambda vk, aux, c_P: (vk, aux, perturb(c_P, FALCON_RING, FALCON_RANK)), "precomputation"),
        ("c_P with an extra polynomial", lambda vk, aux, c_P: (vk, aux, polyvec_t(FALCON_RING, FALCON_RANK + 1)), "malformed c_P"),
        ("c_P with a missing polynomial", lambda vk, aux, c_P: (vk, aux, polyvec_t(FALCON_RING, FALCON_RANK - 1)), "malformed c_P"),
        ("c_P in another ring", lambda vk, aux, c_P: (vk, aux, c_P.lift(OFFLINE_RING)), "malformed c_P"),
        ("c_P not a vector", lambda vk, aux, c_P: (vk, aux, b"c_P"), "malformed c_P"),
    ]:
        verifier, (vk, aux, (c_P, pi_P, pi_o), sigma) = present_once(attr, ivk, user, cred, attr_pub_idx)
        vk, aux, c_P = tamper(vk, aux, c_P)
        expect_rejected_by(verifier, attr_pub, attr_pub_idx, (vk, aux, (c_P, pi_P, pi_o), sigma), name, by)

    # without the range check, an adversary could pair the t'_D of a valid pi_P with the vk of a
    # key pair of its own, setting aux = t'_D - 2^d t'_1 (out of range), and sign without the SE
    verifier, (vk, aux, (c_P, pi_P, pi_o), sigma) = present_once(attr, ivk, user, cred, attr_pub_idx)
    tD_prime = recompose_tD_prime(vk, aux)
    adv_bsk, adv_bvk = rmldsa_keygen()
    adv_rho = secrets.token_bytes(64)
    adv_vk, _ = rmldsa_rand_vk(adv_bvk, adv_rho)
    adv_aux = tD_prime - rmldsa_unpack_vk(adv_vk)[1] * (1 << RMLDSA_D)
    adv_sigma = rmldsa_sign(b"", rmldsa_rand_sk(adv_bsk, adv_rho))
    expect_rejected_by(verifier, attr_pub, attr_pub_idx, (adv_vk, adv_aux, (c_P, pi_P, pi_o), adv_sigma),
                       "vk of the adversary with aux = t'_D - 2^d t'_1", "out of range")

    # without the canonicity check, the t'_D of a valid pi_P could be paired with another vk
    while True:
        verifier, (vk, aux, proofs, sigma) = present_once(attr, ivk, user, cred, attr_pub_idx)
        tampered = non_canonical(vk, aux)
        if tampered is not None:
            break
    enc = lambda vk, aux: encode_polyvec(recompose_tD_prime(vk, aux), RMLDSA_MOD)
    if tampered[0] == vk or enc(*tampered) != enc(vk, aux):
        sys.exit("  [FAIL] the non-canonical (vk, aux) does not give the same t'_D")
    expect_rejected_by(verifier, attr_pub, attr_pub_idx, (*tampered, proofs, sigma),
                       "another (vk, aux) with the same t'_D", "not canonical")

    # the range (-2^(d-1), 2^(d-1)] is half-open
    while True:
        vk, aux = other_vk_aux()
        if 0 < rmldsa_unpack_vk(vk)[1].get_elem(0).to_list(in64bits=True)[0] < 1023:
            break
    check_vk_aux(vk, aux_coeff0(aux, half))
    try:
        check_vk_aux(vk, aux_coeff0(aux, -half))
    except InvalidPresentation:
        print("  [OK] aux range check accepts 2^(d-1) and rejects -2^(d-1)")
    else:
        sys.exit("  [FAIL] aux range check accepts -2^(d-1)")

    # the honest presentation must still verify
    verifier, pt = present_once(attr, ivk, user, cred, attr_pub_idx)
    verifier.verify_presentation(attr_pub, attr_pub_idx, pt)
    print("  [OK] honest presentation accepted, precomputation included")


def test_precomputation_is_single_use(attr, ivk, user, cred, attr_pub_idx):
    """Reusing a precomputation would present twice under the same (vk, aux, c_P, pi_P),
    making the two presentations linkable."""
    xi = verifier_t(ivk, VERIFIER_ID).sample_challenge()
    user.precompute_presentation()
    user.create_presentation(attr_pub_idx, xi, VERIFIER_ID)

    try:
        user.create_presentation(attr_pub_idx, xi, VERIFIER_ID)
    except MissingPrecomputation:
        print("  [OK] second presentation from one precomputation refused")
    else:
        sys.exit("  [FAIL] precomputation was reused: presentations become linkable")


def test_user_rejects_malformed_disclosure(attr, ivk, user, cred, attr_pub_idx):
    """An out-of-range index would reach lazer's C code, which does not bound-check it: the
    user must refuse it before using it, and without consuming the precomputation."""
    xi = verifier_t(ivk, VERIFIER_ID).sample_challenge()
    user.precompute_presentation()
    for name, bad_idx in [
        ("duplicate index", attr_pub_idx + attr_pub_idx[:1]),
        ("out-of-range index", attr_pub_idx + [NUM_ATTR]),
        ("negative index", attr_pub_idx + [-1]),
    ]:
        try:
            user.create_presentation(bad_idx, xi, VERIFIER_ID)
        except ValueError:
            print(f"  [OK] {name} in the disclosure refused by the user")
        else:
            sys.exit(f"  [FAIL] {name} in the disclosure accepted by the user")
    try:
        user.create_presentation(attr_pub_idx, xi, VERIFIER_ID)
    except MissingPrecomputation:
        sys.exit("  [FAIL] a refused disclosure consumed the precomputation")
    print("  [OK] precomputation kept after the refused disclosures")


def test_presentation_requires_open_challenge(attr, ivk, user, cred, attr_pub_idx, attr_priv_idx):
    """A presentation is only checked against a challenge the verifier issued, and each
    challenge is consumed by the first presentation checked against it."""
    attr_pub = zero_out_bytes(attr, attr_priv_idx, FALCON_RING.deg//8)
    user.precompute_presentation()
    presentation = user.create_presentation(attr_pub_idx, get_random_bytes(32), VERIFIER_ID)
    try:
        verifier_t(ivk, VERIFIER_ID).verify_presentation(attr_pub, attr_pub_idx, presentation)
    except MissingChallenge:
        print("  [OK] presentation refused before a challenge is issued")
    else:
        sys.exit("  [FAIL] presentation checked with no challenge issued")

    verifier, presentation = present_once(attr, ivk, user, cred, attr_pub_idx)
    verifier.verify_presentation(attr_pub, attr_pub_idx, presentation)
    try:
        verifier.verify_presentation(attr_pub, attr_pub_idx, presentation)
    except MissingChallenge:
        print("  [OK] replay of an accepted presentation refused: its challenge is consumed")
    else:
        sys.exit("  [FAIL] one challenge accepted two presentations")


def test_issuer_rejects_malformed_attr():
    """Issuance no longer carries a proof over attr, so receive_issuance_request() must itself
    reject an attribute encoding of the wrong length instead of silently reading past it."""
    isk, ivk, _ = falcon1024_keygen()
    issuer = issuer_t(ivk, isk)
    attr_len = NUM_ATTR * (FALCON_DEG // 8)
    bvk = rmldsa_keygen()[1]

    for name, bad_attr in [
        ("short attr", b"\x00" * (attr_len - 1)),
        ("long attr", b"\x00" * (attr_len + 1)),
    ]:
        try:
            issuer.receive_issuance_request((bad_attr, bvk))
        except InvalidRequest:
            print(f"  [OK] {name} rejected")
        else:
            sys.exit(f"  [FAIL] {name} accepted")


def test_encode_decomposes_tD(attr):
    """Encode: G*tD_dec gives back t_D, in its centered representation."""
    user, _, (_, bvk) = setup_issuance(attr)
    _, tD_dec = encode(attr, bvk)
    G = make_recomp_gadget()
    l_tD_dec = tD_dec.lift(RMLDSA_SUBRING)
    got = centered_coeffs(polyvec_t(RMLDSA_SUBRING, len(G), [g * l_tD_dec for g in G])
                          .from_isoring(RMLDSA_RING), RMLDSA_MOD)
    want = centered_coeffs(rmldsa_t_to_polyvec(bvk[1]), RMLDSA_MOD)
    if got != want:
        sys.exit("  [FAIL] G*tD_dec does not give back the centered t_D")
    if tD_dec.dim != TD_DIM:
        sys.exit(f"  [FAIL] tD_dec has {tD_dec.dim} polynomials instead of {TD_DIM}")
    digits = centered_coeffs(tD_dec, FALCON_MOD)
    for p in range(TD_DIM):
        poly = digits[p*FALCON_DEG:(p+1)*FALCON_DEG]
        lo, hi = ((-TD_TOP_BOUND, TD_TOP_BOUND) if p % TD_PARTS == TD_PARTS - 1
                  else (-TD_BASE//2, TD_BASE//2 - 1))
        if any(not lo <= x <= hi for x in poly):
            sys.exit(f"  [FAIL] polynomial {p} of tD_dec has a digit outside [{lo}, {hi}]")
    if sum(x*x for x in digits) > TD_NORMSQ:
        sys.exit("  [FAIL] ||tD_dec||^2 exceeds TD_NORMSQ")
    print("  [OK] Encode: tD_dec has balanced digits within the norm bound and G*tD_dec gives back t_D")


def test_decompose_balanced():
    """decompose_balanced recomposes x, with digits in range and within TD_NORMSQ."""
    half = (RMLDSA_MOD - 1) // 2
    per_coeff_max = TD_NORMSQ // (RMLDSA_K * RMLDSA_DEG)
    worst = (TD_TOP_BOUND * TD_BASE**(TD_PARTS - 1)
             - (TD_BASE//2) * sum(TD_BASE**j for j in range(TD_PARTS - 1)))
    xs = ([0, 1, -1, half, -half, half - 1, -half + 1, worst, -worst, TD_BASE//2, -TD_BASE//2]
          + [secrets.randbelow(2*half + 1) - half for _ in range(20000)])
    for x in xs:
        d = decompose_balanced(x)
        if len(d) != TD_PARTS or sum(dj * TD_BASE**j for j, dj in enumerate(d)) != x:
            sys.exit(f"  [FAIL] decomposition of {x} does not recompose: {d}")
        if (any(not -TD_BASE//2 <= dj < TD_BASE//2 for dj in d[:-1])
                or not -TD_TOP_BOUND <= d[-1] <= TD_TOP_BOUND):
            sys.exit(f"  [FAIL] decomposition of {x} has a digit out of range: {d}")
        if sum(dj * dj for dj in d) > per_coeff_max:
            sys.exit(f"  [FAIL] decomposition of {x} exceeds the per-coefficient norm: {d}")
    if sum(dj * dj for dj in decompose_balanced(worst)) != per_coeff_max:
        sys.exit("  [FAIL] the worst case of TD_NORMSQ is not attained")
    print("  [OK] balanced decomposition: recomposes, digits in range, worst case attained")


def test_rand_vk_matches_rerandomization(attr):
    """RandVK: 2^d t'_1 + t'_0 == t_D + A s'_1 + s'_2, the equation proven by pi_P."""
    _, bvk = rmldsa_keygen()
    rho = secrets.token_bytes(64)
    vk, aux = rmldsa_rand_vk(bvk, rho)
    s1, s2 = rmldsa_secret_expand(rho)
    As1 = polyvec_t(RMLDSA_RING, RMLDSA_K, [A_RMLDSA[i] * s1 for i in range(RMLDSA_K)])
    rhs = rmldsa_t_to_polyvec(bvk[1]) + As1 + s2
    if encode_polyvec(recompose_tD_prime(vk, aux), RMLDSA_MOD) != encode_polyvec(rhs, RMLDSA_MOD):
        sys.exit("  [FAIL] 2^d t'_1 + t'_0 != t_D + A s'_1 + s'_2")
    print("  [OK] RandVK: 2^d t'_1 + t'_0 == t_D + A s'_1 + s'_2")


def test_issuer_rejects_malformed_bvk(attr):
    _, issuer, (_, bvk) = setup_issuance(attr)
    rho_A, t_D = bvk
    big_q = struct.pack("<i", RMLDSA_MOD)
    for name, bad in [
        ("bvk with another seed", (bytes(32), t_D)),
        ("t_D of the wrong length", (rho_A, t_D[:-4])),
        ("non-canonical t_D", (rho_A, big_q + t_D[4:])),
    ]:
        try:
            issuer.receive_issuance_request((attr, bad))
        except InvalidRequest:
            print(f"  [OK] {name} rejected")
        else:
            sys.exit(f"  [FAIL] {name} accepted")


def issue(user, issuer, attr):
    """Runs the issuance of attr for user with issuer, and returns the credential (unchecked)."""
    xi_I, rho_I = issuer.receive_issuance_request(user.create_issuance_request(attr))
    return issuer.issue_credential(user.create_issuance_attestation(xi_I, rho_I))


def encode_credential(u1, u2, tau):
    """Encodes (u1, u2, tau) as issue_credential does."""
    tau_bytes = b"".join(int("".join(str(x) for x in tau.get_elem(i).to_list(in64bits=True)), 2)
                         .to_bytes(FALCON_DEG // 8, "big") for i in range(FALCON_RANK))
    coder = coder_t()
    coder.enc_begin(4000)
    coder.enc_bytes(tau_bytes)
    coder.enc_grandom(FALCON_SIGMA, u1)
    coder.enc_grandom(FALCON_SIGMA, u2)
    return coder.enc_end()


def set_coeff0(v, value):
    """A copy of v with its first coefficient set to value."""
    coeffs = [x for i in range(v.dim) for x in v.get_elem(i).to_list(in64bits=True)]
    coeffs[0] = value
    return polyvec_t(v.ring, v.dim, coeffs)


def flip_bit(tau):
    """tau with its first coefficient flipped (stays binary)."""
    return set_coeff0(tau, 1 - tau.get_elem(0).to_list(in64bits=True)[0])

def test_user_checks_credential(attr):
    """VfCred: the user only accepts a credential valid for its own request (attr, bvk): binary
    tau, ||(u1, u2)|| within the bound, and u1 + B u2 = A_m m + A_D tD_dec + A_tau tau."""
    isk, ivk, _ = falcon1024_keygen()
    issuer = issuer_t(ivk, isk)
    user = user_t(ivk, device_t(*rmldsa_keygen()))
    cred = issue(user, issuer, attr)
    u1, u2, tau = decode_credential(cred)
    if encode_credential(u1, u2, tau) != cred:
        sys.exit("  [FAIL] re-encoding of the credential differs from the issuer's encoding")

    # valid credentials of the same issuer, but for another request
    other_user = user_t(ivk, device_t(*rmldsa_keygen()))
    cred_other_bvk = issue(other_user, issuer, attr)
    cred_other_attr = issue(user, issuer, get_random_bytes(len(attr)))
    user.create_issuance_request(attr)  # back to the request of cred

    for name, bad in [
        ("malformed encoding", cred[:-1]),
        ("perturbed u2 (equation fails)", encode_credential(u1, perturb(u2, FALCON_RING, FALCON_RANK), tau)),
        ("flipped bit of tau (equation fails)", encode_credential(u1, u2, flip_bit(tau))),
        ("credential for another device key", cred_other_bvk),
        ("credential for other attributes", cred_other_attr),
    ]:
        try:
            user.receive_credential(bad)
        except InvalidCredential as e:
            print(f"  [OK] {name} rejected ({e})")
        else:
            sys.exit(f"  [FAIL] {name} accepted")

    # the norm and binary checks on their own, each with the equation satisfied:
    # (u1, u2) = (target, 0) is a long solution, and tau with a coefficient 2 is non-binary
    m, tD_dec = encode(attr, user.bvk)
    target = lambda tau: AM * m + AD * tD_dec + ATAU * tau
    zero = polyvec_t(FALCON_RING, FALCON_RANK)
    tau_2 = set_coeff0(tau, 2)
    # the honest (u1, u2) with u1 in [0, q) and u2 in (-q, 0]: the same credential, so the norm
    # check must not depend on the representation (redc centers any |coefficient| < q)
    q = FALCON_MOD
    as_rep = lambda v, f: polyvec_t(FALCON_RING, v.dim,
                                    [f(x % q) for i in range(v.dim) for x in v.get_elem(i).to_list(in64bits=True)])
    try:
        verify_credential(user.B2, attr, user.bvk,
                          (as_rep(u1, lambda x: x), as_rep(u2, lambda x: x - q if x else 0), tau))
    except InvalidCredential as e:
        sys.exit(f"  [FAIL] honest credential in another representation rejected: {e}")
    print("  [OK] norm check independent of the representation of (u1, u2)")
    u1, u2, tau = decode_credential(cred)

    for name, bad, by in [
        ("(u1, u2) = (target, 0)", (target(tau), zero, tau), "norm"),
        ("non-binary tau", (target(tau_2), zero, tau_2), "binary"),
    ]:
        try:
            verify_credential(user.B2, attr, user.bvk, bad)
        except InvalidCredential as e:
            if by not in str(e):
                sys.exit(f"  [FAIL] {name} rejected, but not by the {by} check: {e}")
            print(f"  [OK] {name} rejected by the {by} check")
        else:
            sys.exit(f"  [FAIL] {name} accepted")

    try:
        user.precompute_presentation()
    except MissingCredential:
        print("  [OK] no precomputation without an accepted credential")
    else:
        sys.exit("  [FAIL] precomputation ran without an accepted credential")

    user.receive_credential(cred)
    print("  [OK] honest credential accepted")


def test_issuer_rejects_bad_attestation(attr):
    """The credential is only issued on an SE signature on ctx_I, over the issuer's nonce xi_I,
    under bvk rerandomized with the issuer's rho_I, for the issuer the user believes to talk to."""
    other_ivk = falcon1024_keygen()[1]
    for name, ivk, answer in [
        ("signature over another nonce", None,
            lambda user, xi_I, rho_I: user.create_issuance_attestation(get_random_bytes(32), rho_I)),
        ("signature under another rho", None,
            lambda user, xi_I, rho_I: user.create_issuance_attestation(xi_I, get_random_bytes(64))),
        ("signature for another issuer (relay)", other_ivk,
            lambda user, xi_I, rho_I: user.create_issuance_attestation(xi_I, rho_I)),
    ]:
        user, issuer, request = setup_issuance(attr, ivk)
        xi_I, rho_I = issuer.receive_issuance_request(request)
        try:
            issuer.issue_credential(answer(user, xi_I, rho_I))
        except InvalidRequest:
            print(f"  [OK] {name} rejected")
        else:
            sys.exit(f"  [FAIL] {name} accepted: credential issued without a valid attestation")


def test_issuance_session_is_single_use(attr):
    user, issuer, request = setup_issuance(attr)
    try:
        issuer.issue_credential(bytes(RMLDSA_SIG_BYTES))
    except MissingIssuanceRequest:
        print("  [OK] credential refused before an issuance request is received")
    else:
        sys.exit("  [FAIL] issue_credential ran with no open issuance session")

    xi_I, rho_I = issuer.receive_issuance_request(request)
    try:
        issuer.issue_credential(bytes(RMLDSA_SIG_BYTES))
    except InvalidRequest:
        pass
    else:
        sys.exit("  [FAIL] all-zero attestation signature accepted")
    try:
        issuer.issue_credential(user.create_issuance_attestation(xi_I, rho_I))
    except MissingIssuanceRequest:
        print("  [OK] session consumed by a failed attestation, no retry")
    else:
        sys.exit("  [FAIL] attestation retried on the same issuance session")

    xi_I, rho_I = issuer.receive_issuance_request(request)
    sig = user.create_issuance_attestation(xi_I, rho_I)
    issuer.issue_credential(sig)
    try:
        issuer.issue_credential(sig)
    except MissingIssuanceRequest:
        print("  [OK] second credential from one issuance session refused")
    else:
        sys.exit("  [FAIL] two credentials issued from one issuance session")


def test_presentation_must_be_for_the_issued_challenge(attr, ivk, user, cred,
                                                       attr_pub_idx, attr_priv_idx):
    """Freshness: a presentation for anything other than the challenge the verifier issued
    must be rejected. The online proof is bound to the challenge through its context, so
    it is already the online proof that fails."""
    verifier = verifier_t(ivk, VERIFIER_ID)
    verifier.sample_challenge()
    user.precompute_presentation()

    presentation = user.create_presentation(attr_pub_idx, get_random_bytes(32), VERIFIER_ID)
    attr_pub = zero_out_bytes(attr, attr_priv_idx, FALCON_RING.deg//8)
    expect_rejected_by(verifier, attr_pub, attr_pub_idx, presentation,
                       "presentation for a stale challenge", "online proof")


def expect_rejected_by(verifier, attr_pub, attr_pub_idx, presentation, name, by):
    """The presentation must be rejected, by the check whose error message names `by`."""
    try:
        verifier.verify_presentation(attr_pub, attr_pub_idx, presentation)
    except InvalidPresentation as e:
        if by not in str(e):
            sys.exit(f"  [FAIL] {name} rejected, but not by the {by} check: {e}")
        print(f"  [OK] {name} rejected by the {by} check")
    else:
        sys.exit(f"  [FAIL] {name} accepted")


def present_once(attr, ivk, user, cred, attr_pub_idx, user_verifier_id=VERIFIER_ID):
    """One presentation to a verifier holding VERIFIER_ID, with the user believing to talk
    to user_verifier_id. Returns the open verifier and the presentation."""
    verifier = verifier_t(ivk, VERIFIER_ID)
    xi = verifier.sample_challenge()
    user.precompute_presentation()
    return verifier, user.create_presentation(attr_pub_idx, xi, user_verifier_id)


def test_presentation_binds_verifier(attr, ivk, user, cred, attr_pub_idx, attr_priv_idx):
    """Relay: a presentation the user made for another verifier must be rejected, already
    by its online proof."""
    verifier, presentation = present_once(attr, ivk, user, cred, attr_pub_idx, b"other.example")
    attr_pub = zero_out_bytes(attr, attr_priv_idx, FALCON_RING.deg//8)
    expect_rejected_by(verifier, attr_pub, attr_pub_idx, presentation,
                       "presentation made for another verifier", "online proof")


def test_verifier_rejects_malformed_proof_and_signature(attr, ivk, user, cred, attr_pub_idx, attr_priv_idx):
    """The verifier rejects a pi_o that is not bytes and a sigma of the wrong type or length,
    before they reach C code."""
    attr_pub = zero_out_bytes(attr, attr_priv_idx, FALCON_RING.deg//8)
    for name, tamper, by in [
        ("pi_o not bytes", lambda pi_o, sigma: (None, sigma), "online proof is malformed"),
        ("truncated sigma", lambda pi_o, sigma: (pi_o, sigma[:-1]), "signature"),
        ("empty sigma", lambda pi_o, sigma: (pi_o, b""), "signature"),
        ("sigma with an extra byte", lambda pi_o, sigma: (pi_o, sigma + bytes(1)), "signature"),
        ("sigma not bytes", lambda pi_o, sigma: (pi_o, None), "signature"),
    ]:
        verifier, (vk, aux, (c_P, pi_P, pi_o), sigma) = present_once(attr, ivk, user, cred, attr_pub_idx)
        pi_o, sigma = tamper(pi_o, sigma)
        expect_rejected_by(verifier, attr_pub, attr_pub_idx, (vk, aux, (c_P, pi_P, pi_o), sigma), name, by)


def test_verifier_rejects_malformed_disclosure(attr, ivk, user, cred, attr_pub_idx, attr_priv_idx):
    attr_pub = zero_out_bytes(attr, attr_priv_idx, FALCON_RING.deg//8)
    for name, bad_idx in [
        ("duplicate index", attr_pub_idx + attr_pub_idx[:1]),
        ("out-of-range index", attr_pub_idx + [NUM_ATTR]),
    ]:
        verifier, presentation = present_once(attr, ivk, user, cred, attr_pub_idx)
        try:
            verifier.verify_presentation(attr_pub, bad_idx, presentation)
        except InvalidPresentation:
            print(f"  [OK] {name} in the disclosure rejected")
        else:
            sys.exit(f"  [FAIL] {name} in the disclosure accepted")


def test_precomputation_keeps_its_attributes(attr, ivk, user, cred, attr_pub_idx, attr_priv_idx):
    """A new issuance request between precomputation and presentation must not change the
    attributes presented from the earlier precomputation."""
    verifier = verifier_t(ivk, VERIFIER_ID)
    xi = verifier.sample_challenge()
    user.precompute_presentation()
    user.create_issuance_request(get_random_bytes(len(attr)))
    presentation = user.create_presentation(attr_pub_idx, xi, VERIFIER_ID)
    user.create_issuance_request(attr)  # restore the user's state for the other tests
    attr_pub = zero_out_bytes(attr, attr_priv_idx, FALCON_RING.deg//8)
    try:
        verifier.verify_presentation(attr_pub, attr_pub_idx, presentation)
    except InvalidPresentation:
        sys.exit("  [FAIL] a later issuance request changed the attributes of a precomputation")
    print("  [OK] precomputation presents the attributes it was made for")


def random_precomputation():
    """A random (c_P, t'_D) pair, for the tests of the session hashes."""
    c_P = polyvec_t(FALCON_RING, FALCON_RANK, [secrets.randbelow(FALCON_MOD) for _ in range(FALCON_RANK*FALCON_DEG)])
    tD_prime = polyvec_t(RMLDSA_RING, 6, [secrets.randbelow(RMLDSA_MOD) for _ in range(6*RMLDSA_DEG)])
    return c_P, tD_prime


def shifted(v, ring, mod):
    """The same polyvec_t in another representation: every coefficient increased by mod."""
    return polyvec_t(ring, v.dim,
        [x % mod + mod for i in range(v.dim) for x in v.get_elem(i).to_list(in64bits=True)])


def session_args(attr, attr_pub_idx):
    c_P, tD_prime = random_precomputation()
    return dict(ivk_hash=get_random_bytes(32), vid=VERIFIER_ID, c_P=c_P, tD_prime=tD_prime,
                attr=attr, attr_pub_idx=attr_pub_idx, xi=get_random_bytes(32))


def session_changes(a):
    """Every part of the session that the online-proof context must bind (the SE message
    binds all but ipk and (c_P, t'_D))."""
    blk = FALCON_DEG // 8
    priv = next(i for i in range(NUM_ATTR) if i not in a["attr_pub_idx"])
    pub = a["attr_pub_idx"][0]
    return [
        ("the issuer", dict(ivk_hash=get_random_bytes(32))),
        ("the verifier", dict(vid=b"other.example")),
        ("c_P", dict(c_P=perturb(a["c_P"], FALCON_RING, FALCON_RANK))),
        ("t'_D", dict(tD_prime=perturb(a["tD_prime"], RMLDSA_RING, 6))),
        ("a disclosed attribute", dict(attr=a["attr"][:pub*blk] + bytes(blk) + a["attr"][(pub+1)*blk:])),
        ("the disclosure set", dict(attr_pub_idx=a["attr_pub_idx"] + [priv])),
        ("the nonce", dict(xi=get_random_bytes(32))),
    ], [
        ("an undisclosed attribute",
            dict(attr=a["attr"][:priv*blk] + get_random_bytes(blk) + a["attr"][(priv+1)*blk:])),
        ("the order of the disclosed indices", dict(attr_pub_idx=a["attr_pub_idx"][::-1])),
        ("the representation of c_P, t'_D", dict(c_P=shifted(a["c_P"], FALCON_RING, FALCON_MOD),
                                                 tD_prime=shifted(a["tD_prime"], RMLDSA_RING, RMLDSA_MOD))),
    ]


def se_msg_of(a):
    return presentation_ctx(a["xi"], a["vid"], a["attr"], a["attr_pub_idx"])


def online_ctx_of(a):
    ctx = presentation_ctx(a["xi"], a["vid"], a["attr"], a["attr_pub_idx"])
    return online_proof_ctx(a["ivk_hash"], hash_precomputation(a["c_P"], a["tD_prime"]), ctx)


def check_binds(what, of, attr, attr_pub_idx):
    args = session_args(attr, attr_pub_idx)
    ref = of(args)
    if not ref.startswith(PRESENTATION_DST if of is se_msg_of else ONLINE_PROOF_DST):
        sys.exit(f"  [FAIL] {what} does not start with its domain separator")
    bound, unbound = session_changes(args)
    if of is se_msg_of:
        # the SE signs ctx only: ipk and (c_P, t'_D) are bound by the proofs
        moved = [x for x in bound if x[0] in ("the issuer", "c_P", "t'_D")]
        bound = [x for x in bound if x not in moved]
        unbound = moved + unbound
    for name, change in bound:
        if of({**args, **change}) == ref:
            sys.exit(f"  [FAIL] {what} does not bind {name}")
        print(f"  [OK] {what} binds {name}")
    for name, change in unbound:
        if of({**args, **change}) != ref:
            sys.exit(f"  [FAIL] {what} depends on {name}")
        print(f"  [OK] {what} independent of {name}")


def test_presentation_msg_binds_session(attr, attr_pub_idx):
    """The SE message is ctx = (dst_P, xi, vid, attr_D). It takes no pi_o, so the SE can sign
    in parallel to the online proof."""
    check_binds("SE message", se_msg_of, attr, attr_pub_idx)


def test_online_proof_ctx_binds_session(attr, attr_pub_idx):
    """The online proof's Fiat-Shamir context binds ipk, (c_P, t'_D) and ctx."""
    check_binds("online proof context", online_ctx_of, attr, attr_pub_idx)


def test_online_proof_does_not_transfer(attr, attr_pub_idx):
    """A real online proof made for one session verifies only under that session's context
    (the statement is built directly)."""
    m = polyvec_t(FALCON_RING, NUM_ATTR, attr)
    phi = sample_phi()
    c_P = AM * m + APHI * phi
    u = polyvec_t(FALCON_RING, FALCON_RANK, [AM.get_col_list(attr_pub_idx) * m.get_pol_list(attr_pub_idx)]) - c_P
    ncols = 2*FALCON_RANK + NUM_ATTR
    A = polymat_t(FALCON_RING, FALCON_RANK, ncols, [APHI, AM.zero_out_cols(attr_pub_idx)])
    w = polyvec_t(FALCON_RING, ncols, [phi, m.zero_out_pols(attr_pub_idx)])

    ivk_hash, xi = get_random_bytes(32), get_random_bytes(32)
    precomp_hash = hash_precomputation(c_P, random_precomputation()[1])
    def ctx_for(xi, vid):
        return online_proof_ctx(ivk_hash, precomp_hash, presentation_ctx(xi, vid, attr, attr_pub_idx))
    ctx = ctx_for(xi, VERIFIER_ID)

    prover = lin_prover_state_t(ONLINE_PP, ONLINE_PARAMS)
    prover.set_statement(A, u)
    prover.set_witness(w)
    proof = prover.prove(ctx=ctx)

    def verifies(ctx):
        verifier = lin_verifier_state_t(ONLINE_PP, ONLINE_PARAMS)
        verifier.set_statement(A, u)
        try:
            verifier.verify(proof) if ctx is None else verifier.verify(proof, ctx=ctx)
            return True
        except VerificationError:
            return False

    if not verifies(ctx):
        sys.exit("  [FAIL] online proof rejected under its own session")
    print("  [OK] online proof verifies under its own session")
    for name, other in [
        ("another nonce", ctx_for(get_random_bytes(32), VERIFIER_ID)),
        ("another verifier", ctx_for(xi, b"other.example")),
        ("no session", None),
    ]:
        if verifies(other):
            sys.exit(f"  [FAIL] online proof accepted under {name}")
        print(f"  [OK] online proof rejected under {name}")


if __name__ == "__main__":
    attr_pub_idx = [0, 4, 5]
    attr_priv_idx = list(set(range(NUM_ATTR)) - set(attr_pub_idx))

    attr, ivk, user, cred = setup()

    print("\ndevice binding (pi_P ties t'_D = 2^d t'_1 + t'_0 to the key committed in c_P)")
    test_precomp_binds_vk_aux_to_c_P(attr, ivk, user, cred, attr_pub_idx, attr_priv_idx)

    print("\nsingle-use precomputation")
    test_precomputation_is_single_use(attr, ivk, user, cred, attr_pub_idx)
    test_precomputation_keeps_its_attributes(attr, ivk, user, cred, attr_pub_idx, attr_priv_idx)

    print("\nsession ordering")
    test_presentation_requires_open_challenge(attr, ivk, user, cred, attr_pub_idx, attr_priv_idx)

    print("\nmalformed issuance request")
    test_issuer_rejects_malformed_attr()
    test_issuer_rejects_malformed_bvk(attr)

    print("\nissuance attestation")
    test_decompose_balanced()
    test_encode_decomposes_tD(attr)
    test_rand_vk_matches_rerandomization(attr)
    test_issuer_rejects_bad_attestation(attr)
    test_issuance_session_is_single_use(attr)
    test_user_checks_credential(attr)

    print("\nchallenge freshness")
    test_presentation_must_be_for_the_issued_challenge(
        attr, ivk, user, cred, attr_pub_idx, attr_priv_idx)

    print("\nsession binding of the online proof")
    test_online_proof_ctx_binds_session(attr, attr_pub_idx)
    test_online_proof_does_not_transfer(attr, attr_pub_idx)

    print("\nsession binding of the presentation signature")
    test_presentation_msg_binds_session(attr, attr_pub_idx)
    test_presentation_binds_verifier(attr, ivk, user, cred, attr_pub_idx, attr_priv_idx)
    test_verifier_rejects_malformed_disclosure(attr, ivk, user, cred, attr_pub_idx, attr_priv_idx)
    test_verifier_rejects_malformed_proof_and_signature(attr, ivk, user, cred, attr_pub_idx, attr_priv_idx)
    test_user_rejects_malformed_disclosure(attr, ivk, user, cred, attr_pub_idx)

    print("\nall tests passed")
