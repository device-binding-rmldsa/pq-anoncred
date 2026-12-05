"""
    Implementation of BLNS anonymous credentials with device-binding, adapted
    from the BLNS implementation of LaZer (lazer/python/anon_cred/anon_cred.py)
    from the LaZer paper.
"""
from lazer import *     # import lazer modules
from _lazer_cffi import lib as liblazer
import hashlib          # for SHAKE128
import struct
import os
import re
import secrets          # for internal coins
import sys
from rmldsa import *
from Crypto.Random import get_random_bytes

from _anon_cred_params_cffi import ffi as _params_ffi, lib
from anon_cred_config import (FALCON_DEG, FALCON_MOD, FALCON_RANK, FALCON_SIGMA, FALCON_U_NORMSQ,
                              TAU_BYTES, NUM_ATTR, PHI_COEFF_BOUND, PHI_L2_BOUND, MissingOnlineParams,
                              RMLDSA_SPLIT, TD_PARTS, TD_BASE, TD_DIM, TD_TOP_BOUND, TD_NORMSQ,
                              OFFLINE_MOD)

# Falcon ring with deg FALCON_DEG (instead of Falcon-1024's original degree 1024)
FALCON_RING = polyring_t(FALCON_DEG, FALCON_MOD)

# ML-DSA vectors over deg FALCON_DEG (to_isoring), as in pi_P
RMLDSA_SUBRING = polyring_t(FALCON_DEG, RMLDSA_MOD)

# ring of the precomputation proof's statement (CRT of FALCON_MOD and RMLDSA_MOD)
OFFLINE_RING = polyring_t(FALCON_DEG, OFFLINE_MOD)


# x in (-q/2, q/2) as TD_PARTS balanced digits, least significant first
def decompose_balanced(x: int):
    digits = []
    for _ in range(TD_PARTS):
        d = (x + TD_BASE//2) % TD_BASE - TD_BASE//2
        digits.append(d)
        x = (x - d) // TD_BASE
    assert x == 0
    return digits


# the top digit is monotone in x, so the extremes bound it; 3653104 attains TD_NORMSQ
assert all(abs(decompose_balanced(x)[-1]) <= TD_TOP_BOUND
           for x in (-(RMLDSA_MOD - 1)//2, (RMLDSA_MOD - 1)//2))
assert (3653104 <= (RMLDSA_MOD - 1)//2
        and decompose_balanced(3653104) == [-TD_BASE//2]*(TD_PARTS-1) + [TD_TOP_BOUND])
assert TD_NORMSQ == RMLDSA_K * RMLDSA_DEG * ((TD_PARTS-1)*(TD_BASE//2)**2 + TD_TOP_BOUND**2)

# public randomness
shake128 = hashlib.shake_128(bytes.fromhex("00"))
CREDPP = shake128.digest(32)
shake128 = hashlib.shake_128(bytes.fromhex("02"))
ONLINE_PP = shake128.digest(32)
shake128 = hashlib.shake_128(bytes.fromhex("03"))
OFFLINE_PP = shake128.digest(32)

# expand credential public parameters from seeds
AM=polymat_t.urandom_static(FALCON_RING,FALCON_RANK,NUM_ATTR,FALCON_MOD,CREDPP,2)
ATAU=polymat_t.urandom_static(FALCON_RING,FALCON_RANK,FALCON_RANK,FALCON_MOD,CREDPP,3)
AD=polymat_t.urandom_static(FALCON_RING,FALCON_RANK,TD_DIM,FALCON_MOD,CREDPP,4)
APHI=polymat_t.urandom_static(FALCON_RING,FALCON_RANK,2*FALCON_RANK,FALCON_MOD,CREDPP,5)
B1 = polymat_t.identity(FALCON_RING,FALCON_RANK)

A_RMLDSA = rmldsa_get_matrix()

def _rmldsa_matrix_sub():
    A = polymat_t(RMLDSA_RING, RMLDSA_K, RMLDSA_L)
    for i in range(RMLDSA_K):
        A.set_row(i, A_RMLDSA[i])
    return lin_to_isoring(RMLDSA_SUBRING, RMLDSA_RING, A, polyvec_t(RMLDSA_RING, RMLDSA_L))[0]

# A over RMLDSA_SUBRING: A_RMLDSA_SUB * s.to_isoring() == (A*s).to_isoring()
A_RMLDSA_SUB = _rmldsa_matrix_sub()

class InvalidRequest(Exception):
    pass


class InvalidCredential(Exception):
    pass


class InvalidPresentation(Exception):
    pass


class MissingCredential(Exception):
    pass


class MissingPrecomputation(Exception):
    pass


class MissingChallenge(Exception):
    pass


class MissingIssuanceRequest(Exception):
    pass


def available_num_attr():
    """ The numbers of attributes whose online-proof params are in anon_cred_params.h. """
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "anon_cred_params.h")) as f:
            return sorted(int(n) for n in re.findall(r"\slin_params_t online_param_(\d+)\s", f.read()))
    except OSError:
        return []

# the params of the online proof, generated for NUM_ATTR attributes (see the Makefile)
ONLINE_PARAMS = lib.get_params(f"online_param_{NUM_ATTR}")
if ONLINE_PARAMS == _params_ffi.NULL:
    raise MissingOnlineParams(
        f"no online-proof params for NUM_ATTR={NUM_ATTR} (available: {available_num_attr()}); "
        f"generate them with `make NUM_ATTR_SET={NUM_ATTR}`")

# the params of the precomputation proof (independent of NUM_ATTR)
OFFLINE_PARAMS = lib.get_params("offline_param")
if OFFLINE_PARAMS == _params_ffi.NULL:
    raise ImportError("no precomputation-proof params (offline_param); generate them with `make`")


def _shake256(data: bytes):
    return hashlib.shake_256(data).digest(32)

def encode_falcon_pk(vk: falcon1024_pkenc):
    return bytes(vk.ptr[0:len(vk.ptr)])

# canonical encoding of a polyvec_t: coefficients reduced to [0, mod) at a fixed width, so
# that the encoding does not depend on how far lazer has (lazily) reduced them
def encode_polyvec(v, mod: int):
    width = (mod.bit_length() + 7) // 8
    return b"".join((x % mod).to_bytes(width, "little")
                    for i in range(v.dim) for x in v.get_elem(i).to_list(in64bits=True))

# the centered representatives in (-mod/2, mod/2) of the coefficients of a polyvec_t
def centered_coeffs(v, mod: int):
    return [(x + mod//2) % mod - mod//2 for i in range(v.dim) for x in v.get_elem(i).to_list(in64bits=True)]


# --- Encode ------------------------------------------------------------------------------

# encoding of bvk = (rho_A, t_D) as bytes, for hashing
def encode_bvk(bvk):
    rho_A, t_D = bvk
    return rho_A + t_D

# Encode(attr, bvk) = (m, tD_dec): m are the attributes as binary polynomials, and tD_dec is
# the balanced decomposition of the centered t_D over RMLDSA_SUBRING, with G*tD_dec = t_D.
# Polynomial i*TD_PARTS + j holds the j-th digits of polynomial i of t_D.
def encode(attr: bytes, bvk):
    m = polyvec_t(FALCON_RING, NUM_ATTR, attr)
    t_D = centered_coeffs(rmldsa_t_to_polyvec(bvk[1]).to_isoring(RMLDSA_SUBRING), RMLDSA_MOD)
    tD_digits = []
    for i in range(RMLDSA_K * RMLDSA_SPLIT):
        digits = [decompose_balanced(x) for x in t_D[i*FALCON_DEG:(i+1)*FALCON_DEG]]
        for j in range(TD_PARTS):
            tD_digits.extend(d[j] for d in digits)
    tD_dec = polyvec_t(FALCON_RING, TD_DIM, tD_digits)
    return m, tD_dec

# whether bvk is a well-formed base key with the global seed rho_A, and coefficients of
# t_D in [0, q), so that its byte encoding is canonical
def is_valid_bvk(bvk):
    if not (isinstance(bvk, tuple) and len(bvk) == 2):
        return False
    rho_A, t_D = bvk
    if rho_A != RMLDSA_RHO_A or not isinstance(t_D, bytes) or len(t_D) != RMLDSA_T_BYTES:
        return False
    return all(0 <= x < RMLDSA_MOD for (x,) in struct.iter_unpack("<i", t_D))


# --- Credential ----------------------------------------------------------------------------

# parse cred = (u1, u2, tau) from its encoding (tau first, as written by issue_credential)
def decode_credential(cred: bytes):
    tau, u1, u2 = bytes(TAU_BYTES), polyvec_t(FALCON_RING,FALCON_RANK), polyvec_t(FALCON_RING,FALCON_RANK)
    try:
        coder = coder_t()
        coder.dec_begin(cred)
        coder.dec_bytes(tau)
        coder.dec_grandom(FALCON_SIGMA, u1)
        coder.dec_grandom(FALCON_SIGMA, u2)
        coder.dec_end()
    except DecodingError:
        raise InvalidCredential("Credential invalid: malformed encoding.")
    return u1, u2, polyvec_t(FALCON_RING, FALCON_RANK, tau)

# VfCred = IssSig.Vfy(ipk, (attr, bvk), cred): (m, tD_dec) = Encode(attr, bvk), and accept iff
# tau is binary, ||(u1, u2)||_2 is at most the Falcon-1024 bound, and
# u1 + B u2 = A_m m + A_D tD_dec + A_tau tau, with B the issuer key in rotation-matrix form
# (B2 in the code, as in c_P and pi_P).
def verify_credential(B2, attr: bytes, bvk, cred):
    u1, u2, tau = cred
    m, tD_dec = encode(attr, bvk)
    if not tau.is_binary():
        raise InvalidCredential("Credential invalid: tau is not binary.")
    u1.redc(); u2.redc()
    if u1.l2sqr() + u2.l2sqr() > FALCON_U_NORMSQ:
        raise InvalidCredential("Credential invalid: (u1, u2) exceeds the norm bound.")
    lhs = u1 + B2 * u2
    rhs = AM * m + AD * tD_dec + ATAU * tau
    if encode_polyvec(lhs, FALCON_MOD) != encode_polyvec(rhs, FALCON_MOD):
        raise InvalidCredential("Credential invalid: the credential equation does not hold.")


# --- (vk, aux) and t'_D ------------------------------------------------------------------

# t'_D = 2^d t'_1 + t'_0, recomposed from vk = (rho_A, t'_1) and aux = t'_0
def recompose_tD_prime(vk: bytes, aux):
    _, t1 = rmldsa_unpack_vk(vk)
    return t1 * (1 << RMLDSA_D) + aux

# the checks of the verifier on (vk, aux) before recomposing t'_D: rho_A is the global seed,
# every coefficient of t'_0 lies in (-2^(d-1), 2^(d-1)], and 2^d t'_1 + t'_0 in [0, q) over the
# integers, so that (t'_1, t'_0) = Power2Round(t'_D)
def check_vk_aux(vk, aux):
    if not isinstance(vk, bytes) or len(vk) != RMLDSA_VK_BYTES:
        raise InvalidPresentation("Presentation invalid: malformed verification key.")
    rho_A, t1 = rmldsa_unpack_vk(vk)
    if rho_A != RMLDSA_RHO_A:
        raise InvalidPresentation("Presentation invalid: the seed of vk is not the global seed.")
    if (not isinstance(aux, polyvec_t) or aux.dim != RMLDSA_K
            or (aux.ring.deg, aux.ring.mod) != (RMLDSA_DEG, RMLDSA_MOD)):
        raise InvalidPresentation("Presentation invalid: malformed aux.")
    half = 1 << (RMLDSA_D - 1)
    t0_coeffs = centered_coeffs(aux, RMLDSA_MOD)
    if any(not -half < x <= half for x in t0_coeffs):
        raise InvalidPresentation("Presentation invalid: aux = t'_0 is out of range.")
    if any(not 0 <= (x1 << RMLDSA_D) + x0 < RMLDSA_MOD
           for x1, x0 in zip(centered_coeffs(t1, RMLDSA_MOD), t0_coeffs)):
        raise InvalidPresentation("Presentation invalid: (vk, aux) is not canonical.")

# reject a malformed c_P before it reaches lazer's C code, which does not check dimensions
def check_c_P(c_P):
    if (not isinstance(c_P, polyvec_t) or c_P.dim != FALCON_RANK
            or (c_P.ring.deg, c_P.ring.mod) != (FALCON_DEG, FALCON_MOD)):
        raise InvalidPresentation("Presentation invalid: malformed c_P.")


# --- Contexts ----------------------------------------------------------------------------

# domain separators: dst_P for presentations, dst_I for the issuance registration, and one
# for the Fiat-Shamir context of the online proof
PRESENTATION_DST = b"device-binding/presentation/v1"
ISSUANCE_DST = b"device-binding/issuance-attestation/v1"
ONLINE_PROOF_DST = b"device-binding/online-proof/v1"

# the disclosed attribute indices must be checked before they reach lazer's C code, which
# reads and writes out of bounds on an index outside [0, NUM_ATTR)
def check_disclosure_idx(attr_pub_idx: list[int]):
    if (any(not isinstance(i, int) or not 0 <= i < NUM_ATTR for i in attr_pub_idx)
            or len(set(attr_pub_idx)) != len(attr_pub_idx)):
        raise ValueError("disclosed attribute indices must be distinct and in range")

# canonical encoding of the disclosure attr_D: a bitmap of the disclosed attributes followed
# by their values in index order. Only the disclosed blocks of attr are read, so the user
# (full attr) and the verifier (attr_pub, private blocks arbitrary) produce the same bytes.
def encode_disclosure(attr: bytes, attr_pub_idx: list[int]):
    check_disclosure_idx(attr_pub_idx)
    blk = FALCON_DEG // 8
    bitmap = sum(1 << i for i in attr_pub_idx).to_bytes((NUM_ATTR + 7) // 8, "little")
    return bitmap + b"".join(attr[i*blk:(i+1)*blk] for i in sorted(attr_pub_idx))

# ctx_I = (dst_I, H(ipk), H(attr, bvk), xi_I): what the SE signs in the registration
def issuance_ctx(ivk_hash: bytes, attr: bytes, bvk, xi_I: bytes):
    return ISSUANCE_DST + ivk_hash + _shake256(attr + encode_bvk(bvk)) + xi_I

# ctx = (dst_P, xi, vid, attr_D): the presentation context
def presentation_ctx(xi: bytes, vid: bytes, attr: bytes, attr_pub_idx: list[int]):
    return PRESENTATION_DST + xi + _shake256(vid) + _shake256(encode_disclosure(attr, attr_pub_idx))

# H(c_P, t'_D): the user computes it offline, the verifier when it receives the presentation
def hash_precomputation(c_P, tD_prime):
    return _shake256(encode_polyvec(c_P, FALCON_MOD) + encode_polyvec(tD_prime, RMLDSA_MOD))

# the Fiat-Shamir context of the online proof pi_o: ipk, t'_D, c_P and ctx
def online_proof_ctx(ivk_hash: bytes, precomp_hash: bytes, ctx: bytes):
    return ONLINE_PROOF_DST + ivk_hash + precomp_hash + ctx


# the gadget rows G_i with G*tD_dec = t_D (over RMLDSA_SUBRING): weight TD_BASE^j on
# polynomial i*TD_PARTS + j
def make_recomp_gadget():
    res = []
    for i in range(RMLDSA_K * RMLDSA_SPLIT):
        row = polyvec_t(RMLDSA_SUBRING, TD_DIM)
        coefs = ffi.new("int64_t []", TD_DIM * FALCON_DEG)
        for j in range(TD_PARTS):
            coefs[(i*TD_PARTS + j) * FALCON_DEG] = TD_BASE**j
        liblazer.polyvec_set_coeffvec_i64(row.ptr, coefs)
        res.append(row)
    return res


def sample_phi():
    """ phi with coefficients uniform in [-PHI_COEFF_BOUND, PHI_COEFF_BOUND], conditioned on
        ||phi||_2 <= PHI_L2_BOUND. """
    while True:
        phi = polyvec_t.urandom_bnd_static(FALCON_RING, 2*FALCON_RANK, -PHI_COEFF_BOUND,
                                           PHI_COEFF_BOUND, secrets.token_bytes(32), 0)
        if phi.l2sqr() <= PHI_L2_BOUND**2:
            return phi


# --- The precomputation proof pi_P ---------------------------------------------------------
#
# pi_P proves knowledge of a short w = [tD_dec, phi, s'_1|s'_2, tau, u1|u2] (tau binary) with
#   (E1) u1 + B u2 - A_tau tau - A_D tD_dec + A_phi phi - c_P = 0   (mod p1 = FALCON_MOD)
#   (E2) G tD_dec + A s'_1 + s'_2 - t'_D = 0                        (mod p2 = RMLDSA_MOD)
# as the LNP relation A_P w + t_P = 0 (mod p1 p2), with (E1) multiplied by p2 and (E2) by p1:
# as p1, p2 are coprime, p2 y = 0 (mod p1 p2) iff y = 0 (mod p1), and symmetrically.
# (E2) is over RMLDSA_SUBRING.

OFFLINE_NROWS = FALCON_RANK + RMLDSA_K*RMLDSA_SPLIT
OFFLINE_NCOLS = (TD_DIM + 2*FALCON_RANK + (RMLDSA_L + RMLDSA_K)*RMLDSA_SPLIT
                 + FALCON_RANK + 2*FALCON_RANK)

# the Fiat-Shamir context of pi_P
OFFLINE_PROOF_DST = b"device-binding/offline-proof/v1"


def offline_statement_A(B2):
    """ A_P, fixed for an issuer key B (B2). """
    R = OFFLINE_RING
    l_AD, l_APHI, l_ATAU, l_B1, l_B2 = (M.lift(R) for M in (AD, APHI, ATAU, B1, B2))
    gadget = make_recomp_gadget()
    l_A = A_RMLDSA_SUB.lift(R)
    I_S2 = polymat_t.identity(R, RMLDSA_K*RMLDSA_SPLIT)
    def zero(n):
        return polyvec_t(R, n)

    A_P = polymat_t(R, OFFLINE_NROWS, OFFLINE_NCOLS)
    # p2 (E1): [-A_D | A_phi | 0 | -A_tau | I | B] w - p2 c_P
    for i in range(FALCON_RANK):
        row = polyvec_t(R, OFFLINE_NCOLS, [-l_AD.get_row(i), l_APHI.get_row(i),
                                          zero((RMLDSA_L + RMLDSA_K)*RMLDSA_SPLIT),
                                          -l_ATAU.get_row(i), l_B1.get_row(i), l_B2.get_row(i)])
        A_P.set_row(i, row * RMLDSA_MOD)
    # p1 (E2): [G | 0 | A | I | 0 | 0] w - p1 t'_D
    for i in range(RMLDSA_K*RMLDSA_SPLIT):
        row = polyvec_t(R, OFFLINE_NCOLS, [gadget[i].lift(R), zero(2*FALCON_RANK),
                                          l_A.get_row(i), I_S2.get_row(i),
                                          zero(FALCON_RANK), zero(2*FALCON_RANK)])
        A_P.set_row(FALCON_RANK + i, row * FALCON_MOD)
    A_P.redc()
    return A_P


def offline_statement_t(c_P, tD_prime):
    """ t_P = -(p2 c_P, p1 t'_D). """
    R = OFFLINE_RING
    tD_prime = tD_prime.to_isoring(RMLDSA_SUBRING)
    t_P = -polyvec_t(R, OFFLINE_NROWS, [c_P.lift(R) * RMLDSA_MOD, tD_prime.lift(R) * FALCON_MOD])
    t_P.redc()
    return t_P


def offline_witness(tD_dec, phi, s1, s2, tau, u1, u2):
    """ w = [tD_dec, phi, s'_1|s'_2, tau, u1|u2] in OFFLINE_RING. """
    R = OFFLINE_RING
    s1, s2 = (x.to_isoring(RMLDSA_SUBRING) for x in (s1, s2))
    return polyvec_t(R, OFFLINE_NCOLS, [x.lift(R) for x in (tD_dec, phi, s1, s2, tau, u1, u2)])

class device_t:
    """ The SE, holding the base key pair (bsk, bvk) of the key-rerandomizable ML-DSA. """
    def __init__(self, bsk, bvk):
        self._bsk = bsk
        self.bvk = bvk

    def SE(self, ctx: bytes, rho: bytes):
        # SE(bsk, ctx, rho) = Sign(RandSK(bsk, rho), ctx)
        return rmldsa_sign(ctx, rmldsa_rand_sk(self._bsk, rho))


class user_t:
    def __init__(self, ivk: falcon1024_pkenc, device: device_t):
        self.B2 = falcon1024_decode_pk(ivk,FALCON_RING)
        self._ivk_hash = _shake256(encode_falcon_pk(ivk))
        self.online_prover = lin_prover_state_t(ONLINE_PP, ONLINE_PARAMS)
        # A_P is fixed for the issuer: set once
        self.offline_prover = lin_prover_state_t(OFFLINE_PP, OFFLINE_PARAMS)
        self.offline_prover.set_statement_A(offline_statement_A(self.B2))
        self.device = device
        self.bvk = self.device.bvk
        self._cred = None       # (attr, (u1, u2, tau)) of the credential, set by receive_credential
        self._precomp = None    # single precomputation slot, consumed by create_presentation

    def create_issuance_request(self, attr: bytes):
        # the request (attr, bvk) is sent in the clear: the issuer encodes it itself
        self._attr = attr
        return attr, self.bvk

    def create_issuance_attestation(self, xi_I: bytes, rho_I: bytes):
        """ Registration: the SE signs ctx_I = (dst_I, H(ipk), H(attr, bvk), xi_I) under its
            key rerandomized with the issuer's rho_I.
        """
        ctx_I = issuance_ctx(self._ivk_hash, self._attr, self.bvk, xi_I)
        return self._device_sign(rho_I, ctx_I)

    def receive_credential(self, cred: bytes):
        """ Last step of the issuance: accept cred only if VfCred(ipk, (attr, bvk), cred) = 1
            for the attributes and device key of the issuance request, and store it.
        """
        cred = decode_credential(cred)
        verify_credential(self.B2, self._attr, self.bvk, cred)
        self._cred = (self._attr, cred)

    def _device_sign(self, rho: bytes, msg: bytes):
        return self.device.SE(msg, rho)

    def _online_prove(self, A, u, w, ctx: bytes):
        # proof of PoK(w): Aw + u = 0, bound to ctx through its Fiat-Shamir hash
        self.online_prover.set_statement(A, u)
        self.online_prover.set_witness(w)
        return self.online_prover.prove(ctx=ctx)

    def _offline_prove(self, t_P, w):
        # pi_P: PoK(w): A_P w + t_P = 0
        self.offline_prover.set_statement_t(t_P)
        self.offline_prover.set_witness(w)
        return self.offline_prover.prove(ctx=OFFLINE_PROOF_DST)

    def precompute_presentation(self):
        """ Precomputation phase of Present (no SE, no verifier input): sample rho, compute
            (vk, aux) = RandVK(bvk, rho), c_P and pi_P, and store them with (rho, phi).

            The result is SINGLE-USE: two presentations from one precomputation share
            (vk, aux, c_P, pi_P) and are therefore linkable. create_presentation consumes it.
        """
        if self._cred is None:
            raise MissingCredential("no credential: run receive_credential() first.")
        # (m, tD_dec) = Encode(attr, bvk), cred = (u1, u2, tau)
        attr, (u1, u2, tau_) = self._cred
        m, tD_dec = encode(attr, self.bvk)

        # sample rho, (vk, aux) = RandVK(bvk, rho), and expand rho into (s'_1, s'_2), so that
        # t'_D = 2^d t'_1 + t'_0 = G*tD_dec + A*s'_1 + s'_2.
        rho = secrets.token_bytes(64)
        s1, s2 = rmldsa_secret_expand(rho)
        vk, aux = rmldsa_rand_vk(self.bvk, rho)
        tD_prime = recompose_tD_prime(vk, aux)

        # sample a short phi and compute the commitment
        # c_P = u1 + B u2 - A_D tD_dec - A_tau tau + A_phi phi  (= A_m m + A_phi phi)
        phi = sample_phi()
        c_P = u1 + self.B2 * u2 - ATAU * tau_ - AD * tD_dec + APHI * phi

        # pi_P: proof of knowledge of short tD_dec, binary tau and short u1, u2, s'_1, s'_2, phi with
        #   c_P = u1 + B u2 - A_D tD_dec - A_tau tau + A_phi phi   (mod FALCON_MOD)
        #   t'_D = G tD_dec + A s'_1 + s'_2                       (mod RMLDSA_MOD)
        pi_P = self._offline_prove(offline_statement_t(c_P, tD_prime),
                                   offline_witness(tD_dec, phi, s1, s2, tau_, u1, u2))

        # store (vk, aux, c_P, pi_P) together with (rho, phi). The attributes are captured
        # too, so that a later issuance request cannot change what it presents.
        self._precomp = (vk, aux, c_P, pi_P, rho, phi, attr, m,
                         hash_precomputation(c_P, tD_prime))

    def create_presentation(self, attr_pub_idx: list[int], xi: bytes, vid: bytes):
        """ Online phase of Present, on input attr_D and ctx = (dst_P, xi, vid, attr_D): take
            the stored tuple, compute pi_o and sigma = SE(bsk, ctx, rho), delete the tuple,
            and output pt = (vk, aux, (c_P, pi_P, pi_o), sigma).

            vid is the verifier the user believes to talk to, taken from the context
            of the session (not from the verifier's messages).
        """
        if self._precomp is None:
            raise MissingPrecomputation(
                "no precomputation available: run precompute_presentation() first. "
                "Each precomputation may only be used for one presentation.")
        # a malformed disclosure is the caller's error, not a failed attempt: reject it
        # before the slot is consumed
        check_disclosure_idx(attr_pub_idx)
        # take the stored tuple and delete it before doing any work, so a failed attempt
        # cannot be retried on it
        vk, aux, c_P, pi_P, rho, phi, attr, m, precomp_hash = self._precomp
        self._precomp = None

        # ctx = (dst_P, xi, vid, attr_D)
        ctx = presentation_ctx(xi, vid, attr, attr_pub_idx)

        # pi_o: proof of knowledge of binary m_2 and short phi with c_P = A_m1 m_1 + A_m2 m_2 + A_phi phi,
        # as PoK(w): Aw + u = 0 with w = (phi, m_2)
        m_priv = m.zero_out_pols(attr_pub_idx)
        AM_priv = AM.zero_out_cols(attr_pub_idx)
        if len(attr_pub_idx)==0:
            u = -c_P
        else:
            m_pub = m.get_pol_list(attr_pub_idx)
            AM_pub = AM.get_col_list(attr_pub_idx)
            u = polyvec_t(FALCON_RING, FALCON_RANK, [AM_pub * m_pub]) - c_P

        online_ncols = 2*FALCON_RANK + NUM_ATTR  # phi(2k) + m_priv(NUM_ATTR)
        A = polymat_t(FALCON_RING, FALCON_RANK, online_ncols, [APHI, AM_priv])
        w = polyvec_t(FALCON_RING, online_ncols, [phi, m_priv])

        # its Fiat-Shamir input includes ipk and t'_D (and c_P, ctx)
        pi_o = self._online_prove(A, u, w, online_proof_ctx(self._ivk_hash, precomp_hash, ctx))

        # sigma = SE(bsk, ctx, rho). ctx does not depend on pi_o, so this can run in parallel
        # to the online proof.
        sigma = self._device_sign(rho, ctx)

        return vk, aux, (c_P, pi_P, pi_o), sigma


class issuer_t:
    def __init__(self, ivk: falcon1024_pkenc, isk: falcon1024_skenc):
        self.isk = isk
        self._ivk_hash = _shake256(encode_falcon_pk(ivk))
        self._pending = None    # (attr, bvk, xi_I, rho_I) of the open issuance session

    def receive_issuance_request(self, request):
        """ First half of the issuance (registration): check the request (attr, bvk) and
            return the challenge (xi_I, rho_I). The user must answer it with a signature of
            the SE on ctx_I, under bvk rerandomized with rho_I, before any credential is issued.
        """
        attr, bvk = request
        attr_len = NUM_ATTR * (FALCON_DEG // 8)
        if not isinstance(attr, bytes) or len(attr) != attr_len:
            raise InvalidRequest("Attribute encoding has the wrong length.")
        # the issuer rejects base keys whose seed is not rho_A
        if not is_valid_bvk(bvk):
            raise InvalidRequest("Malformed device key, or its seed is not the global seed.")

        xi_I = secrets.token_bytes(32)
        rho_I = secrets.token_bytes(64)
        self._pending = (attr, bvk, xi_I, rho_I)
        return xi_I, rho_I

    def issue_credential(self, sigma_I):
        """ Second half of the issuance: verify the SE's registration signature sigma_I on
            ctx_I, and only then issue cred = IssSig.Sign(isk, (attr, bvk)).
        """
        if self._pending is None:
            raise MissingIssuanceRequest(
                "no open issuance session: call receive_issuance_request() first.")
        # consume the session before checking, so a failed attestation cannot be retried on it
        attr, bvk, xi_I, rho_I = self._pending
        self._pending = None

        if not self._verify_attestation(attr, bvk, xi_I, rho_I, sigma_I):
            raise InvalidRequest("Attestation signature does NOT verify.")

        # (m, tD_dec) = Encode(attr, bvk)
        m, tD_dec = encode(attr, bvk)

        # sample a uniformly random binary tau
        tau_ = secrets.token_bytes(TAU_BYTES)
        tau = polyvec_t(FALCON_RING,FALCON_RANK,tau_)

        # sample short u1, u2 with u1 + B u2 = A_m m + A_D tD_dec + A_tau tau
        target = ATAU * tau + AM * m + AD * tD_dec
        u1, u2 = falcon1024_preimage_sample(self.isk, target, FALCON_RING)

        # encode credential cred = (u1, u2, tau)
        coder = coder_t()
        coder.enc_begin(4000)
        coder.enc_bytes(tau_)
        coder.enc_grandom(FALCON_SIGMA, u1)
        coder.enc_grandom(FALCON_SIGMA, u2)
        cred = coder.enc_end()

        return cred

    def _verify_attestation(self, attr: bytes, bvk, xi_I: bytes, rho_I: bytes, sigma_I):
        # (vk_I, .) = RandVK(bvk, rho_I), accept iff Vfy(vk_I, ctx_I, sigma_I)
        vk_I, _ = rmldsa_rand_vk(bvk, rho_I)
        ctx_I = issuance_ctx(self._ivk_hash, attr, bvk, xi_I)
        return rmldsa_verify(sigma_I, ctx_I, vk_I)


class verifier_t:
    def __init__(self, ivk: falcon1024_pkenc, vid: bytes):
        self.B2 = falcon1024_decode_pk(ivk,FALCON_RING)
        self._ivk_hash = _shake256(encode_falcon_pk(ivk))
        self.vid = vid
        self.online_verifier = lin_verifier_state_t(ONLINE_PP, ONLINE_PARAMS)
        # A_P is fixed for the issuer: set once
        self.offline_verifier = lin_verifier_state_t(OFFLINE_PP, OFFLINE_PARAMS)
        self.offline_verifier.set_statement_A(offline_statement_A(self.B2))
        self.xi = None          # nonce of the open session, set by sample_challenge

    def sample_challenge(self):
        """ First message of the session: the nonce xi, which needs nothing from the user.
            Opens the session, replacing any session still open.
        """
        self.xi = get_random_bytes(32)
        return self.xi

    #the private part should already be zeroed out in attr_pub
    def verify_presentation(self, attr_pub: bytes, attr_pub_idx:list[int], pt):
        """ Verify(ipk, attr_D, ctx, pt) for the open session: the NIZK verifies for
            (ipk, vk, aux, attr_D), and sigma is a valid ML-DSA signature under vk.
        """
        if self.xi is None:
            raise MissingChallenge(
                "no open session: call sample_challenge() first.")
        # consume the session before checking, so a failed presentation cannot be retried on it
        xi, self.xi = self.xi, None

        vk, aux, (c_P, pi_P, pi_o), sigma = pt

        # reject if rho_A is not the global seed or (t'_1, t'_0) is out of range or not canonical,
        # and recompose t'_D = 2^d t'_1 + t'_0
        check_vk_aux(vk, aux)
        tD_prime = recompose_tD_prime(vk, aux)
        check_c_P(c_P)

        # pi_P verifies w.r.t. (ipk, c_P, t'_D)
        self._verify_precomputation(c_P, tD_prime, pi_P)
        precomp_hash = hash_precomputation(c_P, tD_prime)

        attr_len = NUM_ATTR * (FALCON_DEG // 8)
        if not isinstance(attr_pub, bytes) or len(attr_pub) != attr_len:
            raise InvalidPresentation("Presentation invalid: attribute encoding has the wrong length.")
        try:
            # ctx = (dst_P, xi, vid, attr_D)
            ctx = presentation_ctx(xi, self.vid, attr_pub, attr_pub_idx)
        except ValueError:
            raise InvalidPresentation("Presentation invalid: malformed disclosed attribute indices.")

        # pi_o verifies w.r.t. (ipk, c_P, t'_D, attr_D)
        m = polyvec_t(FALCON_RING, NUM_ATTR, attr_pub)
        AM_priv=AM.zero_out_cols(attr_pub_idx)
        if len(attr_pub_idx)==0:
            u = -c_P
        else:
            m_pub = m.get_pol_list(attr_pub_idx)
            AM_pub = AM.get_col_list(attr_pub_idx)
            u = polyvec_t(FALCON_RING, FALCON_RANK, [AM_pub * m_pub]) - c_P
        online_ncols = 2*FALCON_RANK + NUM_ATTR
        A = polymat_t(FALCON_RING, FALCON_RANK, online_ncols, [APHI, AM_priv])
        self._verify_online_proof(A, u, pi_o, online_proof_ctx(self._ivk_hash, precomp_hash, ctx))

        # sigma is a valid ML-DSA signature on ctx under vk
        if not self._verify_signature(sigma, ctx, vk):
            raise InvalidPresentation("Presentation invalid: signature does NOT verify.")

    def _verify_precomputation(self, c_P, tD_prime, pi_P):
        if not isinstance(pi_P, bytes):
            raise InvalidPresentation("Presentation invalid: the proof of correct precomputation is malformed")
        self.offline_verifier.set_statement_t(offline_statement_t(c_P, tD_prime))
        try:
            self.offline_verifier.verify(pi_P, ctx=OFFLINE_PROOF_DST)
        except VerificationError:
            raise InvalidPresentation("Presentation invalid: the proof of correct precomputation does not verify")

    def _verify_online_proof(self, A, u, pi_o, ctx: bytes):
        if not isinstance(pi_o, bytes):
            raise InvalidPresentation("Presentation invalid: the online proof is malformed")
        self.online_verifier.set_statement(A, u)
        try:
            self.online_verifier.verify(pi_o, ctx=ctx)
        except VerificationError:
            raise InvalidPresentation("Presentation invalid: the online proof does NOT verify.")

    def _verify_signature(self, sigma, msg: bytes, vk: bytes):
        return rmldsa_verify(sigma, msg, vk)

# demo
def main():
    print("anonymous credentials with device-binding demo")
    print("--------------------------\n")

    # NUM_ATTR attributes of FALCON_DEG bits (8 bytes) each
    attr_len = NUM_ATTR * (FALCON_RING.deg//8)
    attr = secrets.token_bytes(attr_len)
    assert len(attr) == attr_len
    isk, ivk, _ = falcon1024_keygen()
    bsk, bvk = rmldsa_keygen()

    # disclose those of attributes 0, 4 and 5 that exist, keeping at least one hidden
    attr_pub_idx=[i for i in (0,4,5) if i < NUM_ATTR][:NUM_ATTR-1]
    attr_priv_idx=list(set(range(NUM_ATTR))-set(attr_pub_idx))

    print("Initialize device with their secret and public base RMLDSA values ...", end='')
    device = device_t(bsk, bvk)
    print("[OK]\n")

    print("Initialize user with the issuer's verification key and the device ... ", end='')
    user = user_t(ivk, device)
    print("[OK]\n")

    print("Initialize issuer with their verification and secret key ... ", end='')
    issuer = issuer_t(ivk, isk)
    print("[OK]\n")

    # the verifier's identity, which the user also knows from the context of the session
    vid = b"verifier.example"

    print("Initialize verifier with the issuer's verification key and its identity ... ", end='')
    verifier = verifier_t(ivk, vid)
    print("[OK]\n")

    print("User creates issuance request ... ", end='')
    request = user.create_issuance_request(attr)
    print("[OK]\n")

    print("Issuer checks the request and samples the attestation challenge ... ", end='')
    try:
        att_chal = issuer.receive_issuance_request(request)
    except InvalidRequest:
        print("request invalid.")
        sys.exit(1)
    print("[OK]\n")

    print("User creates the issuance attestation with the device ... ", end='')
    att_sig = user.create_issuance_attestation(*att_chal)
    print("[OK]\n")

    print("Issuer verifies the attestation, computes the target and outputs credential ... ", end='')
    try:
        cred = issuer.issue_credential(att_sig)
    except InvalidRequest:
        print("attestation invalid.")
        sys.exit(1)
    print("[OK]\n")

    print("User checks the credential ... ", end='')
    try:
        user.receive_credential(cred)
    except InvalidCredential:
        print("credential invalid.")
        sys.exit(1)
    print("[OK]\n")

    # Offline: independent of the verifier, so it can run before the session starts.
    # The user keeps the result, and sends it with the online part of the presentation.
    print("User precomputes the rerandomization and its proof (offline) ... ", end='')
    user.precompute_presentation()
    print("[OK]\n")

    # The session opens with the verifier's challenge, which needs nothing from the user.
    print("Verifier samples challenge for proof of possession ... ", end='')
    xi = verifier.sample_challenge()
    print("[OK]\n")

    print("User creates presentation (precomputation + online part) ... ", end='')
    pt = user.create_presentation(attr_pub_idx, xi, vid)
    print("[OK]\n")

    print("Verifier checks the presentation (precomputation, then online part) ... ", end='')
    try:
        attr_pub=zero_out_bytes(attr, attr_priv_idx, FALCON_RING.deg//8)
        verifier.verify_presentation(attr_pub, attr_pub_idx, pt)
    except InvalidPresentation:
        print("presentation invalid.")
        sys.exit(1)
    print("[OK]\n")

if __name__ == "__main__":
    main()
