"""
Pins the single algebraic identity the presentation proof depends on:

    com_P := u1 + B2*u2 - ATAU*tau - AD*tD_dec + APHI*phi
           == AM*m + APHI*phi

i.e. com_P is exactly a plain Ajtai commitment to the attribute vector m with randomness phi --
nothing about u1,u2,tau,tD_dec leaks through it beyond what AM*m already reveals.

Also checks, without a proof, that an honest witness meets the claims of pi_P and satisfies
A_P w + t_P = 0 (mod OFFLINE_MOD).

Run: python3 test_com_P_identity.py
"""
from lazer import *
from rmldsa import rmldsa_keygen, rmldsa_rand_vk, rmldsa_secret_expand
import anon_cred as ac
import anon_cred_config as ac_config
import secrets

N_TRIALS = 6


def one_trial():
    bsk, bvk = rmldsa_keygen()
    device = ac.device_t(bsk, bvk)
    isk, ivk, _ = falcon1024_keygen()
    user = ac.user_t(ivk, device)
    issuer = ac.issuer_t(ivk, isk)
    B2 = user.B2

    attr = bytes.fromhex("0123456789abcdef" * ac.NUM_ATTR)
    request = user.create_issuance_request(attr)
    xi_I, rho_I = issuer.receive_issuance_request(request)
    cred = issuer.issue_credential(user.create_issuance_attestation(xi_I, rho_I))
    m, tD_dec = ac.encode(attr, bvk)

    u1, u2, tau_ = ac.decode_credential(cred)
    user.receive_credential(cred)

    phi = ac.sample_phi()

    com_P = u1 + B2 * u2 - ac.ATAU * tau_ - ac.AD * tD_dec + ac.APHI * phi
    com_P.redc()

    want = ac.AM * m + ac.APHI * phi
    want.redc()

    identity_ok = all(com_P.get_elem(i).to_list() == want.get_elem(i).to_list() for i in range(com_P.dim))

    rho = secrets.token_bytes(64)
    s1, s2 = rmldsa_secret_expand(rho)
    tD_prime = ac.recompose_tD_prime(*rmldsa_rand_vk(bvk, rho))

    # the claims of pi_P
    u1.redc(); u2.redc()
    claims = {
        "tD_dec": tD_dec.l2sqr() <= ac_config.TD_NORMSQ,
        "phi": phi.l2sqr() <= ac_config.PHI_L2_BOUND ** 2,
        "phi coefficients": all(abs(x) <= ac_config.PHI_COEFF_BOUND
                                for x in ac.centered_coeffs(phi, ac.FALCON_MOD)),
        "s1|s2": s1.l2sqr() + s2.l2sqr() <= ac_config.NORMSQ_S1S2,
        "tau binary": tau_.is_binary(),
        "u1|u2": u1.l2sqr() + u2.l2sqr() <= ac_config.FALCON_U_NORMSQ,
    }

    r = (ac.offline_statement_A(B2) * ac.offline_witness(tD_dec, phi, s1, s2, tau_, u1, u2)
         + ac.offline_statement_t(com_P, tD_prime))
    r.redc()
    relation_ok = all(x == 0 for x in ac.centered_coeffs(r, ac.OFFLINE_MOD))

    # and not for a wrong t'_D
    r_bad = (ac.offline_statement_A(B2) * ac.offline_witness(tD_dec, phi, s1, s2, tau_, u1, u2)
             + ac.offline_statement_t(com_P, tD_prime + s2))
    r_bad.redc()
    detects_wrong = any(x != 0 for x in ac.centered_coeffs(r_bad, ac.OFFLINE_MOD))

    return identity_ok, claims, relation_ok, detects_wrong


def test_com_P_identity_and_offline_relation():
    for trial in range(N_TRIALS):
        identity_ok, claims, relation_ok, detects_wrong = one_trial()
        assert identity_ok, f"trial {trial}: com_P != AM*m + APHI*phi"
        failed = [name for name, ok in claims.items() if not ok]
        assert not failed, f"trial {trial}: honest witness violates the claims {failed}"
        assert relation_ok, f"trial {trial}: A_P w + t_P != 0 (mod OFFLINE_MOD) for an honest witness"
        assert detects_wrong, f"trial {trial}: A_P w + t_P = 0 (mod OFFLINE_MOD) for a wrong t'_D"

    print(f"test_com_P_identity_and_offline_relation: OK  "
          f"({N_TRIALS} trials, com_P == AM*m + APHI*phi exactly; the honest witness meets the "
          f"claims of pi_P and A_P w + t_P = 0 mod OFFLINE_MOD, but not for a wrong t'_D)")


if __name__ == "__main__":
    test_com_P_identity_and_offline_relation()
