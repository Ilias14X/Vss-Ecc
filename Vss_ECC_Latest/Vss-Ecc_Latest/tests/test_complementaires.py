"""Tests complémentaires : bornes du secret, parts et engagements hors normes, propriétés aléatoires,
limite de confidentialité de Feldman. Les trois tests marqués xfail documentent des défauts constatés le
2026-12-19 ; ils passent en « xfailed » tant que le défaut existe, et échouent (XPASS strict) une fois corrigé,
pour rappeler d'enlever le marqueur."""
import itertools
import os
import secrets
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from curve import P256, mul
from vss import (eval_poly, generate_feldman_commitments, reconstruct_secret, reconstruct_verified,
                 split_secret, verify_share)

Q, G = P256.n, P256.G


def session(secret, k=3, n=6):
    coeffs, shares = split_secret(secret, k, n, Q)
    return coeffs, shares, generate_feldman_commitments(coeffs, P256, G)


# ------------------------------------------------------------------------- bornes du secret
@pytest.mark.parametrize("secret", [1, Q - 1])
def test_secret_aux_bornes_valides(secret):
    _, shares, comms = session(secret)
    assert all(verify_share(s, comms, P256, G, 6) for s in shares)
    d, _, bad = reconstruct_verified(shares, comms, 3, 6)
    assert d == secret and bad == []


@pytest.mark.parametrize("secret", [-1, Q, Q + 1, 1.5, "7", None])
def test_secret_hors_bornes_refuse(secret):
    with pytest.raises(ValueError):
        split_secret(secret, 3, 6, Q)


@pytest.mark.xfail(strict=True, reason="secret = 0 : C_0 = 0·G est le point à l'infini, que verify_share rejette ; "
                                       "aucune part honnête n'est acceptée")
def test_secret_zero_les_parts_honnetes_sont_acceptees():
    _, shares, comms = session(0)
    assert all(verify_share(s, comms, P256, G, 6) for s in shares)


# ------------------------------------------------------------------------- parts hors normes
def test_parts_hors_normes_refusees():
    coeffs, shares, comms = session(secrets.randbelow(Q - 1) + 1)
    y1 = shares[0][1]
    assert not verify_share((0, coeffs[0]), comms, P256, G, 6)                     # indice 0 = le secret lui-même
    assert not verify_share((7, eval_poly(coeffs, 7, Q)), comms, P256, G, 6)       # indice > n
    assert not verify_share((1, Q), comms, P256, G, 6)                             # part = q
    assert not verify_share((1, -1), comms, P256, G, 6)                            # part négative
    assert not verify_share((True, y1), comms, P256, G, 6)                         # type bool refusé
    assert not verify_share((1.0, y1), comms, P256, G, 6)                          # type float refusé


@pytest.mark.xfail(strict=True, raises=TypeError, reason="verify_share(None, ...) lève TypeError au lieu de renvoyer "
                                                          "False, contrairement à ce que dit sa docstring")
def test_verify_share_renvoie_false_pour_une_part_non_tuple():
    _, _, comms = session(42)
    assert verify_share(None, comms, P256, G, 6) is False


# ------------------------------------------------------------------------- engagements hors normes
def test_nombre_d_engagements_incorrect_refuse():
    _, shares, comms = session(secrets.randbelow(Q - 1) + 1)
    assert verify_share(shares[0], comms, P256, G, 6)
    assert not verify_share(shares[0], comms[:2], P256, G, 6)                      # k - 1 engagements
    assert not verify_share(shares[0], comms + [G], P256, G, 6)                    # k + 1 engagements


@pytest.mark.xfail(strict=True, reason="liste d'engagements vide : la part (1, 0) est acceptée car les deux côtés "
                                       "de l'équation valent l'infini ; verify_share ne contrôle pas len(engagements)")
def test_liste_d_engagements_vide_ne_valide_rien():
    assert not verify_share((1, 0), [], P256, G, 6)


# ------------------------------------------------------------------------- propriétés aléatoires
@pytest.mark.parametrize("k,n", [(3, 4), (3, 6), (4, 8), (5, 10), (10, 20)])
def test_tout_sous_ensemble_de_k_parts_redonne_le_secret(k, n):
    secret = secrets.randbelow(Q - 1) + 1
    _, shares, comms = session(secret, k, n)
    combos = list(itertools.combinations(shares, k))
    for subset in [combos[secrets.randbelow(len(combos))] for _ in range(25)]:
        assert reconstruct_secret(list(subset), Q) == secret


def test_toute_alteration_d_une_part_est_detectee():
    _, shares, comms = session(secrets.randbelow(Q - 1) + 1, 5, 10)
    for _ in range(25):
        i, y = shares[secrets.randbelow(len(shares))]
        delta = secrets.randbelow(Q - 1) + 1                                       # delta non nul mod q
        assert not verify_share((i, (y + delta) % Q), comms, P256, G, 10)


# ------------------------------------------------------------------------- limite de Feldman
def test_c0_permet_de_verifier_une_hypothese_sur_le_secret():
    """Feldman ne cache le secret que sous l'hypothèse du logarithme discret : C_0 = s·G est public, donc quiconque
    a une hypothèse sur s peut la confirmer (sans pouvoir la déduire). Pedersen supprimerait cette fuite."""
    secret = 1234567
    _, _, comms = session(secret)
    assert mul(P256, 1234567, G) == comms[0]
    assert mul(P256, 1234568, G) != comms[0]
