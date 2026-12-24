"""Les 5 cas de test demandés : nominal, participant malveillant, seuil insuffisant, dealer malveillant, traçabilité."""
import itertools
import os
import secrets
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import fraud
from curve import P256, mul
from ledger import Actor, Ledger, LedgerTampered, canon, redact
from tickets import TicketAlreadyUsed, TicketRegistry, issue_ticket
from vss import (eval_poly, generate_feldman_commitments, reconstruct_secret, reconstruct_verified,
                 split_secret, verify_share)

K, N = 3, 6                                   # (6 - 1) mod (3 - 1) = 1, différent de 0 : couple accepté


def setup_session(sid="s1"):
    L, dealer = Ledger(), Actor("dealer")
    parts = {i: Actor(f"P{i}") for i in range(1, N + 1)}
    for a in [dealer, *parts.values()]:
        L.register(a)
    secret = secrets.randbelow(P256.n)
    coeffs, shares = split_secret(secret, K, N, P256.n)
    comms = generate_feldman_commitments(coeffs, P256, P256.G)
    chash = fraud.commit_hash(comms)
    L.append(dealer, sid, "DEAL", {"k": K, "n": N, "commit_hash": chash,
                                   "commitments": [[hex(x), hex(y)] for x, y in comms]}) # type: ignore
    return L, dealer, parts, secret, coeffs, shares, comms, chash


# --------------------------------------------------------------------------------------------- Cas 1
def test_cas1_nominal():
    L, dealer, parts, secret, _, shares, comms, _ = setup_session()
    for s in shares:
        assert verify_share(s, comms, P256, P256.G, N)
        L.append(parts[s[0]], "s1", "VERIFY_OK", {"i": s[0]})
    for subset in itertools.combinations(shares, K):          # tout sous-ensemble de k parts convient
        assert reconstruct_secret(list(subset), P256.n) == secret
    d, ok, bad = reconstruct_verified(shares, comms, K, N)
    assert d == secret and bad == [] and mul(P256, d, P256.G) == comms[0]
    assert L.verify_chain()


# --------------------------------------------------------------------------------------------- Cas 2
def test_cas2_participant_malveillant():
    _, _, _, secret, _, shares, comms, _ = setup_session()
    cheat = list(shares)
    cheat[1] = (2, (cheat[1][1] + 1) % P256.n)                 # P2 soumet une fausse part
    assert reconstruct_secret(cheat[:3], P256.n) != secret     # sans contrôle : secret faux, silencieusement
    d, ok, bad = reconstruct_verified(cheat, comms, K, N)      # avec contrôle : la fausse part est écartée
    assert d == secret and bad == [2] and 2 not in ok
    cheat[3] = (4, (cheat[3][1] + 5) % P256.n)
    cheat[4] = (5, (cheat[4][1] + 7) % P256.n)
    d, ok, bad = reconstruct_verified(cheat, comms, K, N)      # n - k = 3 fausses parts tolérées
    assert d == secret and bad == [2, 4, 5]
    cheat[5] = (6, (cheat[5][1] + 9) % P256.n)                 # 4 fausses parts : il reste k - 1 parts valides, refus net
    with pytest.raises(ValueError):
        reconstruct_verified(cheat, comms, K, N)
    dup = [shares[0], shares[0], shares[1]]                    # une part soumise deux fois ne compte qu'une fois
    with pytest.raises(ValueError):
        reconstruct_verified(dup, comms, K, N)


# --------------------------------------------------------------------------------------------- Cas 3
def test_cas3_seuil_insuffisant():
    _, _, _, secret, _, shares, comms, _ = setup_session()
    few = shares[:K - 1]
    with pytest.raises(ValueError):
        reconstruct_verified(few, comms, K, N)
    assert reconstruct_secret(few, P256.n) != secret


def test_cas3_k_moins_1_parts_ne_revelent_rien():
    """Corps de 7 éléments, k = 3 : pour toute paire de parts, les 7 secrets sont possibles, chacun par un
    seul polynôme. Le coefficient de tête est tiré sur TOUT le corps, zéro inclus (RUSTSEC-2024-0398)."""
    p, k = 7, 3
    seen = {}
    for coeffs in itertools.product(range(p), repeat=k):
        sh = (eval_poly(list(coeffs), 1, p), eval_poly(list(coeffs), 2, p))
        seen.setdefault(sh, []).append(coeffs[0])
    assert all(sorted(v) == list(range(p)) for v in seen.values())


# --------------------------------------------------------------------------------------------- Cas 4
def test_cas4_dealer_malveillant_part_invalide():
    L, dealer, parts, _, _, shares, comms, chash = setup_session()
    bad = (shares[1][1] + 1) % P256.n
    sig = fraud.sign_share(dealer, "s1", 2, bad, chash)       # le dealer a signé une part fausse pour P2
    assert not verify_share((2, bad), comms, P256, P256.G, N)
    assert fraud.judge(dealer.pub_hex, "s1", comms, N, 2, bad, chash, sig) == ("disqualified", "invalid_share")
    L.append(parts[2], "s1", "COMPLAINT", {"i": 2, "share": hex(bad), "dealer_sig": sig})
    L.append(dealer, "s1", "DISQUALIFY", {"why": "invalid_share"})


def test_cas4_fausse_accusation_et_accusation_forgee():
    _, dealer, _, _, _, shares, comms, chash = setup_session()
    good = shares[2][1]
    sig = fraud.sign_share(dealer, "s1", 3, good, chash)
    assert fraud.judge(dealer.pub_hex, "s1", comms, N, 3, good, chash, sig) == ("rejected", "share_is_valid")
    forged = (good + 1) % P256.n                               # part fausse jamais signée par le dealer
    assert fraud.judge(dealer.pub_hex, "s1", comms, N, 3, forged, chash, "00") == ("rejected", "no_dealer_signature")
    impostor = Actor("mallory")
    sig2 = fraud.sign_share(impostor, "s1", 3, forged, chash)
    assert fraud.judge(dealer.pub_hex, "s1", comms, N, 3, forged, chash, sig2) == ("rejected", "no_dealer_signature")


def test_cas4_equivocation_et_polynome_de_degre_trop_eleve():
    L, dealer, _, secret, coeffs, shares, comms, chash = setup_session()
    other = fraud.commit_hash([mul(P256, 5, P256.G)] + comms[1:])
    sig = fraud.sign_share(dealer, "s1", 4, shares[3][1], other)
    assert fraud.judge(dealer.pub_hex, "s1", comms, N, 4, shares[3][1], other, sig) == ("disqualified", "equivocation")
    high = coeffs + [secrets.randbelow(P256.n)]                # degré k au lieu de k - 1 : N > k, donc détecté
    hs = [(i, eval_poly(high, i, P256.n)) for i in range(1, N + 1)]
    assert not any(verify_share(s, comms, P256, P256.G, N) for s in hs)


# --------------------------------------------------------------------------------------------- Cas 5
def test_cas5_tracabilite():
    L, dealer, parts, secret, _, shares, comms, chash = setup_session()
    for s in shares:
        L.append(parts[s[0]], "s1", "VERIFY_OK", {"i": s[0]})
    reg = TicketRegistry(dealer.pub_hex, "s1")
    t = issue_ticket(dealer, "s1", 1, expiry=100)
    L.append(dealer, "s1", "TICKET_ISSUED", {"holder": 1, "ticket_hash": t.hash()})
    reg.consume(t, 1, now=10)
    L.append(parts[1], "s1", "TICKET_CONSUMED", {"ticket_hash": t.hash()})
    with pytest.raises(TicketAlreadyUsed):
        reg.consume(t, 1, now=11)
    d, ok, bad = reconstruct_verified(shares, comms, K, N)
    tag, _salt = redact(d.to_bytes(32, "big"))
    L.append(parts[1], "s1", "RECONSTRUCT", {"accepted": ok, "rejected": bad}, {"secret_tag": tag})

    actions = [b["action"] for b in L.blocks if b["session"] == "s1"]
    assert actions[0] == "DEAL" and actions[-1] == "RECONSTRUCT"
    assert actions.count("VERIFY_OK") == N and "TICKET_ISSUED" in actions and "TICKET_CONSUMED" in actions
    assert L.verify_chain()
    dump = canon(L.blocks).decode()                            # rien de sensible dans le registre
    assert str(secret) not in dump and hex(secret)[2:] not in dump
    assert all(str(sh[1]) not in dump and hex(sh[1])[2:] not in dump for sh in shares)

    import copy                                                # toute altération est détectée
    L1 = copy.deepcopy(L)
    L1.blocks[1]["public"]["commit_hash"] = "00" * 32
    with pytest.raises(LedgerTampered):
        L1.verify_chain()
    L2 = copy.deepcopy(L)
    del L2.blocks[7]
    with pytest.raises(LedgerTampered):
        L2.verify_chain()
