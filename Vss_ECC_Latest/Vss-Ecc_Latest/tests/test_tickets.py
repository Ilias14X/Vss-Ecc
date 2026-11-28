import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ledger import Actor
from tickets import (BadTicketSignature, Ticket, TicketAlreadyUsed, TicketExpired, TicketRegistry, WrongHolder,
                     WrongSession, issue_ticket)


def make():
    dealer = Actor("dealer")
    return dealer, TicketRegistry(dealer.pub_hex, "s1")


def test_billet_valide_une_seule_fois():
    dealer, reg = make()
    t = issue_ticket(dealer, "s1", 2, expiry=50)
    h = reg.consume(t, 2, now=10)
    assert h in reg.consumed_hash and len(h) == 64
    with pytest.raises(TicketAlreadyUsed):
        reg.consume(t, 2, now=11)


def test_billet_refuse_si_signature_invalide_ou_modifie():
    dealer, reg = make()
    t = issue_ticket(dealer, "s1", 2, expiry=50)
    forged = Ticket("s1", 2, t.nonce, 10**9, t.sig)             # expiration repoussée après signature
    with pytest.raises(BadTicketSignature):
        reg.consume(forged, 2, now=10)
    fake = issue_ticket(Actor("mallory"), "s1", 2, expiry=50)  # signé par quelqu'un d'autre
    with pytest.raises(BadTicketSignature):
        reg.consume(fake, 2, now=10)


def test_billet_lie_a_la_session_au_titulaire_et_a_l_expiration():
    dealer, reg = make()
    t = issue_ticket(dealer, "s1", 2, expiry=50)
    with pytest.raises(WrongHolder):
        reg.consume(t, 3, now=10)
    with pytest.raises(TicketExpired):
        reg.consume(t, 2, now=51)
    other = TicketRegistry(dealer.pub_hex, "s2")
    with pytest.raises(WrongSession):
        other.consume(t, 2, now=10)
    assert reg.consumed_hash == {}                              # les échecs ne consomment pas le billet
    assert reg.consume(t, 2, now=10)


def test_deux_billets_distincts():
    dealer, reg = make()
    a, b = issue_ticket(dealer, "s1", 2, 50), issue_ticket(dealer, "s1", 2, 50)
    assert a.nonce != b.nonce
    reg.consume(a, 2, 1)
    reg.consume(b, 2, 1)
