"""Billets d'authentification à usage unique, signés par le dealer.

Un billet autorise UNE authentification pour un participant donné dans une session donnée.
  - Émission : le dealer signe (version, session, titulaire, nonce, expiration) en ECDSA P-256.
  - Consommation : le registre vérifie la signature, la session, le titulaire, l'expiration, puis enregistre
    le HACHAGE du billet dans `consumed_hash` (même rôle que le mapping consumedHash du contrat Solidity).
    Un second usage du même billet est refusé : c'est ce qui distingue le billet de l'anti-rejeu de simple nonce,
    car le billet est émis par le dealer et ne peut pas être fabriqué par un attaquant.
"""
import hashlib
import secrets
from dataclasses import dataclass

from ledger import Actor, canon, verify_signature

VERSION = "VSS-TICKET-v1"


class TicketError(Exception):
    pass


class BadTicketSignature(TicketError):
    pass


class WrongSession(TicketError):
    pass


class WrongHolder(TicketError):
    pass


class TicketExpired(TicketError):
    pass


class TicketAlreadyUsed(TicketError):
    pass


@dataclass(frozen=True)
class Ticket:
    session: str
    holder: int          # indice du participant autorisé
    nonce: str           # 16 octets aléatoires en hexadécimal
    expiry: int          # hauteur (ou numéro de bloc) après laquelle le billet est refusé
    sig: str             # signature du dealer

    def body(self) -> bytes:
        return canon({"v": VERSION, "session": self.session, "holder": self.holder,
                      "nonce": self.nonce, "expiry": self.expiry})

    def hash(self) -> str:
        """Hachage stocké dans consumed_hash. Dépend de la session, du titulaire et du nonce, pas de l'expiration."""
        return hashlib.sha256(canon({"session": self.session, "holder": self.holder, "nonce": self.nonce})).hexdigest()


def issue_ticket(dealer: Actor, session: str, holder: int, expiry: int) -> Ticket:
    nonce = secrets.token_hex(16)
    t = Ticket(session, holder, nonce, expiry, "")
    return Ticket(session, holder, nonce, expiry, dealer.sign(t.body()))


class TicketRegistry:
    """Côté vérificateur : clé publique du dealer + ensemble des hachages de billets consommés."""

    def __init__(self, dealer_pub_hex: str, session: str):
        self.dealer_pub, self.session = dealer_pub_hex, session
        self.consumed_hash = {}                      # hachage -> hauteur de consommation

    def consume(self, ticket: Ticket, holder: int, now: int) -> str:
        if not verify_signature(self.dealer_pub, ticket.body(), ticket.sig):
            raise BadTicketSignature("billet non signé par le dealer")
        if ticket.session != self.session:
            raise WrongSession("billet émis pour une autre session")
        if ticket.holder != holder:
            raise WrongHolder("billet émis pour un autre participant")
        if now > ticket.expiry:
            raise TicketExpired("billet expiré")
        h = ticket.hash()
        if h in self.consumed_hash:
            raise TicketAlreadyUsed("billet déjà consommé")
        self.consumed_hash[h] = now                  # marqué consommé seulement si tout le reste est valide
        return h
