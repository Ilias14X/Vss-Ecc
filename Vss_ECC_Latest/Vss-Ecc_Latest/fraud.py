"""Preuve de fraude du dealer : chaque part est envoyée avec une signature du dealer. Un participant lésé peut
publier (part, empreinte des engagements annoncée, signature) ; le juge recalcule l'équation de Feldman.
Une part valide n'est jamais publiée par le dealer ; seule la part de l'accusateur apparaît, déjà prouvée fausse."""
import hashlib

from curve import P256
from ledger import Actor, canon, verify_signature
from vss import verify_share


def commit_hash(commitments) -> str:
    return hashlib.sha256(canon([[hex(x), hex(y)] for x, y in commitments])).hexdigest()


def share_message(session, i, share, chash) -> bytes:
    return canon({"v": "VSS-SHARE-v1", "session": session, "i": i, "share": hex(share), "commit_hash": chash})


def sign_share(dealer: Actor, session, i, share, chash) -> str:
    return dealer.sign(share_message(session, i, share, chash))


def judge(dealer_pub, session, published_commitments, n, i, share, announced_hash, sig):
    """Renvoie ('disqualified', motif) ou ('rejected', motif)."""
    if not verify_signature(dealer_pub, share_message(session, i, share, announced_hash), sig):
        return "rejected", "no_dealer_signature"                 # accusation non prouvée (ou forgée)
    if announced_hash != commit_hash(published_commitments):
        return "disqualified", "equivocation"                    # le dealer a signé d'autres engagements
    if not verify_share((i, share), published_commitments, P256, P256.G, n):
        return "disqualified", "invalid_share"
    return "rejected", "share_is_valid"
