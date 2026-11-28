"""Registre local append-only (simulation de blockchain) : chaîne de hachages + signature ECDSA P-256 par auteur.
Sert à la traçabilité : chaque action est enregistrée, les champs sensibles sont rédigés (empreinte salée)."""
import hashlib
import json
import secrets
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def redact(value: bytes):
    """Empreinte salée d'une valeur sensible : (digest, sel). Le sel reste hors registre."""
    salt = secrets.token_bytes(16)
    return sha(salt + value), salt.hex()


class Actor:
    """Identité signante (dealer, participant, vérificateur) : clé ECDSA P-256."""

    def __init__(self, name):
        self.name = name
        self._sk = ec.generate_private_key(ec.SECP256R1())
        self.pub_hex = self._sk.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()

    def sign(self, data: bytes) -> str:
        return self._sk.sign(data, ec.ECDSA(hashes.SHA256())).hex()


def verify_signature(pub_hex: str, data: bytes, sig_hex: str) -> bool:
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(pub_hex)).verify(
            bytes.fromhex(sig_hex), data, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


class LedgerTampered(Exception):
    def __init__(self, height, why):
        super().__init__(f"registre altéré au bloc {height} : {why}")
        self.height, self.why = height, why


class Ledger:
    FIELDS = ("height", "prev", "session", "actor", "action", "public", "redacted")

    def __init__(self):
        self.blocks = []
        self.keys = {}

    def register(self, actor):
        self.keys[actor.name] = actor.pub_hex
        return self._append(actor, "", "REGISTER", {"pub": actor.pub_hex}, {})

    def append(self, actor, session, action, public=None, redacted=None):
        if actor.name not in self.keys:
            raise KeyError("acteur non enregistré")
        return self._append(actor, session, action, public or {}, redacted or {})

    def _append(self, actor, session, action, public, redacted):
        body = {"height": len(self.blocks), "prev": self.blocks[-1]["hash"] if self.blocks else "0" * 64,
                "session": session, "actor": actor.name, "action": action, "public": public, "redacted": redacted}
        h = sha(canon(body))
        block = dict(body, hash=h, sig=actor.sign(bytes.fromhex(h)))
        self.blocks.append(block)
        return block

    def find(self, session, action=None):
        return [b for b in self.blocks if b["session"] == session and (action is None or b["action"] == action)]

    def verify_chain(self):
        """Lève LedgerTampered au premier bloc incohérent (hachage, chaînage, signature)."""
        keys = {}
        for n, b in enumerate(self.blocks):
            body = {k: b[k] for k in self.FIELDS}
            if b["height"] != n:
                raise LedgerTampered(n, "hauteur incohérente (bloc supprimé ou inséré)")
            if b["prev"] != (self.blocks[n - 1]["hash"] if n else "0" * 64):
                raise LedgerTampered(n, "chaînage rompu")
            if sha(canon(body)) != b["hash"]:
                raise LedgerTampered(n, "contenu modifié (hachage incorrect)")
            if b["action"] == "REGISTER":
                keys[b["actor"]] = b["public"]["pub"]
            pub = keys.get(b["actor"])
            if pub is None or not verify_signature(pub, bytes.fromhex(b["hash"]), b["sig"]):
                raise LedgerTampered(n, "signature invalide (auteur non authentique)")
        return True
