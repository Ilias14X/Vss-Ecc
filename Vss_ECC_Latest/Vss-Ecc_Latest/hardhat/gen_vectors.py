"""Génère test/vectors.json avec le code Python du projet (sessions (3,6), (4,8), (5,10), (11,22), (21,42), signature ECDSA P-256 du défi)."""
import hashlib, json, os, secrets, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from curve import P256 as C
from vss import split_secret, generate_feldman_commitments


def comp(P):
    return bytes([2 + (P[1] & 1)]) + P[0].to_bytes(32, "big")


out = {"sessions": {}}
for k, n in [(3, 6), (4, 8), (5, 10), (11, 22), (21, 42)]:
    d = secrets.randbelow(C.n - 1) + 1
    coeffs, shares = split_secret(d, k, n, C.n)
    comms = generate_feldman_commitments(coeffs, C, C.G)
    challenge = secrets.token_bytes(32)
    sig = ec.derive_private_key(d, ec.SECP256R1()).sign(challenge, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(sig)
    out["sessions"][f"{k},{n}"] = {
        "t": k, "n": n, "commitments": "0x" + b"".join(comp(P) for P in comms).hex(),
        "shares": {str(i): hex(y) for i, y in shares}, "challenge": "0x" + challenge.hex(),
        "r": hex(r), "s": hex(s)}
os.makedirs(os.path.join(os.path.dirname(os.path.abspath(__file__)), "test"), exist_ok=True)
json.dump(out, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "test", "vectors.json"), "w"), indent=1)
print("vecteurs écrits :", list(out["sessions"]))
