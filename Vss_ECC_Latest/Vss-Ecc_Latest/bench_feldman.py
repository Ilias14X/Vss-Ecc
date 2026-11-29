"""Benchmark de Feldman sur P-256 (Python pur, ms) pour des couples (k, n) ACCEPTÉS par check_params.
Usage : python3 bench_feldman.py [répétitions]"""
import json
import secrets
import statistics
import sys
import time

from curve import P256 as C
from vss import (check_params, generate_feldman_commitments, reconstruct_secret, split_secret, verify_share)

REPS = int(sys.argv[1]) if len(sys.argv) > 1 else 5
PAIRS = [(3, 6), (5, 10), (11, 22), (21, 42), (51, 102)]


def timeit(f):
    xs = []
    for _ in range(REPS):
        t0 = time.perf_counter()
        f()
        xs.append((time.perf_counter() - t0) * 1000)
    return round(statistics.mean(xs), 2), round(statistics.stdev(xs), 2)


rows = []
for k, n in PAIRS:
    check_params(k, n)
    coeffs, shares = split_secret(secrets.randbelow(C.n), k, n, C.n)
    comms = generate_feldman_commitments(coeffs, C, C.G)
    r = {"k": k, "n": n, "(n-1) mod (k-1)": (n - 1) % (k - 1),
         "partage": timeit(lambda: split_secret(secrets.randbelow(C.n), k, n, C.n)),
         "engagements": timeit(lambda: generate_feldman_commitments(coeffs, C, C.G)),
         "verif_1_part": timeit(lambda: verify_share(shares[1], comms, C, C.G, n)),
         "reconstruction": timeit(lambda: reconstruct_secret(shares[:k], C.n)),
         "octets_engagements": 33 * k}
    if k <= 21:
        r["verif_n_parts"] = timeit(lambda: [verify_share(s, comms, C, C.G, n) for s in shares])
    rows.append(r)
    print(r, flush=True)
json.dump(rows, open("bench_feldman.json", "w"), indent=1)
