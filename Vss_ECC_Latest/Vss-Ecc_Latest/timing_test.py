"""Test de temps constant (lien avec CVE-2025-29780) : le temps de calcul des engagements de Feldman dépend-il
de la valeur du secret ? Deux classes de secrets de même longueur en bits (255), mais de poids de Hamming opposés :
  A : a_0 = 2^254          (1 bit à 1)
  B : a_0 = 2^255 - 1      (255 bits à 1)
Les autres coefficients sont identiques. Mesures entrelacées (A, B, A, B...) pour annuler la dérive de la machine.
On compare les deux classes avec un test t de Welch. |t| > 4,5 : la différence n'est pas due au hasard.
Usage : python3 timing_test.py [nombre de mesures par classe]  (sortie : texte, et JSON dans resultats_tests/)"""
import json
import math
import os
import statistics
import sys
import time

from curve import P256 as C
from vss import generate_feldman_commitments

N = int(sys.argv[1]) if len(sys.argv) > 1 else 300
OTHERS = [0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF % C.n,
          0x0FEDCBA0987654321FEDCBA0987654321FEDCBA0987654321FEDCBA098765432 % C.n]
CLASSES = {"A (poids 1)": [1 << 254] + OTHERS, "B (poids 255)": [(1 << 255) - 1] + OTHERS}


def once(coeffs):
    t0 = time.perf_counter_ns()
    generate_feldman_commitments(coeffs, C, C.G)
    return (time.perf_counter_ns() - t0) / 1e6


for c in CLASSES.values():                                  # échauffement
    for _ in range(10):
        once(c)
samples = {name: [] for name in CLASSES}
for _ in range(N):
    for name, c in CLASSES.items():
        samples[name].append(once(c))

a, b = (samples[n] for n in CLASSES)
ma, mb, sa, sb = statistics.mean(a), statistics.mean(b), statistics.stdev(a), statistics.stdev(b)
t = (ma - mb) / math.sqrt(sa ** 2 / N + sb ** 2 / N)
res = {"mesures_par_classe": N, "moyenne_ms": {"A": round(ma, 3), "B": round(mb, 3)},
       "ecart_type_ms": {"A": round(sa, 3), "B": round(sb, 3)}, "t_welch": round(t, 1),
       "ecart_relatif_pct": round(100 * (mb - ma) / ma, 1), "temps_constant": abs(t) < 4.5}
print(json.dumps(res, indent=1, ensure_ascii=False))
print("Conclusion :", "aucune dépendance détectée" if res["temps_constant"]
      else "le temps dépend de la valeur du secret : l'arithmétique n'est pas en temps constant")
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "resultats_tests")
os.makedirs(out, exist_ok=True)
json.dump(res, open(os.path.join(out, "test_temps_constant.json"), "w"), indent=1, ensure_ascii=False)
