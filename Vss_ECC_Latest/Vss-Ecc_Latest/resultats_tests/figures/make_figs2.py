import json
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter

OUT = "/home/claude/figs/"
BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"
INK, MUTED, GRID = "#191919", "#666666", "#e6e6e6"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": GRID,
                     "axes.labelcolor": MUTED, "xtick.color": MUTED, "ytick.color": MUTED})
sp = lambda v: f"{int(v):,}".replace(",", " ")

def style(ax):
    for s in ("top", "right"): ax.spines[s].set_visible(False)
    ax.yaxis.grid(True, color=GRID, lw=0.8); ax.set_axisbelow(True)

# Gas selon k (5 couples)
pairs = [(3, 6), (4, 8), (5, 10), (11, 22), (21, 42)]
deal = [113106, 119264, 125474, 162268, 223448]
auth = [524033, 527986, 533971, 543562, 525613]
acc = [429090, 471655, 494745, 630359, 840798]
fig, ax = plt.subplots(figsize=(6.5, 3.9), dpi=200); style(ax)
pos = range(5)
for name, ys, c, dy in [("accuse", acc, BLUE, 8), ("authenticate (billet inclus)", auth, ORANGE, -16), ("deal", deal, AQUA, 8)]:
    ax.plot(pos, ys, color=c, lw=2, marker="o", ms=6, mec="white", mew=1.5)
    ax.annotate(f"{name} : {sp(ys[-1])}", (4, ys[-1]), xytext=(-8, dy), textcoords="offset points",
                ha="right", color=INK, fontsize=9)
ax.set_xticks(list(pos)); ax.set_xticklabels([f"k = {k}\nn = {n}" for k, n in pairs])
ax.set_xlim(-0.3, 4.3); ax.set_ylim(0, 950000)
ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: sp(v))); ax.set_ylabel("Gas")
ax.set_title("Gas du contrat selon le seuil k (Hardhat local)", loc="left", color=INK, fontsize=11, fontweight="bold")
fig.tight_layout(); fig.savefig(OUT + "fig4_gas_selon_k.png"); plt.close(fig)

# Test de temps constant
r = json.load(open("/home/claude/vss-ecc/Vss_ECC_Latest/Vss-Ecc_Latest/resultats_tests/test_temps_constant.json"))
fig, ax = plt.subplots(figsize=(6.5, 3.6), dpi=200); style(ax)
labels = ["Secret à 1 bit à 1\n(2^254)", "Secret à 255 bits à 1\n(2^255 − 1)"]
vals = [r["moyenne_ms"]["A"], r["moyenne_ms"]["B"]]
bars = ax.bar(labels, vals, color=[BLUE, ORANGE], width=0.45)
for b, v in zip(bars, vals):
    ax.annotate(f"{v:g} ms".replace(".", ","), (b.get_x() + b.get_width() / 2, v), xytext=(0, 4),
                textcoords="offset points", ha="center", color=INK, fontsize=10)
ax.set_ylim(0, 19); ax.set_ylabel("Temps moyen des engagements (ms)")
ax.set_title(f"Temps selon le secret : +{str(r['ecart_relatif_pct']).replace('.', ',')} % (Welch t = {str(r['t_welch']).replace('.', ',')})",
             loc="left", color=INK, fontsize=11, fontweight="bold")
fig.tight_layout(); fig.savefig(OUT + "fig5_temps_constant.png"); plt.close(fig)
