import json
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

SRC = "/home/claude/ilias14x/vss-ecc/Vss_ECC_Latest/Vss-Ecc_Latest/bench_feldman.json"
OUT = "/home/claude/figs/"
BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"
INK, MUTED, GRID = "#191919", "#666666", "#e6e6e6"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": GRID,
                     "axes.labelcolor": MUTED, "xtick.color": MUTED, "ytick.color": MUTED})
rows = json.load(open(SRC))

def style(ax):
    for s in ("top", "right"): ax.spines[s].set_visible(False)
    ax.spines["left"].set_color(GRID); ax.spines["bottom"].set_color(GRID)
    ax.yaxis.grid(True, color=GRID, lw=0.8); ax.set_axisbelow(True)

# Figure 1 : coût de Feldman selon k (axe y logarithmique)
fr = lambda v: f"{v:g}".replace(".", ",")
pos = list(range(len(rows)))
series = [("Engagements", [r["engagements"][0] for r in rows], BLUE, 8),
          ("Vérification d'une part", [r["verif_1_part"][0] for r in rows], ORANGE, 8),
          ("Reconstruction", [r["reconstruction"][0] for r in rows], AQUA, 8)]
fig, ax = plt.subplots(figsize=(6.5, 3.9), dpi=200)
style(ax)
ax.set_yscale("log")
for name, ys, c, dy in series:
    ax.plot(pos, ys, color=c, lw=2, marker="o", ms=6, mec="white", mew=1.5)
    ax.annotate(f"{name} : {fr(ys[-1])} ms", (pos[-1], ys[-1]), xytext=(-8, dy), textcoords="offset points",
                ha="right", color=INK, fontsize=9)
ax.set_xticks(pos); ax.set_xticklabels([f"k = {r['k']}\nn = {r['n']}" for r in rows])
ax.set_xlim(-0.3, len(rows) - 0.7)
ax.set_ylim(0.005, 1200)
ax.set_yticks([0.01, 0.1, 1, 10, 100, 1000]); ax.set_yticklabels(["0,01", "0,1", "1", "10", "100", "1000"])
ax.minorticks_off()
ax.set_ylabel("Temps (ms, échelle logarithmique)")
ax.set_title("Coût des opérations de Feldman sur P-256 (Python pur)", loc="left", color=INK, fontsize=11, fontweight="bold")
fig.tight_layout(); fig.savefig(OUT + "fig1_cout_feldman_selon_k.png"); plt.close(fig)

# Figure 2 : vérification des n parts
rr = [r for r in rows if "verif_n_parts" in r]
fig, ax = plt.subplots(figsize=(6.5, 3.6), dpi=200)
style(ax)
labels = [f"n = {r['n']}\n(k = {r['k']})" for r in rr]
vals = [r["verif_n_parts"][0] for r in rr]
bars = ax.bar(labels, vals, color=BLUE, width=0.55)
for b, v in zip(bars, vals):
    ax.annotate(f"{v:g} ms".replace(".", ","), (b.get_x() + b.get_width() / 2, v), xytext=(0, 4), textcoords="offset points",
                ha="center", color=INK, fontsize=9)
ax.set_ylabel("Temps (ms)"); ax.set_ylim(0, 960)
ax.set_title("Vérification de toutes les parts d'une session", loc="left", color=INK, fontsize=11, fontweight="bold")
fig.tight_layout(); fig.savefig(OUT + "fig2_verification_des_n_parts.png"); plt.close(fig)

# Figure 3 : gas du contrat
ops = ["deal", "authenticate\n(billet inclus)", "accuse"]
g36, g48 = [113078, 522812, 430218], [119220, 538919, 474399]
fig, ax = plt.subplots(figsize=(6.5, 3.8), dpi=200)
style(ax)
w, xs = 0.36, range(3)
b1 = ax.bar([x - w / 2 - 0.01 for x in xs], g36, w, color=BLUE, label="(k, n) = (3, 6)")
b2 = ax.bar([x + w / 2 + 0.01 for x in xs], g48, w, color=ORANGE, label="(k, n) = (4, 8)")
for bars in (b1, b2):
    for b in bars:
        ax.annotate(f"{int(b.get_height()):,}".replace(",", " "), (b.get_x() + b.get_width() / 2, b.get_height()),
                    xytext=(0, 4), textcoords="offset points", ha="center", color=INK, fontsize=8)
ax.set_xticks(list(xs)); ax.set_xticklabels(ops)
ax.set_ylabel("Gas"); ax.set_ylim(0, 640000)
ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{int(v):,}".replace(",", " ")))
ax.legend(frameon=False, loc="upper left", fontsize=9, labelcolor=INK)
ax.set_title("Gas par opération du contrat (Hardhat local)", loc="left", color=INK, fontsize=11, fontweight="bold")
fig.tight_layout(); fig.savefig(OUT + "fig3_gas_du_contrat.png"); plt.close(fig)
