"""Flowcharts (Graphviz) and result plots (matplotlib)."""
import subprocess
from pathlib import Path
import numpy as np, matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from PIL import Image
ROOT = Path(__file__).parent; D = ROOT/"diagrams"; O = ROOT/"outputs"; D.mkdir(exist_ok=True)
HEAD = 'digraph G{graph[dpi=200,nodesep=0.3,ranksep=0.3];node[shape=box,style="rounded,filled",fillcolor="#EAF1FB",color="#2F5597",fontname="Helvetica",fontsize=11];edge[color="#404040",fontname="Helvetica",fontsize=10];'
def dot(name, body):
    subprocess.run(["dot", "-Tpng", "-o", str(D/f"{name}.png")], input=(HEAD+body+"}").encode(), check=True)

dot("network", 'rankdir=LR; c1[label="Satellite clinic 1"];c2[label="Satellite clinic 2"];c25[label="Satellite clinic 25"];'
 'n[label="Public network\\n(insider / attacker taps here)",shape=ellipse,fillcolor="#FDE9D9"];h[label="Central hospital\\nrecords server + specialists"];'
 'c1->n[dir=both];c2->n[dir=both];c25->n[dir=both];n->h[dir=both,label="records / opinions"];')
dot("design", 'a[label="Clinical note"];b[label="Replace fixed headers with codes,\\nadd message number and date"];c[label="Vigenere with fresh per-message key"];'
 'd[label="Columnar transposition (key 1)"];e[label="Columnar transposition (key 2)"];f[label="Compute keyed checksum"];g[label="Send"];'
 'h[label="Receiver: verify checksum and counter",shape=diamond];i[label="Decrypt in reverse order"];j[label="Reject, phone the sender",fillcolor="#FDE9D9"];'
 'a->b->c->d->e->f->g->h;h->i[label="pass"];h->j[label="fail"];')
dot("cryptanalysis", 'a[label="Ciphertext"];b[label="Index of coincidence\\nclose to 0.066?",shape=diamond];c[label="Letter frequencies\\nlook like English?",shape=diamond];'
 't[label="Transposition:\\ntry column orders"];s[label="Substitution:\\nshift test, then hill climbing"];v[label="Polyalphabetic:\\nKasiski + IC give key length"];w[label="Solve each column as Caesar"];p[label="Plaintext",fillcolor="#E2F0D9"];'
 'a->b;b->c[label="yes"];b->v[label="no"];c->t[label="yes"];c->s[label="no"];v->w->p;t->p;s->p;')
dot("hill", 'a[label="ID / dosage text"];b[label="Keep A-Z, 0-9; pad with X"];c[label="Blocks of 3, map to 0-35"];d[label="C = K P mod 36"];e[label="P = K^-1 C mod 36"];a->b->c->d->e;'
 'k[label="3 known blocks\\nwith gcd(det P, 36) = 1"];r[label="K = C P^-1 mod 36\\n(key recovered)",fillcolor="#FDE9D9"];k->r;d->k[style=dashed,label="attacker"];')
dot("integrity", 'a[label="Lab table (24 rows)"];b[label="Row checksum (mod 97)\\n+ table total"];c[label="Columnar encryption"];d[label="Transmit"];e[label="Decrypt, recompute"];f[label="Match?",shape=diamond];'
 'g[label="Accept",fillcolor="#E2F0D9"];h[label="Reject",fillcolor="#FDE9D9"];a->b->c->d->e->f;f->g[label="yes"];f->h[label="no"];')
dot("stego", 'a[label="Short report"];b[label="Length header + bits"];c[label="LSB of image pixels"];d[label="Single / double\\nword spaces"];e[label="Stego image"];f[label="Stego circular"];g[label="Extract bits"];h[label="Report",fillcolor="#E2F0D9"];a->b;b->c->e->g;b->d->f->g;g->h;')
dot("access", 'a[label="Access request"];q[label="Operation?",shape=diamond];r[label="Subject dominates\\nobject?",shape=diamond];w[label="Object dominates\\nsubject?",shape=diamond];x[label="Director and\\nreason given?",shape=diamond];'
 'e[label="Clinical emergency\\nwith reason?",shape=diamond];y[label="ALLOW",fillcolor="#E2F0D9"];bg[label="BREAK-GLASS\\nlog and review",fillcolor="#FFF2CC"];n[label="DENY and log",fillcolor="#FDE9D9"];'
 'a->q;q->r[label="read"];q->w[label="write"];q->x[label="declassify"];r->y[label="yes"];r->e[label="no"];e->bg[label="yes"];e->n[label="no"];w->y[label="yes"];w->n[label="no"];x->y[label="yes"];x->n[label="no"];')

dot("task2", 'a[label="Message decrypts to readable text"];b[label="Proves only that the sender\\n(or an editor) produced a fitting ciphertext"];'
 'c[label="Who sent it?\\nAny key holder",fillcolor="#FDE9D9"];d[label="Was it changed?\\nNot detectable",fillcolor="#FDE9D9"];e[label="Is it new?\\nMay be a replay",fillcolor="#FDE9D9"];a->b;b->c;b->d;b->e;')

# risk matrix
fig, ax = plt.subplots(figsize=(6, 4.6), dpi=170)
g = np.outer(np.arange(1, 6), np.arange(1, 6))
ax.imshow(g, origin="lower", cmap="RdYlGn_r", extent=(.5, 5.5, .5, 5.5), alpha=.75)
for lbl, x, y in [("A1",5,4),("A2",4,5),("A3",5,3),("A4",4,3),("A5",4,2),("A6",2,3)]:
    ax.text(x, y, lbl, ha="center", va="center", fontsize=13, weight="bold")
ax.set_xlabel("Impact"); ax.set_ylabel("Likelihood"); ax.set_title("Risk matrix"); fig.tight_layout(); fig.savefig(D/"risk.png")

# images + histograms
fig, ax = plt.subplots(2, 3, figsize=(8, 5), dpi=170)
for i, (f, t) in enumerate([("original", "Original"), ("shift", "Shift +97"), ("permuted", "Permutation")]):
    a = np.array(Image.open(O/f"{f}.png"))
    ax[0, i].imshow(a, cmap="gray", vmin=0, vmax=255); ax[0, i].axis("off"); ax[0, i].set_title(t)
    ax[1, i].hist(a.ravel(), bins=256, range=(0, 256), color="#2F5597"); ax[1, i].set_yticks([])
fig.tight_layout(); fig.savefig(D/"images.png")
fig, ax = plt.subplots(1, 2, figsize=(7, 3.4), dpi=170)
for a, f, t in zip(ax, ["original", "stego"], ["Cover", "Stego (LSB)"]):
    a.imshow(Image.open(O/f"{f}.png"), cmap="gray"); a.axis("off"); a.set_title(t)
fig.tight_layout(); fig.savefig(D/"stego_images.png")
