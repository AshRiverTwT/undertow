#!/usr/bin/env python3
"""Trains the letter-pair model that recognises generated domain names.

usage: train_domain_model.py TRAIN.txt HELDOUT.txt > crates/engine/src/detect/domain_model.rs

Both files hold one ordinary domain per line. Made with the public-domain lists from
github.com/opendns/public-domain-lists: the random sample to train on, the top list to check.
"""
import math
import random
import sys

SYMBOLS = "abcdefghijklmnopqrstuvwxyz0123456789-^"  # ^ is both the start and the end
N = len(SYMBOLS)
SECOND_LEVEL = {"co", "com", "net", "org", "gov", "ac", "edu"}


def label(domain):
    """The part of a domain that its owner chose."""
    p = domain.strip().lower().split(".")
    return p[-3] if len(p) > 2 and p[-2] in SECOND_LEVEL and len(p[-1]) == 2 else p[-2]


def load(path):
    with open(path) as f:
        names = {label(d) for d in f if d.count(".")}
    return sorted(n for n in names if len(n) >= 7 and set(n) <= set(SYMBOLS[:-1]))


train, held_out = load(sys.argv[1]), load(sys.argv[2])
held_out = sorted(set(held_out) - set(train))
counts = [[0.5] * N for _ in range(N)]
for name in train:
    for a, b in zip("^" + name, name + "^"):
        counts[SYMBOLS.index(a)][SYMBOLS.index(b)] += 1
table = [[math.log2(c / sum(row) * N) for c in row] for row in counts]


def score(name):
    pairs = list(zip("^" + name, name + "^"))
    return sum(table[SYMBOLS.index(a)][SYMBOLS.index(b)] for a, b in pairs) / len(pairs)


rng = random.Random(1)
generated = ["".join(rng.choice(SYMBOLS[:26]) for _ in range(rng.randint(8, 20))) for _ in range(len(held_out))]
good, bad = sorted(map(score, held_out)), sorted(map(score, generated))
auc = sum(1 for g in good[::10] for b in bad[::10] if g > b) / (len(good[::10]) * len(bad[::10]))
pct = lambda v, p: v[int(len(v) * p)]
print(
    f"trained on {len(train)}, held out {len(held_out)}: AUC {auc:.4f}; "
    f"real 1%/5%/50% {pct(good, .01):.2f}/{pct(good, .05):.2f}/{pct(good, .5):.2f}; "
    f"generated 50%/95%/99% {pct(bad, .5):.2f}/{pct(bad, .95):.2f}/{pct(bad, .99):.2f}",
    file=sys.stderr,
)

print("//! Written by `tools/train_domain_model.py`. Do not edit.")
print("//!")
print("//! How much more often one character follows another in real domain names than it would by")
print("//! chance, in hundredths of a bit.\n")
print(f'pub const SYMBOLS: &[u8; {N}] = b"{SYMBOLS}";\n')
print("#[rustfmt::skip]")
print(f"pub const TABLE: [[i16; {N}]; {N}] = [")
for row in table:
    print("    [" + ", ".join(str(round(v * 100)) for v in row) + "],")
print("];")
