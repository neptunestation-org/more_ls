"""The language-closure measure (TAKEOVERS.md, "The question"): over the last W drawn takeovers, the
share of objects in scope expressible with the language as each draw found it, pooled, and the 95%
lower bound of that share from a bootstrap that resamples whole draws (objects of one project are
not independent).  Also the 95% upper bound on the chance that a draw needs a language change.

    uv run python docs/design/takeover_closure.py [--scores FILE] [--window W]

`takeover_scores.jsonl` holds one line per drawn takeover, in draw order: draw, repo, expressible,
in_scope, language_changes.  Skipped draws have no line.  The resampling is seeded, so the bound is
the same on every run.
"""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

TARGET, FLOOR = 0.95, 0.90  # the window's share, and its 95% lower bound
WINDOW = 20
RESAMPLES = 10_000


def pooled(rows: list[dict]) -> float:
    return sum(r["expressible"] for r in rows) / sum(r["in_scope"] for r in rows)


def lower_bound(rows: list[dict], seed: int = 0) -> float:
    """The 5th percentile of the pooled share over resamples of whole draws."""
    rnd = random.Random(seed)
    stats = sorted(pooled([rnd.choice(rows) for _ in rows]) for _ in range(RESAMPLES))
    return stats[int(0.05 * RESAMPLES)]


def change_upper_bound(k: int, n: int) -> float:
    """The exact (Clopper-Pearson) 95% one-sided upper bound on a rate seen k times in n draws."""
    from math import comb

    lo, hi = 0.0, 1.0
    for _ in range(60):
        p = (lo + hi) / 2
        if sum(comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k + 1)) > 0.05:
            lo = p
        else:
            hi = p
    return hi


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scores", default=str(Path(__file__).with_name("takeover_scores.jsonl")))
    ap.add_argument("--window", type=int, default=WINDOW)
    a = ap.parse_args()
    rows = [json.loads(line) for line in open(a.scores) if line.strip()]
    win = rows[-a.window:]
    share, low = pooled(win), lower_bound(win)
    k = sum(r["language_changes"] > 0 for r in win)
    print(f"window: draws {win[0]['draw']} to {win[-1]['draw']} ({len(win)} drawn takeovers)")
    print(f"share: {sum(r['expressible'] for r in win)} / {sum(r['in_scope'] for r in win)} = {share:.1%}, "
          f"95% lower bound {low:.1%}")
    print(f"draws needing a language change: {k} of {len(win)}, 95% upper bound on the chance "
          f"{change_upper_bound(k, len(win)):.0%}")
    met = len(win) >= a.window and share >= TARGET and low >= FLOOR
    print(f"closed, provisionally: {'yes' if met else 'no'} (needs {a.window} draws, a share of at least "
          f"{TARGET:.0%} and a lower bound of at least {FLOOR:.0%})")


if __name__ == "__main__":
    main()
