"""Draw a takeover project: a public repository with SQL policies, each one equally likely.

    uv run python docs/design/takeover_draw.py SEED DRAW [--log FILE]

TAKEOVERS.md, "Drawing a project", is the procedure; this is its implementation.  GitHub's code
search returns at most 1000 results per query and estimates its counts, so the frame is never
listed.  A draw instead (1) picks a matching SQL file uniformly: an index into all matches, then
bisects by file size, counting each half, until the slice holding the index has at most 1000
files, and reads that result page; then (2) keeps the file's repository with probability 1/k, k
the repository's matching files.  Rejection makes every repository equally likely however many
migration files it has.  The random stream is seeded by SEED and DRAW alone, so nobody can steer
a draw; GitHub's result order changes over time, so every try is logged for audit rather than
replayed.  Code search allows 10 requests a minute; a draw takes minutes.
"""
from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import time

QUERY = '"create policy" language:SQL'
MAX_SIZE = 384_000  # code search indexes files under 384 KB
PAGE = 100
PAUSE = 6.5  # seconds between requests: 10 a minute


def search(q: str, page: int = 1, per_page: int = 1) -> dict:
    transient = 0
    while True:
        time.sleep(PAUSE)
        r = subprocess.run(["gh", "api", "-X", "GET", "search/code", "-f", f"q={q}", "-f", f"per_page={per_page}",
                            "-f", f"page={page}"], capture_output=True, text=True, check=False)
        if r.returncode == 0:
            return json.loads(r.stdout)
        out = (r.stdout + r.stderr).lower()
        if "rate limit" in out or "http 429" in out:  # the secondary limit says "try again in Ns (HTTP 429)"
            time.sleep(60)
            continue
        # code search now and then fails a query it answers on the next try (HTTP 5xx)
        if transient < 3 and "http 5" in out:
            transient += 1
            time.sleep(30)
            continue
        raise RuntimeError(f"{q!r}: {r.stderr.strip() or r.stdout.strip()}")


class Counter:
    """Match counts by size range, cached for the draw (the top of the bisection is shared by tries)."""

    def __init__(self) -> None:
        self.cache: dict[tuple[int, int], int] = {}

    def __call__(self, lo: int, hi: int) -> int:
        if (lo, hi) not in self.cache:
            size = f"{lo}..{hi}"  # a bare `size:N` no longer parses; `N..N` means the same
            self.cache[(lo, hi)] = search(f"{QUERY} size:{size}")["total_count"]
        return self.cache[(lo, hi)]


def pick_file(rng: random.Random, count: Counter, log) -> dict | None:
    """A matching file chosen uniformly, or None when the estimated counts disagree (try again)."""
    lo, hi = 1, MAX_SIZE
    total = count(lo, hi)
    i = rng.randrange(total)
    while count(lo, hi) > 1000 and lo < hi:
        mid = (lo + hi) // 2
        left = count(lo, mid)
        if i < left:
            hi = mid
        else:
            i, lo = i - left, mid + 1
    n = count(lo, hi)
    if i >= min(n, 1000):
        log({"miss": [lo, hi], "index": i, "count": n})
        return None
    size = f"{lo}..{hi}"
    items = search(f"{QUERY} size:{size}", page=i // PAGE + 1, per_page=PAGE)["items"]
    if i % PAGE >= len(items):
        log({"miss": [lo, hi], "index": i, "page_items": len(items)})
        return None
    item = items[i % PAGE]
    return {"repo": item["repository"]["full_name"], "path": item["path"], "url": item["html_url"],
            "size": [lo, hi], "slice_count": n, "total": total}


def draw(seed: str, k: int, log) -> dict:
    rng = random.Random(f"{seed}:{k}")
    count = Counter()
    tries = 0
    while True:
        tries += 1
        f = pick_file(rng, count, log)
        if f is None:
            continue
        files = search(f'{QUERY} repo:{f["repo"]}')["total_count"] or 1
        keep = rng.random() < 1 / files
        log({"try": tries, **f, "repo_files": files, "kept": keep})
        if keep:
            return {"draw": k, "seed": seed, "tries": tries, **f, "repo_files": files}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("seed")
    ap.add_argument("draw", type=int)
    ap.add_argument("--log", help="append every try, as JSON lines, to this file")
    a = ap.parse_args()

    def log(rec: dict) -> None:
        line = json.dumps(rec)
        print(line, file=sys.stderr, flush=True)
        if a.log:
            with open(a.log, "a") as out:
                out.write(line + "\n")
    print(json.dumps(draw(a.seed, a.draw, log)))


if __name__ == "__main__":
    main()
