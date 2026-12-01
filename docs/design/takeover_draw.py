"""Draw a takeover project: a public repository with SQL policies, each one equally likely.

    uv run python docs/design/takeover_draw.py SEED DRAW [--log FILE] [--table FILE]
    uv run python docs/design/takeover_draw.py --build-table FILE [--log FILE]

TAKEOVERS.md, "Drawing a project", is the procedure; this is its implementation.  GitHub's code
search returns at most 1000 results per query and estimates its counts, so the frame is never
listed.  A draw instead (1) picks a matching SQL file uniformly: an index into all matches, then
bisects by file size, counting each half, until the slice holding the index has at most 1000
files, and reads that result page; then (2) keeps the file's repository with probability 1/k, k
the repository's matching files.  Rejection makes every repository equally likely however many
migration files it has.  The random stream is seeded by SEED and DRAW alone, so nobody can steer
a draw; GitHub's result order changes over time, so every try is logged for audit rather than
replayed.  Code search allows 10 requests a minute.

Bisecting costs about a dozen searches a try, most of them new, since each try's index lands in
another slice.  `--build-table` sweeps the size range once into slices of at most 1000 files and
saves their counts, one JSON line each (it resumes after the last saved slice); `--table` draws
the index from that table's total, so a try costs two searches: the slice's page and the
repository's count.  A count that has drifted since the build skews the pick as the estimates do;
an index past the slice's live results is a miss, as in the bisection.  Each try logs its slice's
live count (the page search returns it) beside the table's, so drift shows at no extra search.  `--repo-files` saves each repository's count across
draws; `--precheck` reads the repository's policies in a clone, at no search, and rejects a try that
cannot be eligible before its count is searched.
"""
from __future__ import annotations

import argparse
import json
import random
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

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
    return read_slice(lo, hi, i, count(lo, hi), total, log)


def read_slice(lo: int, hi: int, i: int, n: int, total: int, log) -> dict | None:
    """The i-th file of the size slice lo..hi (n files), or None when search cannot reach it."""
    if i >= min(n, 1000):
        log({"miss": [lo, hi], "index": i, "count": n})
        return None
    size = f"{lo}..{hi}"
    page = search(f"{QUERY} size:{size}", page=i // PAGE + 1, per_page=PAGE)
    items = page["items"]
    if i % PAGE >= len(items):
        log({"miss": [lo, hi], "index": i, "page_items": len(items), "live_count": page["total_count"]})
        return None
    item = items[i % PAGE]
    return {"repo": item["repository"]["full_name"], "path": item["path"], "url": item["html_url"],
            "size": [lo, hi], "slice_count": n, "live_count": page["total_count"], "total": total}


def pick_from_table(rng: random.Random, table: list[dict], log) -> dict | None:
    """A matching file chosen uniformly by the saved slice counts, or None (try again)."""
    total = sum(s["count"] for s in table)
    i = rng.randrange(total)
    for s in table:
        if i < s["count"]:
            return read_slice(s["lo"], s["hi"], i, s["count"], total, log)
        i -= s["count"]
    raise AssertionError("index beyond the table's total")


TARGET = 800  # files a built slice aims at, below the 1000 search can page through


def build_table(path: str, log) -> None:
    """Sweep 1..MAX_SIZE into slices of at most 1000 files, appending each slice to path."""
    try:
        with open(path) as f:
            rows = [json.loads(line) for line in f if line.strip()]
    except FileNotFoundError:
        rows = []
    slices = [r for r in rows if "lo" in r]
    if not rows:
        with open(path, "a") as out:
            out.write(json.dumps({"query": QUERY, "max_size": MAX_SIZE,
                                  "built": time.strftime("%Y-%m-%d")}) + "\n")
    lo = slices[-1]["hi"] + 1 if slices else 1
    width = slices[-1]["hi"] - slices[-1]["lo"] + 1 if slices else 1
    while lo <= MAX_SIZE:
        hi = min(lo + width - 1, MAX_SIZE)
        n = search(f"{QUERY} size:{lo}..{hi}")["total_count"]
        if n > 1000 and hi > lo:
            width = max(1, (hi - lo + 1) * TARGET // n)
            continue
        row = {"lo": lo, "hi": hi, "count": n}
        log(row)
        with open(path, "a") as out:
            out.write(json.dumps(row) + "\n")
        w = hi - lo + 1
        width = max(1, min(4 * w, w * TARGET // max(n, 1)))  # aim at TARGET, at most 4x wider
        lo = hi + 1


POLICY = re.compile(r'create\s+policy\s+(?:"(?:[^"]|"")*"|[^\s"]+)\s+on\s+((?:"(?:[^"]|"")*"|[\w$]+)'
                    r'(?:\s*\.\s*(?:"(?:[^"]|"")*"|[\w$]+))?)', re.I)


def policy_counts(repo: str, url: str) -> tuple[int, int] | None:
    """`create policy` statements and the tables they name in the repository's SQL files at the
    drawn commit, read in a blobless clone (no search), or None when the clone fails.  A statement
    whose table the pattern cannot read counts as a table of its own, so the counts never fall
    below what the eligibility rule reads by hand."""
    sha = url.split("/blob/")[1].split("/")[0]
    with tempfile.TemporaryDirectory() as d:
        git = ["git", "-C", d, "-c", "core.hooksPath=/dev/null"]
        try:
            for cmd in (["init", "-q"], ["remote", "add", "origin", f"https://github.com/{repo}"],
                        ["fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", sha],
                        ["sparse-checkout", "set", "--no-cone", "*.sql"], ["checkout", "-q", "FETCH_HEAD"]):
                subprocess.run(git + cmd, check=True, capture_output=True, timeout=600)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            return None
        policies, tables, unread = 0, set(), 0
        for p in Path(d).rglob("*.sql"):
            if not p.is_file() or p.is_symlink() or p.stat().st_size >= MAX_SIZE:
                continue
            text = re.sub(r"--[^\n]*", "", p.read_text(errors="replace"))
            n = len(re.findall(r"create\s+policy\b", text, re.I))
            found = [re.sub(r"\s+", "", t).replace('"', "").lower() for t in POLICY.findall(text)]
            policies += n
            tables.update(t.removeprefix("public.") for t in found)
            unread += n - len(found)
        return policies, len(tables) + unread


class RepoFiles:
    """Each repository's matching-file count (k), saved across draws: a repository with many files
    is picked often, and its count is one search."""

    def __init__(self, path: str | None) -> None:
        self.path = path
        self.saved: dict[str, int] = {}
        if path and Path(path).exists():
            self.saved = json.loads(Path(path).read_text())

    def __call__(self, repo: str) -> int:
        if repo not in self.saved:
            self.saved[repo] = search(f"{QUERY} repo:{repo}")["total_count"] or 1
            if self.path:
                Path(self.path).write_text(json.dumps(self.saved, indent=0, sort_keys=True))
        return self.saved[repo]


def draw(seed: str, k: int, log, table: list[dict] | None = None, repo_files: RepoFiles | None = None,
         precheck: bool = False) -> dict:
    """With precheck, a try whose repository has fewer than five policies or names fewer than three
    tables (necessary for eligibility) is rejected before its count is searched: the draw is then
    uniform over the repositories that pass, which contain every eligible one."""
    rng = random.Random(f"{seed}:{k}")
    count = Counter()
    repo_files = repo_files or RepoFiles(None)
    tries = 0
    while True:
        tries += 1
        f = pick_from_table(rng, table, log) if table else pick_file(rng, count, log)
        if f is None:
            continue
        if precheck:
            pc = policy_counts(f["repo"], f["url"])
            if pc is not None and (pc[0] < 5 or pc[1] < 3):
                log({"try": tries, **f, "policies": pc[0], "tables": pc[1], "kept": False, "precheck": "fails"})
                continue
            f = {**f, "policies": pc and pc[0], "tables": pc and pc[1]}
        files = repo_files(f["repo"])
        keep = rng.random() < 1 / files
        log({"try": tries, **f, "repo_files": files, "kept": keep})
        if keep:
            return {"draw": k, "seed": seed, "tries": tries, **f, "repo_files": files}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("seed", nargs="?")
    ap.add_argument("draw", type=int, nargs="?")
    ap.add_argument("--log", help="append every try, as JSON lines, to this file")
    ap.add_argument("--table", help="draw from this saved slice table instead of bisecting")
    ap.add_argument("--build-table", metavar="FILE", help="build (or resume) a slice table, then exit")
    ap.add_argument("--repo-files", metavar="FILE", help="save each repository's matching-file count here")
    ap.add_argument("--precheck", action="store_true",
                    help="reject a try whose repository has fewer than 5 policies or 3 tables before counting its files")
    a = ap.parse_args()

    def log(rec: dict) -> None:
        line = json.dumps(rec)
        print(line, file=sys.stderr, flush=True)
        if a.log:
            with open(a.log, "a") as out:
                out.write(line + "\n")
    if a.build_table:
        build_table(a.build_table, log)
        return
    if a.seed is None or a.draw is None:
        ap.error("SEED and DRAW are required unless --build-table is given")
    table = None
    if a.table:
        with open(a.table) as f:
            table = [r for r in map(json.loads, filter(str.strip, f)) if "lo" in r]
        if not table or table[-1]["hi"] != MAX_SIZE:
            ap.error(f"{a.table}: the table does not reach {MAX_SIZE}; resume it with --build-table")
    print(json.dumps(draw(a.seed, a.draw, log, table, RepoFiles(a.repo_files), a.precheck)))


if __name__ == "__main__":
    main()
