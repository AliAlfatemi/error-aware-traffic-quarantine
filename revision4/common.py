"""Shared deterministic reporting primitives. Every experiment writes a new directory."""
import hashlib
import json
import math
import platform
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
PLAN = json.loads((ROOT / "revision4/plan.json").read_text())


def sha(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def save(path, data):
    with Path(path).open("x", encoding="utf8") as f:
        json.dump(data, f, allow_nan=False, indent=2, sort_keys=True,
                  default=lambda v: v.item() if isinstance(v, np.generic) else list(v))
        f.write("\n")


def finish(out, sources=()):
    inputs = {str(p.relative_to(ROOT)): sha(p) for pat in
              ["revision4/*.py", "revision4/*.json", "revision4/*.md",
               "configs/*.json", "experiments/*.py"] for p in ROOT.glob(pat)}
    save(out / "manifest.json", {
        "python": sys.version, "machine": platform.machine(), "kernel": platform.release(),
        "numpy": np.__version__, "sources": inputs,
        "external_inputs": {str(p.name): sha(p) for p in sources},
        "outputs": {p.name: sha(p) for p in sorted(out.iterdir()) if p.is_file()}})


def estimate(values):
    x = np.asarray(values, dtype=float)
    if x.ndim != 1 or not x.size or not np.isfinite(x).all():
        raise ValueError("one finite observation per block required")
    rng = np.random.default_rng(PLAN["bootstrap_seed"])
    means = rng.choice(x, (PLAN["bootstrap_replicates"], len(x))).mean(1)
    ci = np.quantile(means, [.025, .975]).tolist()
    return dict(n=len(x), mean=float(x.mean()), ci=ci, positive=int((x > 0).sum()),
                negative=int((x < 0).sum()), ties=int((x == 0).sum()))


def sign(values):
    n = sum(v != 0 for v in values)
    p = sum(v > 0 for v in values)
    return min(1., sum(math.comb(int(n), j) for j in range(min(p, n-p)+1))*2/2**int(n))


def holm(p):
    order = sorted(p, key=p.get)
    out = {}
    running = 0
    for i, k in enumerate(order):
        running = max(running, min(1, p[k]*(len(order)-i)))
        out[k] = running
    return out
