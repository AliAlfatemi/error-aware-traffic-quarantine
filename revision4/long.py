"""Thirty-second sensitivity. Reuse the original isolated protocol in a separate process."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import platform
import random
import struct
import sys
from array import array
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from experiments import selector_htb as sel
from testbed import run_selector_htb as runner
from testbed import selector_htb_traffic as wire

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "configs/selector_htb.json"
PLAN = json.loads((ROOT / "revision4/plan.json").read_text())
EVENT = struct.Struct("<QHBBB")  # ns, UDP payload, attack, QUAR, provisional
DURATION = 32.0


def build(path, seeds, scale, cfg, base, models):
    """One initial warm-up. Subsequent 10 s segments carry native 2 s histories."""
    with path.open("xb") as target:
        for j, seed in enumerate(seeds):
            rows, _ = sel.replay_trace(cfg, base, models, seed, scale, "multifeature")
            for e in rows:
                if j and e.offset_ns < 2_000_000_000:
                    continue
                target.write(EVENT.pack(e.offset_ns + j * 10_000_000_000,
                                        e.size_bytes, e.true_label == "attack",
                                        e.traffic_class == "suspicious", e.provisional))


def read_events(*args):
    payload = Path(os.environ["CIQ_TRACE"]).read_bytes()
    data = [SimpleNamespace(offset_ns=t, size_bytes=b, true_label="attack" if a else "benign",
                            traffic_class="suspicious" if q else "fast", provisional=bool(p))
            for t, b, a, q, p in EVENT.iter_unpack(payload)]
    return data, {"trace_sha256": hashlib.sha256(payload).hexdigest(),
                  "packet_count": len(data), "format": EVENT.format}


def traffic():
    # Process-local adapters keep the archived transport and pacing implementation intact.
    wire.replay_trace = read_events
    ids = array("I")
    if sys.argv[1] == "receiver":
        parse = wire.parse_payload

        def track(payload):
            item = parse(payload)
            if item is not None:
                ids.append(item["trace_index"])
            return item

        wire.parse_payload = track
        name = "rx"
    else:
        pack = wire.make_payload

        def track(size, traffic_class, true_label, phase, index, planned_ns, sent_ns):
            ids.append(index)
            return pack(size, traffic_class, true_label, phase, index, planned_ns, sent_ns)

        wire.make_payload = track
        name = "tx"
    wire.main()
    if sys.byteorder != "little":
        ids.byteswap()
    with open(os.environ["CIQ_INDICES"] + "." + name, "xb") as dest:
        ids.tofile(dest)


def campaign(args):
    runner.assert_outer_isolation()
    cfg = sel.load_selector_htb_config(CONFIG)
    base, models, cal = sel.fit_frozen_selectors(cfg)
    dest = args.out.resolve()
    dest.mkdir(parents=True, exist_ok=False)
    tc = str(args.tc.resolve())
    rng = random.Random(PLAN["ordering_seed"])
    pairs = [(i, scale) for i in range(len(PLAN["long_blocks"])) for scale in PLAN["scales"]]
    rng.shuffle(pairs)
    if args.smoke:
        pairs = [(0, 1)]
    schedule = [(i, scale, rng.sample(["fixed", "borrowing"], 2)) for i, scale in pairs]
    runner.TRAFFIC_MODULE = "revision4.long"
    runner._CONFIG_PATH = CONFIG
    runner.replay_trace = read_events
    cpus = runner.choose_cpu_ids()
    inputs = [CONFIG, ROOT / "configs/coupled_simulation.json", ROOT / "revision4/plan.json",
              Path(__file__), Path(sel.__file__), Path(wire.__file__), Path(runner.__file__),
              ROOT / "experiments/coupled_simulation.py", ROOT / "revision4/PROTOCOL.md"]
    sel.write_new_json(dest / "design.json", {
        "plan": PLAN, "schedule": schedule, "smoke": args.smoke, "calibration": cal,
        "kernel": platform.release(), "python": sys.version, "cpus": cpus,
        "source": {str(p.relative_to(ROOT)): sel.file_sha256(p) for p in inputs},
        "tc": sel.file_sha256(Path(tc)), "started": runner.utc_now()})
    anchor, pid = runner.start_client_anchor()
    try:
        sel.write_new_json(dest / "topology.json", runner.configure_topology(cfg, pid))
        for i, scale, order in schedule:
            tag = f"block{i}-scale{scale:g}"
            seeds = PLAN["long_blocks"][i]
            path = dest / (tag + ".trace")
            build(path, seeds, scale, cfg, base, models)
            os.environ["CIQ_TRACE"] = str(path)
            for arm in order:
                name = tag + "-" + arm
                print(runner.utc_now(), name, flush=True)
                os.environ["CIQ_INDICES"] = str(dest / name)
                tr = dict(seed=seeds[0], seeds=seeds, attack_scale=scale,
                          scheduler=arm, selector="multifeature", pair_id=tag, trial_id=name)
                record = runner.run_trial(cfg, replace(base, duration_s=DURATION),
                                          models, tr, tc, pid, cpus)
                sel.write_new_json(dest / (name + ".json"), record)
                print(name, record["valid"], record["invalid_reasons"], flush=True)
    finally:
        runner.stop_anchor(anchor, pid)
    sel.write_new_json(dest / "inventory.json",
                       {p.name: sel.file_sha256(p) for p in sorted(dest.iterdir())})


if __name__ == "__main__":
    if sys.argv[1:2] in (["sender"], ["receiver"]):
        traffic()
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--out", type=Path, required=True)
        parser.add_argument("--tc", type=Path, required=True)
        parser.add_argument("--smoke", action="store_true")
        campaign(parser.parse_args())
