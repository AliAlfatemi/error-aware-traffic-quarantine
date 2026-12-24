"""Finite byte queues, matched policy controls and a constant-rate packet benchmark."""
import argparse
import collections
import itertools
from dataclasses import dataclass, replace
from pathlib import Path

import numpy as np
from experiments import coupled_simulation as sim
from .common import PLAN, ROOT, estimate, finish, save


@dataclass(frozen=True)
class Packet:
    at: float
    size: int
    attack: bool
    quar: bool
    provisional: bool


class FIFO:
    def __init__(self, rate, limit):
        self.rate, self.limit = rate, limit
        self.pending = collections.deque()
        self.bytes = self.peak = 0
        self.end = 0.

    def offer(self, event):
        while self.pending and self.pending[0][0] <= event.at:
            self.bytes -= self.pending.popleft()[1]
        if self.bytes + event.size > self.limit:
            return None
        self.end = max(event.at, self.end) + event.size/self.rate
        self.pending.append((self.end, event.size))
        self.bytes += event.size
        self.peak = max(self.peak, self.bytes)
        return self.end


def serial(events, policy, fast_buffer, root, fast_rate, budget):
    """All completions are returned, including packets that drain after the window."""
    shared = FIFO(root, budget)
    paths = [FIFO(fast_rate, fast_buffer), FIFO(root-fast_rate, budget-fast_buffer)]
    for event in events:
        if policy == "fixed":
            queue = paths[int(event.quar)]
        elif policy in ("drop_full", "drop_fast") and event.quar:
            yield event, None
            continue
        else:
            queue = paths[0] if policy == "drop_fast" else shared
        yield event, queue.offer(event)


def drr(events, limits, rate, quantum, cap=None):
    """Two nonpreemptive DRR classes. Optional QUAR pacing enforces a one-packet burst."""
    pending = [collections.deque(), collections.deque()]
    occupancy = [0, 0]
    deficit = [0, 0]
    current = 0
    in_visit = False
    free = eligible = 0.
    inflight = None
    i = 0
    while i < len(events) or inflight or any(pending):
        arrival = events[i].at if i < len(events) else float("inf")
        if inflight is not None and free <= arrival:
            occupancy[int(inflight.quar)] -= inflight.size
            yield inflight, free
            inflight = None
            continue
        if inflight is None and any(pending):
            start = free if pending[0] else max(free, eligible)
            if start <= arrival:
                while True:
                    k = current
                    if not pending[k] or (k == 1 and eligible > start):
                        if not pending[k]:
                            deficit[k] = 0
                        current, in_visit = 1-k, False
                        continue
                    if not in_visit:
                        deficit[k] += quantum[k]
                        in_visit = True
                    if pending[k][0].size > deficit[k]:
                        current, in_visit = 1-k, False
                        continue
                    inflight = pending[k].popleft()
                    deficit[k] -= inflight.size
                    free = start + inflight.size/rate
                    if k == 1 and cap:
                        eligible = start + inflight.size/cap
                    if not pending[k]:
                        deficit[k] = 0
                        current, in_visit = 1-k, False
                    break
                continue
        e = events[i]
        i += 1
        k = int(e.quar)
        if occupancy[k] + e.size > limits[k]:
            yield e, None
        else:
            pending[k].append(e)
            occupancy[k] += e.size
        if inflight is None:
            free = max(free, arrival)
    assert occupancy == [0, 0]


def measure(events, policy, buffer=72000, root=138000, fast=110000, budget=96000):
    if policy in ("drr", "paced"):
        records = drr(events, [buffer, budget-buffer], root, [5500, 1400],
                      root-fast if policy == "paced" else None)
    else:
        records = serial(events, policy, buffer, root, fast, budget)
    data = collections.Counter()
    lat = []
    for e, end in records:
        data["events"] += 1
        data["bytes"] += e.size
        data["dropped" if end is None else "served"] += e.size
        if e.at >= 2:
            data["offered"] += e.size
            if not e.attack:
                data["benign_offer"] += e.size
                data["benign_packets"] += 1
                if end is not None and not e.quar:
                    data["protected_benign"] += e.size
                    lat.append(end + .002-e.at)
                    data["ontime"] += lat[-1] <= .050
        if end is not None and 2 <= end < 12:
            key = ("a" if e.attack else "b") + ("q" if e.quar else "f")
            data[key] += e.size
            if e.attack and e.provisional:
                data["early"] += e.size
    assert data["events"] == len(events) and data["bytes"] == sum(e.size for e in events)
    assert data["dropped"] + data["served"] == data["bytes"]
    assert lat and data["benign_offer"]
    return {**{k: data[k]/10000 for k in ("bf","bq","af","aq","early")},
            "atotal": (data["af"]+data["aq"])/10000,
            "loss": 100*(1-data["protected_benign"]/data["benign_offer"]),
            "miss50": 100*(1-data["ontime"]/data["benign_packets"]),
            "p99": float(np.quantile(lat, .99))*1000,
            "offered": data["offered"]/10000, "dropped_bytes": data["dropped"]}


def sources(seed, scale, cfg, model):
    small = scale == "sparse"
    base = replace(cfg, flows_per_family=1) if small else cfg
    flows = sim.generate_benign_flows(seed, "heldout", base)
    if scale != "benign":
        flows.extend(sim.generate_attack_flows(seed, "heldout", base, .25 if small else scale))
    decisions = {f.flow_id: model.decide(f).predicted_attack for f in flows}
    events = sim.packet_events(flows, cfg.duration_s)
    rows = [Packet(e.time_s, e.size_bytes, e.true_label == "attack",
                   e.packet_index >= 20 and decisions[e.flow_id], e.packet_index < 20)
            for e in events]
    return rows


def packet_grid():
    """Independent discrete jumps, exact quotas each second. Rates in 1000 B packets/s."""
    output = []
    for p, alpha, beta in itertools.product(PLAN["provisional"], PLAN["false_positive"], PLAN["miss"]):
        # 400 benign, 800 attack. Phase offset avoids simultaneous arrivals.
        cycle = []
        for attack, count, shift in [(False,400,.25), (True,800,.75)]:
            nprov = round(count*p) if attack else 0
            nerror = round((count-nprov)*(beta if attack else alpha))
            mature = count-nprov
            j = 0
            for i in range(count):
                early = (i+1)*nprov//count > i*nprov//count
                if not early:
                    error = (j+1)*nerror//mature > j*nerror//mature
                    j += 1
                q = False if early else bool(attack) != error
                cycle.append(Packet((i+shift)/count, 1000, attack, q, early))
        cycle.sort(key=lambda e:e.at)
        packets = [replace(e, at=e.at+s) for s in range(12) for e in cycle]
        F = 400*(1-alpha) + 800*(p+(1-p)*beta)
        Q = 1200-F
        assert abs(sum(not e.quar for e in cycle)-F) < 1e-8
        for share in PLAN["reservations"]:
            f = round(1000*share)
            q = 1000-f
            streams = [serial(packets, "fixed", 100*f, 1000000, 1000*f, 100000),
                       drr(packets, [100*f, 100*q], 1000000, [f*10, q*10])]
            service = [sum(t is not None and 2 <= t < 12 for _,t in it)/10 for it in streams]
            pred = [min(f,F)+min(q,Q),min(F+Q,1000)]
            output.append(dict(p=p, alpha=alpha, beta=beta, share=share, F=F, Q=Q,
                               theory=pred, observed=service,
                               error=service[1]-service[0]-pred[1]+pred[0]))
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    cfg = sim.load_config(ROOT / "configs/coupled_simulation.json")
    def fit(split, seeds):
        return [f for sd in seeds for f in sim.generate_flows(sd, split, cfg)]
    models, cal = sim.fit_selectors(fit("train", cfg.train_seeds),
                                    fit("calibration", cfg.calibration_seeds), cfg)
    save(args.output/"calibration.json", cal)
    out = {}
    for scale in ["benign","sparse",*PLAN["simulation_loads"]]:
        raw = []
        for seed in cfg.heldout_seeds:
            events = sources(seed, scale, cfg, models["multifeature"])
            row = {k: measure(events, k) for k in ["shared","drop_fast","drop_full","drr","paced"]}
            row["fifo"] = measure([replace(e,quar=False) for e in events],"shared")
            for limit in PLAN["buffers"]:
                row[str(limit)] = measure(events,"fixed",limit)
            for metric in ["bf","af","p99","loss","miss50"]:
                assert row["72000"][metric] == row["drop_fast"][metric]
            assert abs(row["shared"]["atotal"]-row["fifo"]["af"]) < 1e-7
            raw.append(dict(seed=seed, arms=row))
        save(args.output/f"scale-{scale}.json",raw)
        summary = {}
        for arm in raw[0]["arms"]:
            summary[arm] = {metric: float(np.mean([v["arms"][arm][metric] for v in raw]))
                            for metric in raw[0]["arms"][arm]}
        for arm in ["72000","76522","drop_full","drr","paced"]:
            summary[arm+"-shared"] = {
                k:estimate([v["arms"][arm][k]-v["arms"]["shared"][k] for v in raw])
                for k in ["bf","af","p99","atotal","loss","miss50"]}
        out[str(scale)] = summary
        print("validated",scale,flush=True)
    save(args.output/"means.json",out)
    grid = packet_grid()
    assert len(grid)==144
    save(args.output/"grid.json",grid)
    finish(args.output)


if __name__ == "__main__":
    main()
