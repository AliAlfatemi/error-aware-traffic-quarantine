"""Observable maturity, matched tail tests, feature subsets and restart cohorts."""
from __future__ import annotations
import argparse
import collections
from dataclasses import replace
from pathlib import Path

import numpy as np
from experiments import coupled_simulation as sim
from experiments import synthetic_ablations as ab
from .common import ROOT, finish, save


def fit_subset(train, cal, cols, cfg):
    """Training-only standardization, class-balanced ridge, calibration-only cutoff."""
    def design(flows):
        keep = [f for f in flows if len(f.iats_s) >= cfg.window_iats]
        x = np.stack([sim.feature_vector(f, cfg.window_iats) for f in keep])
        return x, np.asarray([int(f.true_label == "attack") for f in keep])
    X, y = design(train)
    Z, labels = design(cal)
    mu, sd = X.mean(0), X.std(0, ddof=1)
    sd[sd < 1e-12] = 1
    D = np.column_stack((np.ones(len(y)), ((X-mu)/sd)[:,cols]))
    w = (len(y)/(2*np.bincount(y)[y]))**.5
    R = D*w[:,None]
    B = np.diag([0.]+[cfg.ridge_penalty]*len(cols))
    coef = np.linalg.solve(R.T@R+B, R.T@((2*y-1)*w))
    weights = np.zeros(X.shape[1])
    weights[cols] = coef[1:]
    scores = ((Z-mu)/sd)@weights + coef[0]
    cutoff = sim._calibrate_high_threshold(scores, labels, cfg.calibration_target_flow_fpr)
    return sim.SelectorModel("multifeature", cfg.window_iats,
                             feature_mean=tuple(mu), feature_scale=tuple(sd),
                             coefficients=tuple(weights), intercept=float(coef[0]),
                             score_threshold=cutoff)


def cohort(flows, model, horizon):
    counts = collections.Counter()
    for flow in flows:
        w = model.window_iats
        t = np.asarray(flow.arrival_offsets_s) + flow.start_time_s
        number = int((t < horizon).sum())
        attack = flow.true_label == "attack"
        label = "a" if attack else "b"
        counts[label] += 1
        sizes = flow.packet_sizes_bytes[:number]
        counts[label+"_bytes"] += sum(sizes)
        counts[label+"_provisional"] += sum(sizes[:w])
        if number > w:
            # Truncate before calling the model. This also excludes late maturation.
            prefix = replace(flow, arrival_offsets_s=flow.arrival_offsets_s[:w+1],
                             iats_s=flow.iats_s[:w], packet_sizes_bytes=sizes[:w+1])
            d = model.decide(prefix)
            assert d.mature and d.predicted_attack == model.decide(flow).predicted_attack
            counts[label+"_mature"] += 1
            counts[label+"_flag"] += int(d.predicted_attack)
            if d.predicted_attack:
                counts[label+"_q"] += sum(sizes[w:])
    return counts


def totals(rows):
    c = sum(rows, collections.Counter())
    result = dict(counts=dict(c))
    for key in ["a","b"]:
        result[key] = dict(observed_rate=c[key+"_flag"]/c[key+"_mature"],
                           coverage=c[key+"_mature"]/c[key],
                           provisional=c[key+"_provisional"]/c[key+"_bytes"],
                           quar=c[key+"_q"]/c[key+"_bytes"])
    return result


def restart(seed, base, config):
    flows = sim.generate_flows(seed, "heldout_failure", base, config.failure_attack_scale)
    start, w = config.failure_start_s, base.window_iats
    restore = start+config.failure_downtime_s
    groups = collections.defaultdict(collections.Counter)
    details = []
    for f in flows:
        times = np.asarray(f.arrival_offsets_s)+f.start_time_s
        prior = int(sum(times < start))
        pop = "mature" if prior>w else "partial" if prior else "new"
        g = groups[pop]
        ix = np.flatnonzero((times >= restore) & (times < base.duration_s))
        delay = None
        if not len(ix):
            status = "absent"
        elif len(ix)>w:
            status = "complete"
            delay = times[ix[w]]-restore
        elif sum(times >= restore)>w:
            status = "late"
        else:
            status = "terminal"
        g[status] += 1
        extra = [i for i in ix[:w] if i >= w]
        if f.true_label == "attack":
            g["post_early_packets"] += min(w,len(ix))
            g["extra_routed_attack_bytes"] += sum(f.packet_sizes_bytes[i] for i in extra)
        details.append(dict(id=f.flow_id, truth=f.true_label, prior=prior, population=pop,
                            observed_after=len(ix), status=status, delay_s=delay))
    check = ab.detector_failure_row(seed, "restart_fail_open", config, base)
    assert sum(g["complete"] for g in groups.values()) == check["post_restart_flows_rematured"]
    assert len(flows)-sum(g["absent"] for g in groups.values()) == check["post_restart_flows_seen"]
    assert sum(g["post_early_packets"] for g in groups.values()) == (
        check["reacquisition_attack_fast_packets"]-check["failure_window_attack_fast_packets"])
    assert sum(d["population"]=="mature" for d in details)==check["mature_state_entries_lost_at_restart"]
    return dict(groups=dict(groups), details=details)


def matched_tail(flows, model):
    """Same 21 packets, same packet sizes thereafter. Compress suffix time fivefold."""
    out = collections.Counter()
    for f in flows:
        if f.true_label != "attack" or len(f.iats_s) <= 20:
            continue
        times = np.asarray(f.arrival_offsets_s)
        if times[20]+f.start_time_s >= 12:
            continue
        faster = f.iats_s[:20]+tuple(dt/5 for dt in f.iats_s[20:])
        other = replace(f, iats_s=faster, arrival_offsets_s=tuple(np.r_[0.,np.cumsum(faster)]))
        d, d2 = model.decide(f), model.decide(other)
        assert d.score == d2.score and d.predicted_attack == d2.predicted_attack
        out["eligible"] += 1
        out["missed"] += int(not d.predicted_attack)
        if not d.predicted_attack:
            for name, flow in (("base",f),("faster",other)):
                out[name] += sum(size for t,size in zip(flow.arrival_offsets_s[21:],
                                   flow.packet_sizes_bytes[21:]) if t+f.start_time_s < 12)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    cfg = sim.load_config(ROOT/"configs/coupled_simulation.json")
    config = ab.load_ablation_config()
    models, _ = ab.fit_window_models(config,cfg)
    train = [f for sd in cfg.train_seeds for f in sim.generate_flows(sd,"train",cfg)]
    cal = [f for sd in cfg.calibration_seeds for f in sim.generate_flows(sd,"calibration",cfg)]
    choices = {"timing":[0,1,2,3,4], "size":[5,6], "protocol":[7],
               "no_size":[0,1,2,3,4,7], "no_protocol":list(range(7))}
    fitted = {k:fit_subset(train,cal,ids,cfg) for k,ids in choices.items()}
    for w in config.observation_windows_iats:
        fitted["w"+str(w)] = models[w]["multifeature"]
    save(args.output/"models.json",{k:vars(m) for k,m in fitted.items()})
    counts = collections.defaultdict(list)
    recovery = collections.defaultdict(collections.Counter)
    tail = collections.Counter()
    for seed in cfg.heldout_seeds:
        flows = sim.generate_flows(seed,"heldout",cfg)
        test = {k:cohort(flows,m,cfg.duration_s) for k,m in fitted.items()}
        for k,v in test.items():
            counts[k].append(v)
        rec = restart(seed,cfg,config)
        for pop,stats in rec["groups"].items():
            recovery[pop].update(stats)
        change = matched_tail(flows,fitted["w20"])
        tail.update(change)
        save(args.output/f"seed-{seed}.json",dict(test=test,restart=rec,tail=change))
    save(args.output/"summary.json",dict(models={k:totals(v) for k,v in counts.items()},
                                         recovery=dict(recovery), tail=tail))
    finish(args.output)


if __name__=="__main__":
    main()
