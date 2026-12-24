"""Verify retained campaigns, reconstruct routing at the cutoff and re-estimate contrasts."""
import argparse
import collections
import csv
import json
import math
from pathlib import Path

import numpy as np
from experiments import selector_htb as sim
from experiments.selector_htb_analysis import decode_uint64, trial_metrics
from .common import ROOT, estimate, finish, holm, save, sha, sign


def require(condition, message):
    if not condition:
        raise ValueError(str(message))


def distinct(items):
    require(len(items) == len(dict(items)), "duplicate key")
    return dict(items)


def read(path):
    def reject(token):
        raise ValueError(token)
    return json.loads(path.read_text(), object_pairs_hook=distinct, parse_constant=reject)


def check_files(directory, hashes):
    for key, digest in hashes.items():
        path = directory / key
        require(path.resolve().is_relative_to(directory.resolve()) and not path.is_symlink()
                and sha(path) == digest, key)


def arm(record, duration, digest):
    t = record["trial"]
    tx, rx = record["sender"], record["receiver"]
    require(tx["trace"]["trace_sha256"] == digest and record["valid"] and
            not record["invalid_reasons"] and record["packet_conservation"]["exact"] and
            not any(record["tc_validation"].values()), t)
    require(not any(rx[k] for k in ("duplicate_packets", "malformed_packets",
                "socket_rxq_overflow_drops","wrong_peer_packets")) and
            not rx["udp_counter_delta"]["InErrors"], t)
    require(tx["missed_schedule_fraction"] <= .01 and tx["send_lateness_p99_ns"] <= 2000000
            and tx["sent_packets"] == sum(tx["sent_packet_counts"].values())
            == tx["planned_packets"]-sum(tx["skipped_packet_counts"].values()), t)
    classes = record["tc_after"]["records"]
    root = next(q for q in classes["qdisc"] if q["kind"] == "htb")
    require(root["packets"] == sum(rx["received_packet_counts"].values()) and
            root["bytes"] == sum(rx["received_payload_bytes"].values())+42*root["packets"], t)
    for label, handle, res in [("fast","1:10",5600000), ("suspicious","1:20",2400000)]:
        c = next(q for q in classes["class"] if q["handle"] == handle)
        leaf = next(q for q in classes["qdisc"] if q.get("parent") == handle)
        require(c["rate"] == res and c["ceil"] == (res if t["scheduler"]=="fixed" else 8000000)
                and leaf["options"]["limit"] == res//50 and c["burst"] == c["cburst"] == 91392
                and c["quantum"] == 200000, (t, c))
        n = record["packet_conservation"]["by_class"][label]
        require(n["filter_success"] == n["sender_packets"] ==
                n["leaf_dropped_packets"]+n["leaf_transmitted_packets"] ==
                sum(v for k,v in tx["sent_packet_counts"].items() if k.endswith(label)), t)
        require(n["receiver_packets"] == n["leaf_transmitted_packets"] == c["stats"]["packets"]
                == sum(v for k,v in rx["received_packet_counts"].items() if k.endswith(label)), t)
    def sums(table, who="", path=""):
        return sum(v for k,v in table.items()
                   if k.startswith("measurement:"+who) and k.endswith(path))
    stats = {}
    for obj, name, prefix in [(tx,"sent","in_"),(rx,"received","")]:
        data, cnt = obj[name+"_payload_bytes"], obj[name+"_packet_counts"]
        for code, who, path in [("b","benign",""), ("bf","benign","fast"),
                                ("af","attack","fast"), ("aq","attack","suspicious"),
                                ("a","attack","")]:
            stats[prefix+code] = sums(data,who,path)/(duration*1000)
        stats[prefix+"qdisc"] = (sums(data)+42*sums(cnt))/(duration*1e6)
    lat = []
    for key, samples in rx["latency_by_truth_and_class"].items():
        data = decode_uint64(samples["samples"])
        require(len(data) == rx["received_packet_counts"][key], t)
        if key.startswith("measurement:benign:"):
            lat.extend(data)
    stats["p99"] = sorted(lat)[math.ceil(.99*len(lat))-1]/1e6
    cross = trial_metrics(record, duration)
    require(len(lat) == sums(rx["received_packet_counts"],"benign")
            and stats["p99"] == cross["benign_latency_p99_ms"]
            and math.isclose(stats["a"]*1000,cross["attack_total_service_Bps"]), t)
    stats.update(sent=tx["sent_packets"], skipped=sum(tx["skipped_packet_counts"].values()),
                 skip_fraction=tx["missed_schedule_fraction"], late=tx["send_lateness_p99_ns"])
    return stats


def difference(left, right):
    require(left.keys()==right.keys(), "schema")
    return {k:right[k]-v for k,v in left.items()}


def summarize(pairs):
    def mean(rows):
        return {k:float(np.mean([r[k] for r in rows])) for k in rows[0]}
    changes = [difference(p["fixed"],p["borrowing"]) for p in pairs]
    return {**{a:mean([p[a] for p in pairs]) for a in ("fixed","borrowing")},
            "change":{k:estimate([r[k] for r in changes]) for k in changes[0]}}


def smooth(F,Q):
    return np.minimum(F+Q,8)-np.minimum(F,5.6)-np.minimum(Q,2.4)


def replay(h, out):
    seal = h/"sealed_manifest.json"
    public = read(ROOT/"provenance/selector_htb_seal_record.json")
    require(sha(seal)==public["campaign_seal"]["sha256"], seal)
    hashes = read(seal)["files"]
    require({str(p.relative_to(h)) for p in h.rglob("*") if p.is_file()} ==
            set(hashes)|{seal.name}, "unexpected or missing input")
    check_files(h, hashes)
    check_files(ROOT, public["source_files_reverified"])
    cfg = sim.load_selector_htb_config(ROOT/"configs/selector_htb.json")
    base, models, cal = sim.fit_frozen_selectors(cfg)
    require(math.isclose(cal["model_parameters"]["multifeature"]["score_threshold"],
                         read(h/"calibration.json")["model_parameters"]["multifeature"]["score_threshold"],
                         abs_tol=1e-12), "calibration")
    plan = {t["trial_id"]:t for t in read(h/"plan.json")["executed_trials"]}
    original = {p["pair_id"]:p for p in read(h.parent/"authoritative_v1_analysis/paired_effects.json")}
    require(len(plan)==360 and len(original)==180, "incomplete")
    results, deltas, diagnostics = {}, {}, collections.Counter()
    for scale in cfg.attack_scales:
        groups = collections.defaultdict(list)
        counts = collections.Counter()
        bins_by_seed = []
        for sd in cfg.heldout_seeds:
            flows = sim.heldout_flows(cfg,base,sd,scale)
            events = sim.packet_events(flows,base.duration_s)
            for name in cfg.selectors:
                ds = {f.flow_id:models[name].decide(f) for f in flows}
                rows = sim.build_replay_events(flows,events,ds,20)
                digest = sim.canonical_sha256([[i.offset_ns,i.flow_id,i.packet_index,i.size_bytes,
                      i.true_label,i.family,i.traffic_class,i.provisional] for i in rows])
                if name == "multifeature":
                    bins = np.zeros((100,2))
                    for f in flows:
                        d = ds[f.flow_id]
                        key = f.true_label[0]
                        counts[key+"all"] += 1
                        if d.mature:
                            counts[key+"eventual"] += 1
                            counts[key+"eventual_flag"] += int(d.predicted_attack)
                            if f.start_time_s+f.arrival_offsets_s[20] < 12:
                                counts[key+"observed"] += 1
                                counts[key+"flag"] += int(d.predicted_attack)
                    for e in rows:
                        if e.offset_ns >= 2000000000:
                            k = e.true_label[0]+("p" if e.provisional else e.traffic_class[0])
                            counts[k] += e.size_bytes
                            bins[(e.offset_ns-2000000000)//100000000,int(e.traffic_class=="suspicious")] += (42+e.size_bytes)/1e5
                    F,Q = bins.T
                    bins_by_seed.append([F.mean(),Q.mean(),smooth(F.mean(),Q.mean()),
                                         smooth(F,Q).mean(),np.mean((F>5.6)&(Q>2.4)),
                                         np.mean((F<5.6)&(Q<2.4))])
                pair = f"seed{sd}_scale{scale:g}_{name}"
                metrics = {}
                for scheduler in ["fixed","borrowing"]:
                    key = pair+"_"+scheduler
                    a = read(h/f"raw/{key}.json")
                    require(a["trial"]==plan.pop(key), key)
                    stats = arm(a,10,digest)
                    diagnostics["skipped"] += stats["skipped"]
                    diagnostics["affected"] += int(stats["skipped"]>0)
                    metrics[scheduler] = stats
                x,y = [p["sent"] for p in metrics.values()]
                require(abs(x-y)/max(x,y)<=.005, pair)
                diagnostics["unequal"] += int(x!=y)
                d = difference(*metrics.values())
                baseline = original.pop(pair)["effects"]
                for label, col in zip(["b","af","a","p99"],["benign_goodput_Bps",
                     "attack_fast_leakage_Bps","attack_total_service_Bps","benign_latency_p99_ms"]):
                    require(abs(d[label]*(1 if label=="p99" else 1000)-baseline[col])<1e-6, pair)
                groups[name].append(dict(seed=sd,**metrics))
                deltas[name,scale,sd] = d
        save(out/f"scale-{scale:g}.json",dict(groups=groups,bins=bins_by_seed))
        mf = [deltas["multifeature",scale,sd] for sd in cfg.heldout_seeds]
        relative = [difference(deltas["oracle",scale,sd],deltas["multifeature",scale,sd])
                    for sd in cfg.heldout_seeds]
        boot = np.random.default_rng(325).choice([[m["af"],m["b"]] for m in mf],
                                                size=(10000,len(mf))).mean(1)
        ratio = np.quantile(boot[:,0]/boot[:,1],[.025,.975]) if np.all(boot[:,1]>0) else None
        results[str(scale)] = dict(counts=counts,temporal=np.mean(bins_by_seed,0),
            ratio_ci=ratio,interaction={k:estimate([d[k] for d in relative]) for k in ["a","b","af"]},
            **{k:summarize(v) for k,v in groups.items()})
        print("verified", scale, flush=True)
    require(not original and not plan, "unmatched pair")
    primary = holm({k:sign([deltas["multifeature",4,s][k] for s in cfg.heldout_seeds])
                    for k in ["b","af","p99"]})
    save(out/"replay.json",dict(groups=results,diagnostics=diagnostics,holm=primary))


def study_c(d, out):
    src = d/"source_hashes.json"
    require(sha(src)==sha(ROOT/"provenance/study_c_source_manifest.json"),src)
    check_files(ROOT,{x["path"]:x["sha256"] for x in read(src)})
    inventory = read(d/"campaign_inventory.json")["files"]
    require(len(inventory)==168, "Study C inventory")
    check_files(d,{x["path"]:x["sha256"] for x in inventory})
    with open(d/"analysis/paired_effects.csv") as f:
        original = {x["pair_id"]:x for x in csv.DictReader(f)}
    require(len(original)==80,"Study C pairs")
    paired = collections.defaultdict(dict)
    for path in (d/"raw").glob("*.json"):
        rec = read(path)
        t = rec["trial"]
        pair, arm_id, dt = t["pair_id"],t["arm_id"],t["measurement_s"]
        require(rec["valid"] and not rec["counter_reconciliation_errors"]
                and not rec["tc_live_validation_errors"] and arm_id not in paired[pair],pair)
        rx = rec["processes"]["receiver"]["final_record"]["counts_by_arrival_window"]["measurement"]
        tx = rec["processes"]["benign_sender"]["final_record"]
        rtt = sorted(tx["measurement_rtt_ns"])
        values = [rx["benign_bytes"]/dt,rtt[math.ceil(len(rtt)*.99)-1]/1e6,rx["suspicious_bytes"]/dt]
        for v,col in zip(values,["benign_goodput_Bps","benign_rtt_p99_ms","suspicious_service_Bps"]):
            require(abs(v-float(original[pair][arm_id+"_"+col]))<1e-5,pair)
        paired[pair][arm_id] = (t["schedule_identity_sha256"],dict(b=values[0],p99=values[1],
               a=values[2],loss=100*rec["validity_evidence"]["probe_delivery"]["loss_fraction"]))
    by = collections.defaultdict(list)
    for key, info in original.items():
        x,y = paired[key]["B3"],paired[key]["B5"]
        require(x[0]==y[0],key)
        group = "/".join(info[i] for i in ["analysis_family","regime","fast_reservation_fraction","measurement_s"])
        by[group].append(dict(fixed=x[1],borrowing=y[1]))
    save(out/"immediate.json",{g:summarize(v) for g,v in by.items()})


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ["selector_dir","immediate_dir","output"]:
        parser.add_argument(arg,type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=False)
    study_c(args.immediate_dir,args.output)
    replay(args.selector_dir,args.output)
    finish(args.output,[args.selector_dir/"sealed_manifest.json",args.immediate_dir/"campaign_inventory.json"])
