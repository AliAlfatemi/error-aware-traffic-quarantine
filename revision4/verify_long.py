"""Reconstruct delivered bytes by maturity, truth, class and cohort from unique event IDs."""
import argparse
from collections import Counter, defaultdict
from pathlib import Path
import random

import numpy as np

from .common import ROOT, PLAN, sha, save, finish
from .historical import arm, check_files, difference, read, require

EVENT = np.dtype([("t","<u8"),("size","<u2"),("attack","u1"),("q","u1"),("prov","u1")])


def classify(events, indices, record, prefix):
    rows = events[indices]
    c = Counter()
    sizes = Counter()
    for phase, measured in [("measurement",True),("warmup",False)]:
        subset = rows[(rows["t"] >= 2000000000) == measured]
        for a, truth in enumerate(["benign","attack"]):
            for q, path in enumerate(["fast","suspicious"]):
                pick = subset[(subset["attack"]==a)&(subset["q"]==q)]
                key = ":".join([phase,truth,path])
                c[key] = len(pick)
                sizes[key] = int(pick["size"].sum())
    require(c==Counter(record[prefix+"_packet_counts"]) and
            sizes==Counter(record[prefix+"_payload_bytes"]),prefix)
    return rows[rows["t"]>=2000000000]


def inspect(root, tag, tr, scheduler, seeds, scale, digest):
    key = tag+"-"+scheduler
    data = read(root/(key+".json"))
    require(data["trial"]==dict(seed=seeds[0],seeds=seeds,attack_scale=scale,scheduler=scheduler,
            selector="multifeature",pair_id=tag,trial_id=key), key)
    if not data["valid"]:
        return None, data["invalid_reasons"]
    stats = arm(data,30,digest)
    tx,rx = [np.fromfile(root/(key+"."+side),dtype="<u4") for side in ("tx","rx")]
    require(len(tr)==data["sender"]["planned_packets"] and len(tx)==stats["sent"] and
            len(np.unique(tx))==len(tx) and len(np.unique(rx))==len(rx)
            and np.isin(rx,tx).all() and tx.max()<len(tr), key)
    sent = classify(tr,tx,data["sender"],"sent")
    delivered = classify(tr,rx,data["receiver"],"received")
    for rows, prefix in [(sent,"in_"),(delivered,"")]:
        for t,code in enumerate(["b","a"]):
            sub = rows[rows["attack"]==t]
            early = int(sub["size"][sub["prov"]==1].sum())
            late = int(sub["size"][(sub["prov"]==0)&(sub["q"]==0)].sum())
            stats[prefix+code+"early"] = early/30000
            stats[prefix+code+"late"] = late/30000
            require(abs(stats[prefix+code+"f"]-(early+late)/30000)<1e-8,key)
            stats[prefix+code+"10"] = int(sub["size"][sub["t"]<12000000000].sum())/10000
    return stats, []


def verify(root, out, smoke):
    files = read(root/"inventory.json")
    require(set(files)=={p.name for p in root.iterdir()}-{"inventory.json"},"inventory")
    check_files(root,files)
    design = read(root/"design.json")
    check_files(ROOT,design["source"])
    require(design["plan"]==PLAN and design["smoke"] is smoke,"wrong campaign")
    rng = random.Random(PLAN["ordering_seed"])
    blocks = PLAN["long_blocks"]
    pairs = [(i,scale) for i in range(len(blocks)) for scale in PLAN["scales"]]
    rng.shuffle(pairs)
    if smoke:
        pairs = [(0,1)]
    require(design["schedule"]==[[i,s,rng.sample(["fixed","borrowing"],2)] for i,s in pairs],
            "schedule mismatch")
    changes = defaultdict(list)
    exclusions, valid = {}, {}
    for i,scale,order in design["schedule"]:
        tag = f"block{i}-scale{scale:g}"
        path = root/(tag+".trace")
        tr = np.fromfile(path,dtype=EVENT)
        require(path.stat().st_size==len(tr)*13 and np.all(tr["t"][1:]>=tr["t"][:-1])
                and tr["t"][-1]<32000000000 and not np.any(tr["q"] & tr["prov"]),tag)
        arms = {}
        for scheduler in order:
            stats, reasons = inspect(root,tag,tr,scheduler,blocks[i],scale,sha(path))
            if stats is None:
                exclusions[tag+"-"+scheduler] = reasons
            else:
                arms[scheduler] = stats
        if len(arms)<2:
            continue
        x,y = [s["sent"] for s in arms.values()]
        if abs(x-y)>.005*max(x,y):
            exclusions[tag] = ["paired count"]
            continue
        valid[tag] = arms
        changes[str(scale)].append(difference(arms["fixed"],arms["borrowing"]))
    report = {}
    for scale, rows in changes.items():
        report[scale] = {k:dict(n=len(rows),mean=np.mean([r[k] for r in rows]),
                         values=[r[k] for r in rows]) for k in rows[0]}
    out.mkdir(parents=True, exist_ok=False)
    save(out/"blocks.json",dict(smoke=smoke,valid=valid,exclusions=exclusions,changes=report))
    finish(out,[root/"inventory.json"])
    print("verified",len(valid),"pairs",exclusions)


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root",type=Path)
    parser.add_argument("output",type=Path)
    parser.add_argument("--smoke",action="store_true")
    args = parser.parse_args()
    verify(args.root,args.output,args.smoke)
