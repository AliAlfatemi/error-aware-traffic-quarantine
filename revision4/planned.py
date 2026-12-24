"""Reproduce observable MF prefixes without archived measurements. Optionally verify long traces."""
import argparse
from collections import Counter
import hashlib
from pathlib import Path

from experiments import selector_htb as htb
from .common import ROOT, PLAN, finish, save, sha
from .historical import read, require
from .long import EVENT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    parser.add_argument("--long",type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=False)
    cfg = htb.load_selector_htb_config(ROOT/"configs/selector_htb.json")
    base, models, cal = htb.fit_frozen_selectors(cfg)
    save(args.output/"parameters.json",cal)
    groups = PLAN["long_blocks"]
    require([s for group in groups for s in group]==list(cfg.heldout_seeds[:15]),"seeds")
    for scale in cfg.attack_scales:
        events = [hashlib.sha256() for group in groups]
        rows = {}
        for j,seed in enumerate(cfg.heldout_seeds):
            counts = Counter()
            flows = htb.heldout_flows(cfg,base,seed,scale)
            lookup = {f.flow_id:models["multifeature"].decide(f) for f in flows}
            for f in flows:
                counts[f.true_label+"_starts"] += 1
            for e in htb.packet_events(flows,base.duration_s):
                flagged = lookup[e.flow_id].predicted_attack and e.packet_index>=20
                if e.packet_index==20:
                    counts[e.true_label+"_mature"] += 1
                    counts[e.true_label+"_flag"] += int(flagged)
                if e.time_s>=2:
                    label = "early" if e.packet_index<20 else "quar" if flagged else "clear"
                    counts[e.true_label+"_"+label] += e.size_bytes
                if args.long and j<15 and (j%3==0 or e.time_s>=2):
                    events[j//3].update(EVENT.pack(round(e.time_s*1e9)+j%3*10**10,
                        e.size_bytes,e.true_label=="attack",bool(flagged),e.packet_index<20))
            rows[seed] = counts
        if args.long:
            for i, digest in enumerate(events):
                path = args.long/f"block{i}-scale{scale:g}.trace"
                require(digest.hexdigest()==sha(path),path)
        save(args.output/f"prefix-{scale:g}.json",dict(seeds=rows,total=sum(rows.values(),Counter())))
        print(scale,sum(rows.values(),Counter()),flush=True)
    finish(args.output)


if __name__=="__main__":
    main()
