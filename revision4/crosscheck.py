"""Independent checks against retained simulation cells and public flow-table refits."""
import argparse
from collections import Counter
import csv
from pathlib import Path

import numpy as np

from .common import ROOT, save, sha, finish
from .historical import read, require, check_files


def manifest(folder):
    m = read(folder/"manifest.json")
    check_files(ROOT,m["sources"])
    check_files(folder,m["outputs"])


def simulation(controls, original):
    manifest(controls)
    cells, differences = 0,Counter()
    for scale in [.25,.5,1,2,4,8,12]:
        rows = read(controls/f"scale-{scale}.json")
        require(len({r["seed"] for r in rows})==len(rows)==30,scale)
        for row in rows:
            data = read(original/f"heldout_seed_{row['seed']}.json")
            for defense, key in [("capacity_isolated_quarantine","72000"),("shared_quarantine","shared")]:
                matches = [r for r in data["runs"] if r["selector"]=="multifeature" and
                           r["defense"]==defense and r["sweep"]["name"].startswith("attack_scale_")
                           and r["sweep"]["attack_scale"]==scale]
                require(len(matches)==1,(row["seed"],scale,defense,len(matches)))
                old = matches[0]["metrics"]
                new = row["arms"][key]
                for field, endpoint, factor in [("bf","benign_goodput_Bps",.001),
                            ("af","attack_leakage_Bps",.001),("loss","benign_protected_byte_loss_fraction",100),
                            ("miss50","benign_sla_violation_fraction",100),("p99","benign_latency_p99_s",1000),
                            ("offered","offered_measurement_Bps",.001)]:
                    error = abs(new[field]-old[endpoint]*factor)
                    differences[field] = max(differences[field],error)
                    require(error<1e-7,(field,row["seed"],scale,defense,error))
                cells += 1
    grid = read(controls/"grid.json")
    require(len(grid)==len({(g["p"],g["alpha"],g["beta"],g["share"]) for g in grid})==144, "grid")
    error = max(abs(x-y) for g in grid for x,y in zip(g["theory"],g["observed"]))
    require(error<1e-8, error)
    return dict(cells=cells,maximum_errors=differences,max_grid_error=error)


def flow_table(path):
    def entries(folder):
        with (folder/"seed_metrics.csv").open() as f:
            return {(r["split_seed"],r["selector"],r["variant"]):r for r in csv.DictReader(f)}
    rows = entries(path)
    rf = [r for k,r in rows.items() if k[1:] == ("random_forest_reference","full_test")]
    require(len(rf)==30, "split count")
    stats = {}
    for name in ["recall_tpr","equal_exact_group_weighted_recall_tpr","false_positive_rate",
                 "attack_present_family_macro_recall"]:
        stats[name] = np.quantile([100*float(r[name]) for r in rf],[0,.025,.5,.975,1])
    return stats


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence",type=Path)
    parser.add_argument("original_raw",type=Path)
    parser.add_argument("original_groups",type=Path)
    parser.add_argument("refit_groups",type=Path)
    parser.add_argument("output",type=Path)
    args = parser.parse_args()
    result = simulation(args.evidence/"controls",args.original_raw)
    print(result,flush=True)
    manifest(args.evidence/"selector")
    main = args.evidence/"public"
    baseline = ROOT/"results/public_rt_iot2022"
    result["primary_hashes"] = {k:[sha(v/k) for v in [baseline,main]] for k in
                                ["test_predictions.csv","split_manifest.csv"]}
    result["primary_payloads"] = [read(v/"summary.json")["result_payload_sha256"] for v in [baseline,main]]
    result["group_hashes"] = {k:[sha(v/k) for v in [args.original_groups,args.refit_groups]]
                               for k in ["seed_metrics.csv","family_metrics.csv","group_assignments.csv"]}
    result["previous"] = flow_table(args.original_groups)
    result["refit"] = flow_table(args.refit_groups)
    args.output.mkdir(parents=True,exist_ok=False)
    save(args.output/"crosscheck.json",result)
    finish(args.output)
    print(result["primary_payloads"], result["refit"])
