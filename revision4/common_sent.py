"""Post hoc composition check. Shared transmissions are a post-treatment subset."""
import argparse
from pathlib import Path

import numpy as np

from .common import finish, save
from .historical import read, require, check_files
from .verify_long import EVENT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("root","verified","output"):
        parser.add_argument(arg,type=Path)
    args = parser.parse_args()
    check_files(args.root,read(args.root/"inventory.json"))
    check_files(args.verified,read(args.verified/"manifest.json")["outputs"])
    verified = read(args.verified/"blocks.json")
    require(not verified["smoke"],"smoke excluded")
    groups = {}
    for tag, records in verified["valid"].items():
        trace = np.fromfile(args.root/(tag+".trace"),dtype=EVENT)
        def ids(arm, suffix):
            return np.fromfile(args.root/(tag+"-"+arm+"."+suffix),dtype="<u4")
        arms = ["fixed","borrowing"]
        mask = np.zeros(len(trace),dtype=bool)
        mask[np.intersect1d(*(ids(a,"tx") for a in arms))] = True
        diff = []
        for arm in arms:
            ix = ids(arm,"rx")
            rows = trace[ix[mask[ix]]]
            rows = rows[rows["t"] >= 2000000000]
            f = rows["q"]==0
            a = rows["attack"]==1
            b = rows["size"]
            diff.append(np.array([b[~a].sum(),b[a & f].sum(),b[a & ~f].sum(),b[a].sum()],
                                  dtype=float)/30000)
            require(diff[-1][0]<=records[arm]["b"]+1e-9 and
                    diff[-1][-1]<=records[arm]["a"]+1e-9,tag)
        groups.setdefault(tag.split("-scale")[1],[]).append(diff[1]-diff[0])
    result = {}
    for scale, rows in groups.items():
        result[scale] = dict(benign_fastAttack_quarAttack_totalAttack=rows,mean=np.mean(rows,axis=0))
        print(scale,len(rows),result[scale]["mean"])
    args.output.mkdir(parents=True,exist_ok=False)
    save(args.output/"composition.json",result)
    finish(args.output,[args.root/"inventory.json",args.verified/"blocks.json"])


if __name__=="__main__":
    main()
