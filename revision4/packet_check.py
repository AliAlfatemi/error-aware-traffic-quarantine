"""Replicate prefix scoring with separate decoding, session tracking and explicit algebra.

Post hoc sensitivity uses TCP/UDP data length for the size features alone.
All rate denominators and outcome bytes remain IPv4 total lengths.
"""
import argparse
from collections import Counter
from pathlib import Path
import statistics

import numpy as np

from .common import PLAN, save, finish
from .historical import read, require
from .packets import packets


def score(times, sizes, udp, parameters):
    dt = np.diff(times)/1e6
    m = statistics.mean(dt)
    var = statistics.variance(dt)
    cv = var**.5 / max(m,1e-12)
    lo, hi = np.percentile(dt,[10,90])
    features = np.r_[np.log(np.maximum([m,var,cv,lo,hi],[1e-12,1e-16,1e-12,1e-12,1e-12])),
                     statistics.mean(sizes)/1500,statistics.stdev(sizes)/1500,int(udp)]
    raw = parameters["intercept"] + sum(c*(x-u)/s for c,x,u,s in
          zip(parameters["coefficients"],features,parameters["feature_mean"],parameters["feature_scale"]))
    return bool(raw >= parameters["score_threshold"])


def recompute(path, params):
    episodes = {}
    g = Counter()
    last = 0
    for ts, buf in packets(path):
        g["records"] += 1
        ip = buf[14:]
        if (buf[12:14]!=bytes([8,0]) or len(ip)<24 or ip[0]//16!=4 or ip[9] not in {6,17}
                or ip[6]&63 or ip[7]):
            continue
        ih = 4*(ip[0]%16)
        n = ip[2]*256+ip[3]
        udp = ip[9]==17
        if ih<20 or n<ih+(8 if udp else 20) or len(ip)<ih+4:
            continue
        if not udp and len(ip)<ih+13:
            raise ValueError("truncated TCP header")
        th = 8 if udp else 4*(ip[ih+12]//16)
        if th<(8 if udp else 20) or th+ih>n:
            g["unusable_lengths"] += 1
            th = n-ih
        key = (ip[9],ip[12:20],ip[ih:ih+4])
        last = max(last,ts)
        rec = episodes.get(key)
        if rec is None or last-rec[0] > 60000000:
            rec = [last,0,[],[],[],False,False]
            episodes[key] = rec
            g["starts"] += 1
        rec[0] = last
        rec[1] += 1
        if rec[1]<=21:
            rec[2].append(last)
            rec[3].append(n)
            rec[4].append(n-ih-th)
            if rec[1]==21:
                rec[5] = score(rec[2],rec[3],udp,params)
                rec[6] = score(rec[2],rec[4],udp,params)
                g["flagged"] += rec[5]
                g["payload_flagged"] += rec[6]
                g["mature"] += 1
        g["packets"] += 1
        g["bytes"] += n
        if rec[1]<21:
            g["provisional_bytes"] += n
        if rec[5]:
            g["quar_bytes"] += n
            g["quar_packets"] += 1
        if rec[6]:
            g["payload_quar_bytes"] += n
    return g


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("inputs","reference","output"):
        parser.add_argument(arg,type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=False)
    mf = read(args.reference/"calibration.json")["model_parameters"]["multifeature"]
    files = []
    for date in PLAN["trace_dates"]:
        source = args.inputs/(date+".pcap")
        result = recompute(source,mf)
        target = args.reference/(date+".json")
        ref = read(target)
        require(result["records"]==ref["capture_packets"],date)
        for key in ("starts","mature","flagged","packets","bytes","provisional_bytes","quar_bytes","quar_packets"):
            require(result[key]==ref["groups"]["all"][key],(date,key,result[key],ref["groups"]["all"][key]))
        save(args.output/target.name,result)
        print(date,result,flush=True)
        files.append(target)
    finish(args.output,files)
