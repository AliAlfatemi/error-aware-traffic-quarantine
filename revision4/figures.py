"""Draw the five quantitative figures from verified outputs. No experiments are launched."""
import argparse
from collections import defaultdict
import csv
import hashlib
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
import numpy as np


INK, GREEN, RUST, PURPLE = "#202126", "#007665", "#B74512", "#714588"
GRAY, LIGHT = "#525860", "#D2D4D5"
SCALES = [.25, 1., 4.]
WIDTH = 516  # points, full two-column width
plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 7.6, "pdf.fonttype": 42,
    "axes.edgecolor": GRAY, "axes.linewidth": .6, "axes.labelcolor": INK,
    "xtick.color": INK, "ytick.color": INK, "text.color": INK, "lines.linewidth": 1.25,
    "lines.markersize": 4.1, "legend.frameon": False, "legend.fontsize": 7.3,
    "xtick.labelsize": 7.2, "ytick.labelsize": 7.2, "axes.labelsize": 7.4,
    "axes.titleweight": "bold", "axes.titlesize": 8.0, "pdf.compression": 9,
    "hatch.linewidth": .58, "path.simplify": False,
})


def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def read(path):
    return json.loads(path.read_text())


def check(ok, key):
    if not ok:
        raise ValueError(str(key))


def close(x, y):
    np.testing.assert_allclose(x, y, rtol=1e-10, atol=1e-9)


def interval(x):
    check(len(x) == 30, "expected 30 paired seeds")
    x = np.array(x)
    means = np.random.default_rng(48211).choice(x, (10000, len(x))).mean(1)
    return [float(x.mean()), *np.quantile(means, [.025, .975]).tolist()]


def panels(titles, height=126, bottom=38, top=20, left=28, right=7, gap=37):
    fig = plt.figure(figsize=(WIDTH/72, height/72))
    width = (WIDTH-left-right-(len(titles)-1)*gap)/len(titles)
    axes = []
    for j, title in enumerate(titles):
        x = left+j*(width+gap)
        ax = fig.add_axes([x/WIDTH, bottom/height, width/WIDTH, (height-top-bottom)/height])
        ax.set_axisbelow(True)
        ax.spines[["top", "right"]].set_visible(False)
        ax.tick_params(length=2.1, width=.6, pad=2)
        ax.grid(axis="y", color=LIGHT, linewidth=.44)
        ax.set_title(f"({chr(97+j)})  {title}", pad=5.0)
        axes.append(ax)
    return fig, axes


def save(fig, out, key):
    fig.savefig(out/(key+".pdf"), metadata={"CreationDate": None, "ModDate": None,
                "Title": key, "Creator": "revision4.figures"})
    plt.close(fig)


def keyline(label, color, marker, ls="-", open_marker=False):
    return Line2D([], [], marker=marker, color=color, ls=ls, label=label,
                  markerfacecolor="white" if open_marker else color)


def legend(fig, handles, num=None):
    fig.legend(handles=handles, loc="lower center", ncol=num or len(handles),
               borderaxespad=0, borderpad=.3, handletextpad=.55, columnspacing=1.7,
               handlelength=2.05, bbox_to_anchor=(.5, .005))


def err(ax, x, stats, color, marker="o", ls="none", hollow=False):
    v, lo, hi = np.array(stats).T
    ax.errorbar(x, v, yerr=[v-lo, hi-v], color=color, marker=marker, linestyle=ls,
                capsize=2.9, capthick=1, elinewidth=1.1, markersize=3.25,
                markerfacecolor="white" if hollow else color, markeredgewidth=.9, zorder=4)


def selector(ev, csv_path, out):
    models = read(ev/"selector/summary.json")["models"]
    windows = [4, 8, 12, 20, 32, 40]
    curves = []
    for w in windows:
        z = models[f"w{w}"]["counts"]
        curves.append([100*z["a_mature"]/z["a"], 100*z["a_flag"]/z["a_mature"],
                       100*z["a_q"]/z["a_bytes"]])
    caps = []
    for date in ["18-05-28", "18-06-01", "18-06-02"]:
        d = read(ev/"packets"/(date+".json"))["groups"]["all"]
        close(d["bytes"], sum(d[k+"_bytes"] for k in ["provisional", "fast", "quar"]))
        caps.append([100*d["mature"]/d["starts"], 100*d["quar_bytes"]/d["bytes"]])
    with csv_path.open() as src:
        rows = [r for r in csv.DictReader(src) if r["selector"] == "random_forest_reference"
                and r["variant"] == "full_test"]
    check(len(rows) == len({r["split_seed"] for r in rows}) == 30, "RF splits")
    pts = sorted([(100*float(r["recall_tpr"]), 100*float(r["equal_exact_group_weighted_recall_tpr"]))
                  for r in rows])
    fig, (a, b, c) = panels(["Synthetic attack (%)", "Capture traffic (%)", "RT-IoT2022 recall (%)"],
                             height=129, gap=36, bottom=42)
    for ax in (a, b, c):
        ax.set_ylim(-2, 105)
        ax.set_yticks([0, 25, 50, 75, 100])
    for y, color, marker, style in zip(np.array(curves).T, [INK, PURPLE, GREEN],
                                       ["s", "^", "o"], ["--", ":", "-"]):
        a.plot(windows, y, color=color, marker=marker, ls=style, markersize=3.75)
    a.set_xticks(windows)
    a.set_xlim(2, 42)
    a.set_xlabel("IATs required", labelpad=1.5)
    for i, (m, q) in enumerate(caps):
        b.plot([i, i], [m, q], lw=1.2, color="#91969B")
        b.plot(i, m, "s", color=INK)
        b.plot(i, q, "o", color=GREEN)
        b.text(i, q+5, f"{q:.1f}", ha="center", va="bottom", fontsize=7.1)
        b.text(i, m+5, f"{m:.1f}", ha="center", va="bottom", fontsize=7.1,
               bbox=dict(facecolor="white", edgecolor="none", pad=.4))
    b.set_xlim(-.45, 2.45)
    b.set_xticks(range(3), ["May 28", "June 1", "June 2"])
    b.set_xlabel("Capture day", labelpad=1.5)
    byrow, bygroup = np.array(pts).T
    c.vlines(range(1, 31), byrow, bygroup, color="#8B8E93", linewidth=.75)
    c.scatter(range(1, 31), byrow, color=RUST, s=10, marker="D", lw=0, zorder=3)
    c.scatter(range(1, 31), bygroup, edgecolor=INK, facecolor="white", s=10,
              marker="o", lw=.85, zorder=4)
    c.set_xlim(0, 31)
    c.set_xticks([1, 10, 20, 30])
    c.set_xlabel("Split rank by row recall", labelpad=1.5)
    legend(fig, [keyline("Flows reaching decision", INK, "s", "--"), keyline("Recall at decision", PURPLE, "^", ":"),
                 keyline("QUAR bytes", GREEN, "o"), keyline("By row", RUST, "D", "none"),
                 keyline("Equal group", INK, "o", "none", True)])
    save(fig, out, "selector")
    return dict(windows=windows, synthetic=curves, capture=caps, split_pairs=pts)


def controls(ev, out):
    base = ev/"controls"
    means = read(base/"means.json")
    keys = ["bf", "atotal", "miss50"]
    scales = [.0625, .125, .25, .5, 1, 2, 4, 8, 12]
    stats = defaultdict(list)
    for s in scales:
        rows = read(base/f"scale-{s}.json")
        for key in keys:
            result = interval([r["arms"]["76522"][key]-r["arms"]["shared"][key] for r in rows])
            ref = means[str(s)]["76522-shared"][key]
            close(result, [ref["mean"], *ref["ci"]])
            stats[key].append(result)
    buf = [48000, 72000, 76522, 84000]
    for s in ["sparse", "12"]:
        rows = read(base/f"scale-{s}.json")
        for queue in buf:
            stats[s].append(interval([r["arms"][str(queue)]["p99"]-r["arms"]["shared"]["p99"]
                                      for r in rows]))
    fig, axes = panels(["Benign FAST (kB/s)", "Attack total (kB/s)", "Miss 50 ms (pp)",
                        "Benign p99 (ms)"], height=126, bottom=39, gap=32, left=23)
    for ax in axes:
        ax.axhline(0, color=GRAY, lw=.9, zorder=1)
    for ax, key in zip(axes[:3], keys):
        err(ax, np.log2(scales), stats[key], GREEN, "o", "-")
        ax.set_xlim(-4.42, 4)
        ax.set_xticks([-4, -2, 0, 2, np.log2(12)], ["1/16", "1/4", "1", "4", "12"])
        ax.set_xlabel("Attack scale", labelpad=1.5)
    a = axes[3]
    for s, off, col, marker in [("12", -.07, INK, "s"), ("sparse", .07, RUST, "^")]:
        err(a, np.arange(4)+off, stats[s], col, marker, "none", s=="sparse")
    a.set_ylim(-290, 112)
    a.set_yticks([-250, -150, -50, 0, 100])
    a.set_xlim(-.4, 3.4)
    a.set_xticks(range(4), ["48", "72", "76.5", "84"])
    a.set_xlabel("FAST buffer (kB)", labelpad=1.5)
    legend(fig, [keyline("Matched drain time (a–c)", GREEN, "o"),
                 keyline("Scale 12 (d)", INK, "s", "none"),
                 keyline("Sparse (d)", RUST, "^", "none", True)])
    save(fig, out, "queues")
    return dict(changes=stats, scales=scales, fast_limit_bytes=buf)


def prediction(ev, out):
    immediate = read(ev/"history/immediate.json")
    fractions = [.5, .7, .85]
    theory = [(8e6*(1-f)-800*1242)*1200/1242/1e6 for f in fractions]
    measured = []
    for f in fractions:
        v = immediate[f"reservation_sensitivity/borrowable_overload/{f}/20"]["change"]["b"]
        check(v["n"] == 5, f)
        measured.append(v["mean"]/1e6)
    files = read(ev/"history/replay.json")["groups"]
    regimes, gain = [], []
    for scale in SCALES:
        z = files[str(scale)]
        raw = read(ev/f"history/scale-{scale:g}.json")
        bins = np.mean(raw["bins"], axis=0)
        close(bins, z["temporal"])
        high, low = bins[4:6]
        regimes.append([100*high, 100*(1-high-low), 100*low])
        check(high+low <= 1+1e-10, "disjoint regimes")
        empirical = z["multifeature"]["change"]["qdisc"]
        gain.append([*bins[2:4], empirical["mean"], *empirical["ci"]])
    fig, (a, b, c) = panels(["Steady gain (MB/s)", "Demand by bin (%)",
                             "Replay gain (MB/s)"], height=128, bottom=40, gap=39)
    a.plot(np.array(fractions)*100, theory, color=INK, ls="--", lw=1.25)
    a.scatter(np.array(fractions)*100, measured, color=GREEN, marker="o", s=26, zorder=4)
    a.set_xlim(46, 89)
    a.set_ylim(0, 3.15)
    a.set_yticks([0, 1, 2, 3])
    a.set_xticks([50, 70, 85])
    a.set_xlabel("FAST reservation (%)", labelpad=1.5)
    x = np.arange(3)
    base = np.zeros(3)
    for y, color, hatch, name in zip(np.array(regimes).T, [RUST, "#C9C6BF", "#F5F5F5"],
                                      ["", "////", ""], ["Both high", "Other", "Both low"]):
        b.bar(x, y, width=.66, bottom=base, color=color, edgecolor=GRAY, linewidth=.55,
              hatch=hatch, label=name)
        base += y
    close(base, np.full(3, 100))
    b.set_ylim(0, 104)
    b.set_yticks([0, 25, 50, 75, 100])
    gain = np.array(gain)
    c.plot(x-.16, gain[:,0], marker="s", color=INK, ls="none")
    c.plot(x, gain[:,1], marker="^", color=PURPLE, ls="none")
    err(c, x+.16, gain[:,2:], GREEN, "o")
    c.set_ylim(-.04, .92)
    c.set_yticks([0, .2, .4, .6, .8])
    for ax in [b, c]:
        ax.set_xlim(-.46, 2.46)
        ax.set_xticks(x, ["0.25", "1", "4"])
        ax.set_xlabel("Attack scale", labelpad=1.5)
    legend(fig, [Line2D([], [], color=INK, ls="--", label="Fluid"),
                 *b.containers, keyline("10 s", INK, "s", "none"),
                 keyline("100 ms", PURPLE, "^", "none"), keyline("Measured", GREEN, "o", "none")])
    save(fig, out, "prediction")
    return dict(reservation=fractions, steady_theory=theory, steady_measured=measured,
                regimes=regimes, gains=gain.tolist())


def borrowing(ev, out):
    summary = read(ev/"history/replay.json")["groups"]
    fig, axes = panels(["Benign total", "Attack FAST", "Attack QUAR", "Attack total"],
                       height=123, bottom=42, gap=17, left=40, right=6)
    x = np.arange(3)
    axes[0].set_ylabel("Change (kB/s)", labelpad=2)
    data = {}
    for i, (ax, key) in enumerate(zip(axes, ["b", "af", "aq", "a"])):
        ax.axhline(0, lw=.85, color=GRAY)
        ax.axhline(80, lw=1, color=GRAY, ls=(0, (3, 2)))
        ax.set_ylim(-23, 222)
        ax.set_yticks([0, 40, 80, 120, 160, 200])
        if i:
            ax.tick_params(labelleft=False)
        ax.set_xticks(x, ["0.25", "1", "4"])
        ax.set_xlim(-.42, 2.42)
        ax.set_xlabel("Attack scale", labelpad=1.5)
        for model, dx, color, marker in [("multifeature", -.105, GREEN, "o"),
                                          ("oracle", .105, RUST, "D")]:
            points = []
            for scale in SCALES:
                raw = read(ev/f"history/scale-{scale:g}.json")["groups"][model]
                delta = [pair["borrowing"][key]-pair["fixed"][key] for pair in raw]
                stat = interval(delta)
                ref = summary[str(scale)][model]["change"][key]
                close(stat, [ref["mean"], *ref["ci"]])
                points.append(stat)
            data[f"{model}_{key}"] = points
            err(ax, x+dx, points, color, marker, "none", model=="oracle")
    legend(fig, [keyline("Multifeature", GREEN, "o", "none"),
                 keyline("Maturity-matched oracle", RUST, "D", "none", True),
                 Line2D([], [], color=GRAY, ls="--", lw=1, label="80 kB/s reference")])
    save(fig, out, "borrowing")
    return data


def recovery(ev, raw_root, out):
    seeds, status = [], defaultdict(list)
    for f in sorted((ev/"selector").glob("seed-*.json")):
        seed = int(f.stem.split("-")[1])
        seeds.append(seed)
        for row in read(f)["restart"]["details"]:
            if row["observed_after"]:
                status[row["population"]].append(row["delay_s"])
    check(len(set(seeds)) == 30, "seed set")
    state, failure = defaultdict(list), defaultdict(list)
    for seed in seeds:
        source = read(raw_root/f"heldout_seed_{seed}.json")
        check(source["seed"] == seed, seed)
        for row in source["state_cardinality_trials"]:
            rate = row["flows_ever_mature"]/row["long_flows_eligible_for_maturity"]
            close(rate, row["eligible_flow_maturation_fraction"])
            check(row["state_map_capacity_entries"] == 4096, "state budget")
            state[row["target_concurrent_flows"]].append(
                [100*rate, 100*row["state_evictions"]/row["packet_events"]])
        for row in source["detector_failure_trials"]:
            failure[row["failure_policy"]].append(
                [row["benign_goodput_Bps"]/1000, row["attack_leakage_Bps"]/1000])
    fig, (a, b, c) = panels(["State pressure (%)", "Decision reached (%)",
                             "FAST service (kB/s)"], gap=36, height=131, bottom=43)
    sizes = [4096, 4097, 8192, 16384]
    for ax in [a, b]:
        ax.set_ylim(-4, 105)
        ax.set_yticks([0, 25, 50, 75, 100])
    s = np.array([np.mean(state[n], axis=0) for n in sizes])
    check(all(len(state[n]) == 30 for n in sizes), "cardinality")
    x = np.arange(4)
    a.plot(x, s[:,0], "o", color=GREEN)
    a.plot(x, s[:,1], "^", color=RUST)
    a.set_xlim(-.42, 3.42)
    a.set_xticks(x, ["4,096", "4,097", "8,192", "16,384"])
    a.set_xlabel("Concurrent flows", labelpad=1.5)
    times = {}
    for label, color, style in [("new", PURPLE, "-"), ("partial", INK, "--"), ("mature", RUST, ":")]:
        cohort = status[label]
        t = sorted(t for t in cohort if t is not None)
        ref = read(ev/"selector/summary.json")["recovery"][label]
        check(len(t) == ref["complete"] and
              len(cohort) == sum(ref.get(k, 0) for k in ("complete", "late", "terminal")), label)
        check(min(t) >= 0 and max(t) < 7.5, label)
        y = np.arange(len(t)+1)*100/len(cohort)
        b.step([0, *t, 7.5], [*y, y[-1]], where="post", color=color, ls=style, lw=1.3)
        times[label] = dict(denominator=len(cohort), cumulative_endpoint=y[-1])
    b.set_xlim(0, 7.5)
    b.set_xticks([0, 2.5, 5, 7.5], ["0", "2.5", "5", "7.5"])
    b.set_xlabel("Seconds since restoration", labelpad=1.5)
    st = [np.array([interval(x) for x in np.array(failure[k]).T])
          for k in ["none", "fail_open", "fail_closed"]]
    for j, color, marker, shift in [(0, GREEN, "o", -.095), (1, RUST, "^", .095)]:
        err(c, np.arange(3)+shift, np.array(st)[:,j,:], color, marker)
    c.set_xlim(-.45, 2.45)
    c.set_xticks([0, 1, 2], ["None", "Open", "Closed"])
    c.set_ylim(0, 60)
    c.set_yticks([0, 15, 30, 45, 60])
    c.set_xlabel("Failure policy", labelpad=1.5)
    for ax, entries in [(a, [keyline("Mature", GREEN, "o", "none"), keyline("Eviction", RUST, "^", "none")]),
                        (b, [Line2D([], [], label=k, color=col, ls=ls)
                             for k, col, ls in [("New", PURPLE, "-"), ("Partial", INK, "--"),
                                                ("Mature", RUST, ":")]]),
                        (c, [keyline("Benign", GREEN, "o", "none"), keyline("Attack", RUST, "^", "none")])]:
        ax.legend(handles=entries, loc="upper center", ncol=len(entries), bbox_to_anchor=(.5,-.413),
                  handletextpad=.38, borderaxespad=0, borderpad=0, handlelength=1.25,
                  columnspacing=1.0, fontsize=7.05)
    save(fig, out, "recovery")
    return dict(sizes=sizes, state_percent=s.tolist(), cumulative=times,
                service=np.array(st).tolist())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("group_csv", type=Path)
    parser.add_argument("ablation_raw", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--only", nargs="+", choices=["selector", "queues", "prediction",
                                                      "borrowing", "recovery"])
    args = parser.parse_args()
    ev, out = args.evidence, args.out
    out.mkdir(parents=True, exist_ok=False)
    jobs = {
        "selector": (["selector", "packets"], lambda: selector(ev, args.group_csv, out)),
        "queues": (["controls"], lambda: controls(ev, out)),
        "prediction": (["history"], lambda: prediction(ev, out)),
        "borrowing": (["history"], lambda: borrowing(ev, out)),
        "recovery": (["selector"], lambda: recovery(ev, args.ablation_raw, out)),
    }
    chosen = args.only or list(jobs)
    inputs = {}
    if "selector" in chosen:
        inputs["seed_metrics.csv"] = digest(args.group_csv)
    if "recovery" in chosen:
        for path in sorted(args.ablation_raw.glob("heldout_seed_*.json")):
            inputs["ablations/"+path.name] = digest(path)
    for stage in sorted({k for job in chosen for k in jobs[job][0]}):
        m = ev/stage/"manifest.json"
        for key, value in read(m)["outputs"].items():
            check(digest(m.parent/key) == value, key)
        inputs[stage+"/manifest.json"] = digest(m)
    summary = {k: run() for k, (_, run) in jobs.items() if k in chosen}
    (out/"plot_values.json").write_text(json.dumps(summary, indent=2, allow_nan=False)+"\n")
    record = dict(inputs=inputs, code_sha256=digest(Path(__file__)), numpy=np.__version__,
                  matplotlib=matplotlib.__version__,
                  outputs={p.name: digest(p) for p in sorted(out.iterdir())})
    (out/"figure_manifest.json").write_text(json.dumps(record, indent=2)+"\n")
    print("Verified input bindings. Exported", len(list(out.glob("*.pdf"))), "figures.")


if __name__ == "__main__":
    main()
