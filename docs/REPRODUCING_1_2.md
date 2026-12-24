# Reproducing the fourth revision

Use the repository root on Linux. The frozen 2026 campaigns and the follow-up analyses
have different roles. Keep them in distinct directories. Inputs and outputs are never
overwritten by the follow-up programs. Do not run Python with optimization enabled.
Checks include assertions. Read [the follow-up plan](../revision4/PROTOCOL.md) and
[machine-readable settings](../revision4/plan.json) before running.

## Computational stages

Use CPython 3.13.3 with the pinned dependencies for the public flow-table fits and tests.
The additional simulation and prefix summaries were also checked using CPython 3.14.10
with NumPy 2.4.6. Limit BLAS threads. Use a new output root for each run.

```bash
set -eu
python3.13 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
export OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 PYTHONDONTWRITEBYTECODE=1
out="$PWD/outputs/revision4"
mkdir -p "$out"
python data/public/rt_iot2022/download.py
python -m unittest discover -s tests -v
python -m revision4.controls "$out/controls"
python -m revision4.selector "$out/selector"
python -m revision4.planned "$out/planned"
python -m experiments.public_rt_iot2022 --output-dir "$out/public"
python -m experiments.public_group_sensitivity --acknowledge-final-protocol-frozen
```

The last command requires a clean checkout without an existing
`results_additional/public_group_sensitivity` directory. Preserve earlier runs. The
exact path is checked by the frozen protocol. Differences in floating-point scores,
threshold ties and learned trees are possible across builds. Compare split identities,
predictions and counts before claiming numerical reproduction.

## Independent packet inputs

Obtain the four files from [UNSW IoT Analytics](https://iotanalytics.unsw.edu.au/attack-data.html)
under the provider's terms. Keep the original names in one private directory. Under
`https://iotanalytics.unsw.edu.au/anomaly-data/` use `annotations.zip`,
`pcap/benign/18-05-28.pcap`, `pcap/AttackAndBenign/18-06-01.pcap` and
`pcap/AttackAndBenign/18-06-02.pcap`. Allow 11 GB and install the system libpcap runtime.
Set `INPUTS` to that absolute directory. No interface capture is involved.

```bash
checks="$PWD/revision4/unsw.sha256"
(cd "$INPUTS" && sha256sum -c "$checks")
python -m revision4.packets "$INPUTS" "$out/packets"
python -m revision4.packet_check "$INPUTS" "$out/packets" "$out/packet_check"
```

These checksums bind the files used in this study. Both implementations share the
libpcap reader. They separately parse headers, manage episodes and compute predictions.
The second pass also changes the size features to transport data length, a post hoc
sensitivity. Byte outcomes always use IP length. Annotated device-time traffic is a
subset of all traffic, without packet-level ground truth. No stored input is sent
over the test network.

## Thirty-second Linux sensitivity

Use a host supporting unprivileged user and network namespaces, veth, HTB and bfifo.
The measured environment used Linux 7.3.4-200.fc44.x86_64, system CPython 3.14.10,
NumPy 2.4.6 and iproute-tc 6.17.0-2.fc44. Use a matching system `ip` and `tc`.
The runner selects CPUs and checks outer isolation. Never substitute the host namespace.
Use the same interpreter for all long-run commands. Do not use real destinations.

```bash
export CIQ_HOST_NETNS_ID="$(readlink /proc/self/ns/net)"
tc_path="$(command -v tc)"
unshare -Urn --fork python -m revision4.long --tc "$tc_path" --out "$out/smoke" --smoke
python -m revision4.verify_long "$out/smoke" "$out/smoke_check" --smoke
unshare -Urn --fork python -m revision4.long --tc "$tc_path" --out "$out/long"
python -m revision4.verify_long "$out/long" "$out/verified_long"
python -m revision4.planned "$out/rebuilt" --long "$out/long"
python -m revision4.common_sent "$out/long" "$out/verified_long" "$out/common_sent"
```

Check that the smoke verifier reports one valid pair and no exclusions before
starting the campaign. Keep every arm. Never include the smoke directory in estimates.
The inventory covers the raw trace, per-arm records, event indices, topology and
pre-run design. The verifier checks membership, byte totals, counters and paired
validity. The planned module independently reconstructs event order, class and size
from the frozen generator and tests all 15 trace hashes. The last command gives a post hoc check on the intersection of sent IDs. It cannot remove queue interactions or restore randomization within the subset. Sampling and host
scheduling affect measurements. Exact equality of live outcomes is not expected.

## Reading outputs

| Manuscript | Program and output | Estimand |
|---|---|---|
| IV, VI-D | `controls/grid.json` | 144 assigned quota settings, including repeated inactive miss settings at all-provisional input. Fixed and DRR completion rates in packets/s |
| V-A, VI-A | `selector/models.json`, `summary.json` and `planned/prefix-*.json` | Parameters, within-horizon prefix counts and assigned bytes. Legacy generated-flow confusion counts include later decisions |
| VI-B | `packets/18-*.json` and `packet_check/18-*.json` | Packet, episode and IP byte counts. Completed-table fits are separate |
| VI-C | `controls/scale-*.json` and `means.json` | One row per seed and arm. F and Q denote FAST and QUAR. Rates use completion-window kB/s, p99 uses ms, loss and deadline failures use percent |
| VI-D, VI-E | `history/immediate.json` and `history/replay.json` | Arrival-window B/s for immediate routing, cohort kB/s for replay, qdisc MB/s for temporal diagnostics. Positive changes mean borrowing minus fixed |
| VI-F | `verified_long/blocks.json` | Descriptive changes by triple. `aearly` and `alate` are provisional and mature FAST attack payload rates. `aq` is attack QUAR |
| VI-G | `selector/seed-*.json` | Restoration status by prior state, including nonreturn, insufficient remaining packets and decisions beyond observation |

The original primary families, including their bootstrap seeds, remain in the original
analysis modules. The follow-up estimates use 10,000 resamples of complete blocks
with seed 48211 and use seed 325 for the ratio of changes. The reported primary
MF intervals are the common-block recomputation. The sign tests retain the two
original three-endpoint families.

## Retained evidence only

Raw historical campaigns are not part of this repository. A fresh experiment cannot
authenticate an earlier measurement. With an authorized copy, set `HTB` to the original
sealed selector directory with its sibling `authoritative_v1_analysis`, `IMMEDIATE` to
the successful Study C evidence directory, `RAW` to the original coupled simulation
raw directory and `GROUPS_ORIGINAL` to the original sensitivity directory.

```bash
python -m revision4.historical "$HTB" "$IMMEDIATE" "$out/history"
python -m revision4.crosscheck "$out" "$RAW" "$GROUPS_ORIGINAL" \
  results_additional/public_group_sensitivity "$out/checks"
```

The historical verifier requires the published seal and compares reconstructed primary
effects to the archived analysis. The second command checks 420 shared and isolated
cells, grid predictions, source fingerprints and public-fit differences. Inspect its
paired hashes and metric arrays. A differing hash can reflect score precision even
when all predicted labels agree. See the [original registry](../protocols/README.md)
for campaign history and the [Study C guide](STUDY_C_REPRODUCIBILITY.md) for the
configuration constraints of the earlier kernel.

## Rebuilding the figures

Figure 1 is a schematic in the manuscript source. Figures 2–6 are vector PDFs
generated from the same outputs as the tables. The builder checks the input
manifests, recomputes paired differences from individual seeds and exports a
private numerical record and file digests next to the plots. Use an empty
destination name for each build. The default output directory in the example is
ignored by Git.

After the computational stages and packet checks, the following commands build
Figures 2, 3 and 6. The original ablation program produces the state and failure
trials. If an equivalent retained run is available, set `ablations` to its raw
directory.

```bash
python -m experiments.synthetic_ablations --output-dir "$out/ablations"
ablations="$out/ablations/raw"
splits=results_additional/public_group_sensitivity/seed_metrics.csv
python -m revision4.figures "$out" "$splits" "$ablations" \
  "$out/figures-computational" --only selector queues recovery
```

Once the retained evidence checks above have produced `history`, omit `--only`
to build all five quantitative figures. The historical Linux panels require
those data. The pipeline never substitutes simulated values for measured ones.

```bash
python -m revision4.figures "$out" "$splits" "$ablations" "$out/figures-all"
```

| Figure | File | Interpretation |
|---|---|---|
| 2 | `selector.pdf` | Pooled prefix rates, capture-day assignment and 30 paired RF split estimates. Each segment in (c) uses one split. |
| 3 | `queues.pdf` | Mean paired differences relative to labeled sharing. Rates and deadline failures use the 76,522 B allocation. Delays vary FAST space at fixed total bytes. |
| 4 | `prediction.pdf` | Immediate-routing payload gain, reservation states in 100 ms bins and replay gain in queue-accounted units. Equality belongs to the residual bin category. |
| 5 | `borrowing.pdf` | All four borrowing-minus-fixed outcomes with common block resampling. The dashed guide has no inferential status. |
| 6 | `recovery.pdf` | Mean fractions of eligible flows reaching maturity and packet events causing evictions, cumulative completion among post-restoration arrivals by prior status, and absolute FAST rates. |

Intervals in the plots use 10,000 pointwise percentile resamples of the 30
seed-level observations, with the same seed indices across compared arms.
The restoration curve keeps incomplete cases in the denominator. Its three
cohorts exclude flows with no observed packet after restoration. No curve
infers completion beyond the available follow-up.
