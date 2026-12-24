# Revision 4 additional analyses, 23 December 2026

These analyses follow inspection of the original outcomes and an exploratory buffer and
drop calculation. They are not independently preregistered. Preserve the earlier primary
families. Everything added here is a sensitivity analysis. Do not replace invalid pairs.

Long selector sensitivity uses the first 15 frozen held-out seeds in five disjoint triples.
Each triple at each scale supplies two randomized adjacent trials. Concatenate the first
12 s and two subsequent [2,12) s epochs at their original pacing. Keep each epoch's
precomputed prefix history. The first 2 s are warm-up and the next 30 s form one
cohort, with a 2 s drain. Never treat epochs as independent repetitions. Use the original
sender, namespace isolation, HTB, 1% skip, 2 ms p99, 0.5% paired-count tolerance,
zero receive errors and per-class packet conservation gates. Additionally verify
exact sent and received event IDs, classes and sizes. Report each scale's valid-pair
count and mean fixed-to-borrowing change for benign, FAST attack, QUAR attack and total
attack payload, plus latency among survivors. Report delivery by provisional versus
mature status. This jointly changes duration and host. No duration-only causal claim.
A separate smoke path can test the implementation but must never supply an endpoint.

Use plan.json for the synthetic controls and independent traces. Hold the original
selector, capacity, seeds and total buffer fixed when testing partitions. Compare
protected-path outcomes, both attack paths, loss, latency and deadline failure. Refit
feature subsets only on the original training and calibration seeds. Test the fluid
reference on controlled demand, then diagnose temporal aggregation on the replay
traces. Summarize 30-seed paired contrasts with pointwise percentile intervals.
Report capture-day packet results separately, without inference across days.
