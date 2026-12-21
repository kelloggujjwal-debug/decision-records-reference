"""Summaries for the paper: per-cell medians (all 20 cells), fitted slopes with
95% bootstrap intervals (2,000 resamples of runs). Writes results/e2_cells.csv
and results/e2_fits.json."""
from __future__ import annotations

import csv
import json
import os
import random
import statistics as st

import numpy as np

HERE = os.path.dirname(__file__)
R = list(csv.DictReader(open(os.path.join(HERE, "results", "e2_runs.csv"))))
for r in R:
    for k, v in r.items():
        if v in ("True", "False"):
            r[k] = v == "True"
        else:
            try:
                r[k] = float(v)
            except ValueError:
                pass

cells = {}
for r in R:
    cells.setdefault((int(r["fields"]), int(r["transitions"])), []).append(r)


def med(L, k):
    return st.median(x[k] for x in L)


def p95(L, k):
    v = sorted(x[k] for x in L)
    return v[int(round(0.95 * (len(v) - 1)))]


rows = []
for (n, T), L in sorted(cells.items()):
    rows.append({
        "fields": n, "transitions": T, "path_len": int(med(L, "path_len")),
        "record_bytes": int(med(L, "record_bytes")),
        "design_total_bytes": int(med(L, "design_total_bytes")),
        "fair_baseline_bytes": int(med(L, "fair_baseline_bytes")),
        "hash_chain_entry_bytes": int(med(L, "hash_chain_entry_bytes")),
        "retained_justification_bytes": int(med(L, "retained_justification_bytes")),
        "verify_ms_median": round(med(L, "t_verify_ms"), 3),
        "verify_ms_p95": round(p95(L, "t_verify_ms"), 3),
        "verify_with_policy_hash_ms_median": round(med(L, "t_verify_with_policy_hash_ms"), 3),
        "rederive_ms_median": round(med(L, "t_rederive_ms"), 4),
        "reexec_ms_median": round(med(L, "t_reexec_ms"), 3),
        "verdict_ms_median": round(med(L, "t_verdict_ms"), 3),
        "verdict_ms_p95": round(p95(L, "t_verdict_ms"), 3),
        "verified_runs": sum(x["verified"] for x in L),
        "rederived_same_verdict_runs": sum(x["rederived_same_verdict"] for x in L),
        "runs": len(L),
    })
with open(os.path.join(HERE, "results", "e2_cells.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0]))
    w.writeheader(); w.writerows(rows)


def fit(xk, yk, B=2000, seed=7):
    x = np.array([r[xk] for r in R]); y = np.array([r[yk] for r in R])
    slope = np.polyfit(x, y, 1)[0]
    rng = np.random.default_rng(seed); bs = []
    for _ in range(B):
        idx = rng.integers(0, len(x), len(x))
        bs.append(np.polyfit(x[idx], y[idx], 1)[0])
    lo, hi = np.percentile(bs, [2.5, 97.5])
    return {"slope": float(slope), "ci95": [float(lo), float(hi)]}


fits = {
    "record_bytes_vs_fields": fit("fields", "record_bytes"),
    "record_bytes_vs_transitions": fit("transitions", "record_bytes"),
    "verify_ms_vs_path_len": fit("path_len", "t_verify_ms"),
    "verify_ms_vs_fields": fit("fields", "t_verify_ms"),
    "verify_with_policy_hash_ms_vs_transitions": fit("transitions", "t_verify_with_policy_hash_ms"),
    "verdict_ms_vs_fields": fit("fields", "t_verdict_ms"),
    "design_total_bytes_vs_fields": fit("fields", "design_total_bytes"),
    "fair_baseline_bytes_vs_fields": fit("fields", "fair_baseline_bytes"),
}
summary = {
    "runs": len(R),
    "record_bytes_values": sorted(set(int(r["record_bytes"]) for r in R)),
    "all_verified": all(r["verified"] for r in R),
    "all_rederived_same_verdict": all(r["rederived_same_verdict"] for r in R),
    "verify_ms_range_medians": [min(x["verify_ms_median"] for x in rows), max(x["verify_ms_median"] for x in rows)],
    "rederive_ms_range_medians": [min(x["rederive_ms_median"] for x in rows), max(x["rederive_ms_median"] for x in rows)],
    "reexec_ms_max_median": max(x["reexec_ms_median"] for x in rows),
    "verdict_ms_at_2048_fields": [x["verdict_ms_median"] for x in rows if x["fields"] == 2048],
    "design_to_fair_storage_ratio_at_2048": [round(x["design_total_bytes"] / x["fair_baseline_bytes"], 3) for x in rows if x["fields"] == 2048],
    "fits": fits,
}
with open(os.path.join(HERE, "results", "e2_fits.json"), "w") as f:
    json.dump(summary, f, indent=2)
print(json.dumps(summary, indent=2))
for x in rows:
    print(x["fields"], x["transitions"], x["path_len"], x["record_bytes"], x["design_total_bytes"], x["fair_baseline_bytes"], x["hash_chain_entry_bytes"], x["retained_justification_bytes"], x["verify_ms_median"], x["verify_ms_p95"], x["verify_with_policy_hash_ms_median"], x["rederive_ms_median"], x["reexec_ms_median"], x["verdict_ms_median"])
