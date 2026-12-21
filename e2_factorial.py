"""E2: factorial evaluation of the reference implementation.

Factors: number of fields n in {8, 32, 128, 512, 2048} and policy depth
d in {4, 8, 12, 16} (complete binary trees: 30 to 131,070 transitions).
30 runs per cell, fresh fact values and salts per run. Writes
results/e2_runs.csv (one row per run) and results/e2_summary.json.
"""
from __future__ import annotations

import csv
import json
import os
import platform
import random
import statistics
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import drecord as dr

FIELDS = [8, 32, 128, 512, 2048]
DEPTHS = [4, 8, 12, 16]
RUNS = 30
SEED = 20261221

OUT = os.path.join(os.path.dirname(__file__), "results")
os.makedirs(OUT, exist_ok=True)


def ms(ns: int) -> float:
    return ns / 1e6


def openings_for(dec: dr.Decision, policy: dr.Policy) -> dict:
    return {fi: dec.tree.open(fi) for fi in set(dec.used)}


def main() -> None:
    signer = Ed25519PrivateKey.generate()
    reg = dr.KeyRegistry()
    reg.add(1, signer.public_key(), 0, 2**63 - 1)
    rows = []
    prev_entry_hash = b"\x00" * 32
    for d in DEPTHS:
        for n in FIELDS:
            policy = dr.compile_policy(d, n, seed=SEED + 97 * d + n)
            policy_ser = policy.serialize()
            for r in range(RUNS):
                rng = random.Random(SEED * 31 + d * 1_000 + n * 10 + r)
                vals = [round(rng.random(), 6) for _ in range(n)]
                resolve = lambda i: vals[i]  # noqa: E731
                t = 1_797_800_000 + r
                a = os.urandom(16)

                t0 = time.perf_counter_ns()
                dec = dr.decide(policy, resolve, signer, 1, t, a)
                t_verdict = time.perf_counter_ns() - t0

                ops = openings_for(dec, policy)

                t0 = time.perf_counter_ns()
                ok = dr.verify(dec.packed, policy, dec.path, ops, reg, check_policy_hash=True)
                t_verify_full = time.perf_counter_ns() - t0

                t0 = time.perf_counter_ns()
                ok2 = dr.verify(dec.packed, policy, dec.path, ops, reg, check_policy_hash=False)
                t_verify = time.perf_counter_ns() - t0

                t0 = time.perf_counter_ns()
                v2 = dr.rederive(dec.packed, policy, ops)
                t_rederive = time.perf_counter_ns() - t0
                rederived = v2 == dr.VERDICTS[dec.record.v]

                t0 = time.perf_counter_ns()
                vals2 = [resolve(i) for i in range(n)]
                facts2 = [dr.fact(i, vals2[i], t) for i in range(n)]
                tree2 = dr.SaltedMerkle(facts2)
                v3, _, _ = dr.walk(policy, lambda i: vals2[i])
                _ = tree2.root
                t_reexec = time.perf_counter_ns() - t0
                reexec_same = v3 == dr.VERDICTS[dec.record.v]

                facts_json = [f.decode() for f in dec.facts]
                body = {"facts": facts_json, "path": dec.path, "verdict": dr.VERDICTS[dec.record.v],
                        "t": t, "a": a.hex(), "sig": dec.record.sigma.hex()}
                retained = len(dr.canon({**body, "policy": policy_ser.decode()}))
                fair = len(dr.canon({**body, "h_A": policy.h().hex()}))
                chain_entry = dr.canon({**body, "prev": prev_entry_hash.hex()})
                prev_entry_hash = dr.sha256(chain_entry)
                design_store = dec.tree.stored_bytes() + 4 * len(dec.path)

                rows.append({
                    "depth": d, "transitions": policy.n_transitions, "fields": n, "run": r,
                    "path_len": len(dec.path), "opened": len(ops),
                    "record_bytes": len(dec.packed),
                    "design_fact_store_bytes": design_store,
                    "design_total_bytes": len(dec.packed) + design_store,
                    "retained_justification_bytes": retained,
                    "fair_baseline_bytes": fair,
                    "hash_chain_entry_bytes": len(chain_entry),
                    "t_verdict_ms": ms(t_verdict),
                    "t_verify_ms": ms(t_verify),
                    "t_verify_with_policy_hash_ms": ms(t_verify_full),
                    "t_rederive_ms": ms(t_rederive),
                    "t_reexec_ms": ms(t_reexec),
                    "verified": ok and ok2,
                    "rederived_same_verdict": rederived,
                    "reexec_same_verdict": reexec_same,
                })
            print(f"d={d:2d} n={n:4d} done", file=sys.stderr)

    with open(os.path.join(OUT, "e2_runs.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    env = {"python": platform.python_version(), "machine": platform.machine(),
           "processor": platform.processor() or "see lscpu", "runs": len(rows)}
    with open(os.path.join(OUT, "e2_environment.json"), "w") as f:
        json.dump(env, f, indent=2)
    print(json.dumps(env))


if __name__ == "__main__":
    main()
