# Verifiable decision records: reference implementation and evaluation

Code and run data for the evaluation (episode E2) in *Decisions That Remember: Design Principles for Verifiable Decision Records in Agentic AI* (InCIS 2027).

Everything is synthetic and runs locally: no network access, no real customer or institutional data.

## Files

| File | What it does | Paper |
|---|---|---|
| `drecord.py` | Reference implementation: compiled policy structure and traced walk (DP1); fixed-size signed record with key registry (DP2); facts with source and version (DP3); salted positional commitment with opening and erasure (DP4) | Tables 4, 5, 8 |
| `e2_factorial.py` | Factorial experiment: 5 field counts × 4 policy sizes × 30 runs, with three baselines | Tables 12, 13, 17 |
| `e2_properties.py` | Falsification tests of P2–P6, the deadline property (F4), key rotation and external anchoring | Table 15 |
| `analyze.py` | Per-cell medians and fitted slopes with 95% bootstrap intervals | Tables 12–14, 17 |
| `results/` | Run data and summaries produced by the scripts above | all |

## Reproduce

```
pip install -r requirements.txt
python3 e2_factorial.py      # about 10 s on one core
python3 e2_properties.py     # about 10 s
python3 analyze.py
```

Runs in the paper used Python 3.13 on one core of a 2.10 GHz Intel Xeon (`taskset -c 0`). Timings depend on the machine; record sizes, verification outcomes and all property-test counts do not.

## Scope

The gating protocol (DP5) and the precedent resolver (DP6) run in simulation on synthetic actions and records, with sampled latencies. They test the logic of the design, not a deployment.
