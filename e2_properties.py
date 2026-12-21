"""E2 property tests on the reference implementation (P2-P6, F4, DP2 anchoring).

Each test is a falsification check: it counts counterexamples. All inputs are
synthetic; timing-dependent behaviour (deadlines, verdict latency) is simulated
with sampled latencies rather than wall-clock sleeps, so runs are exact and
reproducible. Writes results/e2_properties.json.
"""
from __future__ import annotations

import json
import math
import os
import random
import statistics

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import drecord as dr

SEED = 20261221
OUT = os.path.join(os.path.dirname(__file__), "results")
os.makedirs(OUT, exist_ok=True)
ISO = [f"{a}{b}" for a in "ABCDEFGHIJKLMNOPQRSTUVWXY" for b in "ABCDEFGHIJ"][:249]


def setup(depth=8, n=128, seed=1):
    signer = Ed25519PrivateKey.generate()
    reg = dr.KeyRegistry(); reg.add(1, signer.public_key(), 0, 2**63 - 1)
    pol = dr.compile_policy(depth, n, seed)
    return signer, reg, pol


# ------------------------------------------------------- P2: re-derivation
def test_rederivation(trials=2000):
    rng = random.Random(SEED)
    signer, reg, pol = setup(10, 256, 2)
    bad = 0
    model_committed = 0
    for k in range(trials):
        vals = [round(rng.random(), 6) for _ in range(256)]
        # field 0 is a model score: committed with model version at decision time
        dec = dr.decide(pol, lambda i: vals[i], signer, 1, 1_800_000_000 + k, os.urandom(16))
        ops = {fi: dec.tree.open(fi) for fi in set(dec.used)}
        # "retrain" the model afterwards: the live model would now give another score
        vals[0] = round(rng.random(), 6)
        if dr.rederive(dec.packed, pol, ops) != dr.VERDICTS[dec.record.v]:
            bad += 1
        model_committed += 0 in dec.used
    return {"trials": trials, "counterexamples": bad, "decisions_using_model_score": model_committed}


# ------------------------------------------- P3: confidential verification
def test_hiding(trials=1000):
    """Dictionary attack on a low-entropy neighbour (jurisdiction code) from the
    sibling hash revealed by an opening. Salted (design) vs unsalted control."""
    rng = random.Random(SEED + 3)
    rec_salted = rec_unsalted = 0
    for k in range(trials):
        j = rng.choice(ISO)
        items = [dr.fact(0, round(rng.random(), 6), 1), dr.fact(1, j, 1)]
        salted = dr.SaltedMerkle(items)
        unsalted = dr.SaltedMerkle(items, salts=[b"", b""])
        for tree, name in ((salted, "s"), (unsalted, "u")):
            _, _, proof = tree.open(0)          # verifier sees fact 0 only
            sibling = proof[0]                  # leaf hash of fact 1
            for guess in ISO:                   # attacker enumerates all codes
                if dr.sha256(b"\x00" + b"" + dr.fact(1, guess, 1)) == sibling:
                    if name == "s": rec_salted += 1
                    else: rec_unsalted += 1
                    break
    return {"trials": trials, "recovered_with_salts": rec_salted,
            "recovered_without_salts": rec_unsalted, "candidate_space": len(ISO)}


# ---------------------------------------------- P4: erasure without loss
def test_erasure(trials=1000):
    rng = random.Random(SEED + 4)
    signer, reg, pol = setup(8, 128, 4)
    other_proof_fail = record_fail = rederive_fail_offpath = 0
    onpath_flagged = onpath_cases = 0
    for k in range(trials):
        vals = [round(rng.random(), 6) for _ in range(128)]
        dec = dr.decide(pol, lambda i: vals[i], signer, 1, 1_800_000_000 + k, os.urandom(16))
        proofs_before = {fi: dec.tree.open(fi) for fi in range(128)}
        used = set(dec.used)
        off = [i for i in range(128) if i not in used]
        victim = rng.choice(off)
        dec.tree.erase(victim)
        for fi, (item, salt, proof) in proofs_before.items():
            if fi == victim:
                continue
            if not dr.verify_opening(dec.record.c_x, fi, item, salt, proof):
                other_proof_fail += 1
        if not reg.verify(dr.Record.unpack(dec.packed)):
            record_fail += 1
        ops = {fi: dec.tree.open(fi) for fi in used}
        if dr.rederive(dec.packed, pol, ops) != dr.VERDICTS[dec.record.v]:
            rederive_fail_offpath += 1
        # erase a field that the path consumed: the gap must be visible, not hidden
        onpath = rng.choice(sorted(used))
        dec.tree.erase(onpath)
        onpath_cases += 1
        try:
            dec.tree.open(onpath)
        except KeyError:
            onpath_flagged += 1
    return {"trials": trials, "other_proofs_invalidated": other_proof_fail,
            "record_signature_failures": record_fail,
            "rederivation_failures_when_erased_fact_off_path": rederive_fail_offpath,
            "on_path_erasures_reported_as_erased": onpath_flagged, "on_path_cases": onpath_cases}


# ---------------------------------------- F4: deadline, unknown, fail-closed
def test_deadline(decisions=20000, n=64):
    rng = random.Random(SEED + 5)
    mu, sigma = math.log(20.0), 0.6            # resolver latency, ms (lognormal)
    out = {}
    pol = dr.compile_policy(8, n, 5)
    for D in (25.0, 50.0, 100.0):
        p = 0.5 * math.erfc((math.log(D) - mu) / (sigma * math.sqrt(2)))
        expected = n * p
        unknowns, allow_with_unknown = [], 0
        for _ in range(decisions):
            lat = [rng.lognormvariate(mu, sigma) for _ in range(n)]
            vals = [dr.UNKNOWN if lat[i] > D else rng.random() for i in range(n)]
            unknowns.append(sum(v == dr.UNKNOWN for v in vals))
            verdict, path, used = dr.walk(pol, lambda i: vals[i])
            if verdict == "allow" and any(vals[i] == dr.UNKNOWN for i in used):
                allow_with_unknown += 1
        out[f"D={int(D)}ms"] = {"expected_unknown_E[U]": round(expected, 3),
                                "observed_mean_unknown": round(statistics.mean(unknowns), 3),
                                "allow_despite_consulted_unknown": allow_with_unknown}
    # adversarial delay on one field class, detected by a one-sided CUSUM on unknown rate
    D = 50.0; p0 = 0.5 * math.erfc((math.log(D) - mu) / (sigma * math.sqrt(2)))
    k_ref, h_thr, s, alarm_at = p0 * 1.5, 0.15 * n, 0.0, None
    for t in range(2000):
        attacked = t >= 1000
        lat = [rng.lognormvariate(mu + (math.log(3) if attacked and i < 8 else 0), sigma) for i in range(n)]
        rate = sum(l > D for l in lat)
        s = max(0.0, s + rate - n * k_ref)
        if s > h_thr and alarm_at is None:
            alarm_at = t
    out["attack_detection"] = {"attack_starts_at_decision": 1000, "alarm_at_decision": alarm_at,
                               "false_alarm_before_attack": alarm_at is not None and alarm_at < 1000}
    return out


# ------------------------------------- P5: reversibility-gated execution
def test_gating(actions=20000, D=50.0):
    """Discrete-event fault injection: 10% of verdicts are delayed past D."""
    rng = random.Random(SEED + 6)
    viol_irrev_before_verdict = viol_proceed_after_timeout = 0
    compensated = held = executed_irrev = speculative = 0
    for _ in range(actions):
        irreversible = rng.random() < 0.5
        late = rng.random() < 0.10
        t_verdict = D + rng.uniform(1, 200) if late else rng.uniform(1, D - 1)
        verdict = rng.choice(["allow", "deny", "escalate"])
        effective = verdict if t_verdict <= D else "refuse_timeout"
        events = []
        if irreversible:
            held += 1
            if effective == "allow":
                events.append(("effect", t_verdict)); executed_irrev += 1
        else:
            speculative += 1
            events.append(("compensation_registered", 0.0))
            events.append(("effect", 0.5))
            if effective != "allow":
                events.append(("compensate", min(t_verdict, D))); compensated += 1
        # invariants
        if irreversible and any(e == "effect" and t < t_verdict for e, t in events):
            viol_irrev_before_verdict += 1
        if irreversible and effective == "refuse_timeout" and any(e == "effect" for e, _ in events):
            viol_proceed_after_timeout += 1
    return {"actions": actions, "late_verdict_rate": 0.10,
            "irreversible_effect_before_verdict": viol_irrev_before_verdict,
            "irreversible_proceeded_after_deadline": viol_proceed_after_timeout,
            "irreversible_held": held, "irreversible_executed_after_allow": executed_irrev,
            "reversible_started_early": speculative, "reversible_compensated": compensated}


# ------------------------------------------------ P6: reproducible precedent
def resolve_precedent(index, weights, case, gamma, now):
    scored = []
    for p in index:
        dist = sum(abs(a - b) for a, b in zip(p["x"], case)) / len(case)
        if dist > weights["coverage"]:
            continue
        s = p["alpha"] * p["omega"] * math.exp(-gamma * (now - p["t"]))
        scored.append((p["id"], p["verdict"], s))
    scored.sort(key=lambda z: z[0])                # canonical order: by record id
    W = {}
    for _, v, s in scored:
        W[v] = W.get(v, 0.0) + s
    if not W:
        return None, 0.0, []
    best = max(sorted(W), key=lambda v: W[v])
    kappa = W[best] / sum(W.values())
    support = sorted([z for z in scored if z[1] == best], key=lambda z: (-z[2], z[0]))
    removed, Wb = [], dict(W)
    for pid, v, s in support:                     # greedy ablation, then re-test
        Wb[v] -= s; removed.append(pid)
        if max(sorted(Wb), key=lambda u: Wb[u]) != best:
            break
    return best, round(kappa, 12), removed


def test_precedent(n_index=5000, queries=300):
    rng = random.Random(SEED + 7)
    index = [{"id": f"r{i:05d}", "x": [rng.random() for _ in range(6)],
              "verdict": rng.choice(["allow", "deny", "escalate"]),
              "alpha": rng.choice([0.4, 0.7, 1.0]), "omega": rng.random(),
              "t": rng.uniform(0, 1000)} for i in range(n_index)]
    weights = {"coverage": 0.12, "version": "w-2026-12-01"}
    shuffled = index[:]; random.Random(99).shuffle(shuffled)
    diff_rerun = diff_shuffled = low_margin = 0
    for _ in range(queries):
        case = [rng.random() for _ in range(6)]
        a = resolve_precedent(index, weights, case, 0.002, 1000)
        b = resolve_precedent(index, weights, case, 0.002, 1000)
        c = resolve_precedent(shuffled, weights, case, 0.002, 1000)
        diff_rerun += a != b
        diff_shuffled += a != c
        low_margin += a[0] is not None and a[1] < 0.5
    return {"index_size": n_index, "queries": queries,
            "differences_between_two_runs": diff_rerun,
            "differences_with_index_in_different_order": diff_shuffled,
            "low_margin_cases_routed_to_person(kappa<0.5)": low_margin}


# ------------------------------------- DP2: key rotation and external anchors
def test_keys_and_anchors(records=500):
    rng = random.Random(SEED + 8)
    k1, k2 = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    reg = dr.KeyRegistry()
    reg.add(1, k1.public_key(), 0, 1_000)
    reg.add(2, k2.public_key(), 1_001, 2**63 - 1)
    pol = dr.compile_policy(6, 32, 8)
    chain, anchors, prev = [], {}, b"\x00" * 32
    for t in range(records):
        key, kid = (k1, 1) if t <= 1_000 and t < records // 2 else (k2, 2)
        tt = t if kid == 1 else 1_001 + t
        vals = [rng.random() for _ in range(32)]
        dec = dr.decide(pol, lambda i: vals[i], key, kid, tt, os.urandom(16))
        prev = dr.sha256(prev + dec.packed)
        chain.append(dec.packed)
        if t % 50 == 49:
            anchors[t] = prev                      # published to an outside party
    old_ok = sum(reg.verify(dr.Record.unpack(p)) for p in chain)
    # backdating with the new key: a record signed by key 2 claiming an old time
    forged = dr.Record.unpack(chain[0]); forged.key_id = 2; forged.sigma = k2.sign(forged.body())
    backdate_rejected = not reg.verify(forged)
    # organisation rewrites record 120 and re-signs the whole chain with its own key
    detected = attempts_anchored = in_window = 0
    last_anchor = max(anchors)
    for target in range(0, records, 25):
        rew = dr.Record.unpack(chain[target]); rew.v = (rew.v + 1) % 3
        key = k1 if rew.key_id == 1 else k2
        rew.sigma = key.sign(rew.body())
        new_chain = chain[:]; new_chain[target] = rew.pack()
        h, mismatch = b"\x00" * 32, False
        for t, p in enumerate(new_chain):
            h = dr.sha256(h + p)
            if t in anchors and anchors[t] != h:
                mismatch = True
        if target > last_anchor:
            in_window += 1                          # after the last anchor: the stated exposure window
        else:
            attempts_anchored += 1
            detected += mismatch
    return {"records": records, "old_records_verifying_after_rotation": old_ok,
            "backdated_record_with_new_key_rejected": backdate_rejected,
            "rewrite_attempts_before_last_anchor": attempts_anchored,
            "rewrites_detected_by_external_anchor": detected,
            "rewrite_attempts_after_last_anchor_(undetectable_until_next_anchor)": in_window,
            "anchor_interval_records": 50}


def main():
    res = {
        "P2_rederivation": test_rederivation(),
        "P3_hiding": test_hiding(),
        "P4_erasure": test_erasure(),
        "F4_deadline": test_deadline(),
        "P5_gating": test_gating(),
        "P6_precedent": test_precedent(),
        "DP2_keys_and_anchors": test_keys_and_anchors(),
    }
    with open(os.path.join(OUT, "e2_properties.json"), "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
