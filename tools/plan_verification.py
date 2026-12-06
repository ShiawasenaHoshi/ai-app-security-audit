#!/usr/bin/env python3
"""Plan Stage 4: which verifier gets which clusters and which PASS entries to spot-check.

Usage: plan_verification.py <findings.json> <coverage.draft.json> <out_dir> --verifiers N [--first K]
                            [--pass-rate 0.15] [--pass-min 10] [--pass-checkers-from N] [--pass-from-checkers A,B]
                            --checklist checklist.json
Writes <out_dir>/vNN.json per verifier: {"verifier", "round", "clusters": [{"cluster", "verify", "context"}], "pass_sample"}
and <out_dir>/requirements.json: the checklist items (text, level) of every requirement the findings cite.

- The unit of work is a cluster: the verifier reads all its members together and gives a verdict on each
  member listed in 'verify' (members already verified are listed in 'context'). A cluster never goes to
  a verifier that found any of its members (verifier findings must go to another verifier).
- Clusters are balanced over verifiers by the number of findings to verify.
- PASS sample: a seeded random sample (seed = run_id + round) of PASS entries not yet spot-checked,
  max(pass_min, ceil(pass_rate × n)) entries, at most n. Random, not hand-picked, so the share of
  challenged entries estimates the reliability of the PASS entries that were not sampled.
  One sample per round: a second planning pass in the same round (for new verifier findings) samples nothing.
  In a re-check round --pass-checkers-from <first checker number of the round> is required: only that round's
  new PASS entries form the pool (use --pass-min 0 when the round is small).
  --pass-from-checkers: additionally sample every not yet checked PASS of these checkers (requeue.json
  suspect_checkers: a checker with a challenged PASS).
"""
import argparse
import json
import math
import os
import random


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("findings"); ap.add_argument("coverage"); ap.add_argument("out_dir")
    ap.add_argument("--verifiers", type=int, required=True)
    ap.add_argument("--first", type=int, default=1)
    ap.add_argument("--pass-rate", type=float, default=0.15)
    ap.add_argument("--pass-min", type=int, default=10)
    ap.add_argument("--pass-checkers-from", type=int, default=0)
    ap.add_argument("--pass-from-checkers", default="")
    ap.add_argument("--checklist", required=True)
    a = ap.parse_args()
    fs = json.load(open(a.findings))
    cov = json.load(open(a.coverage))
    rnd = cov.get("rounds", 1)
    vids = [f"agent:verifier:{a.first + i}" for i in range(a.verifiers)]
    plan = {v: {"verifier": v, "round": rnd, "clusters": [], "pass_sample": []} for v in vids}
    load = {v: 0 for v in vids}

    by_cl = {}
    for f in fs["findings"]:
        by_cl.setdefault(f["cluster"], []).append(f)
    todo = [(c, m) for c, m in by_cl.items() if any("verification" not in f for f in m)]
    todo.sort(key=lambda x: -sum(1 for f in x[1] if "verification" not in f))
    for c, members in todo:
        verify = [f for f in members if "verification" not in f]
        banned = {f["found_by"] for f in members}
        ok = [v for v in vids if v not in banned]
        if not ok:
            raise SystemExit(f"{c}: every planned verifier found one of its members; add verifiers (--first)")
        v = min(ok, key=lambda x: (load[x], x))
        plan[v]["clusters"].append({"cluster": c, "verify": [f["id"] for f in verify],
                                    "context": [f["id"] for f in members if "verification" in f]})
        load[v] += len(verify)

    done = {(p["check_id"], p["entry_checked_by"]) for p in fs.get("pass_checks", [])}
    if rnd > 1 and not a.pass_checkers_from:
        raise SystemExit("round > 1: give --pass-checkers-from <first checker number of this round>")

    def recent(e):
        return e["checked_by"].startswith("agent:checker:") and int(e["checked_by"].rsplit(":", 1)[1]) >= a.pass_checkers_from
    passes = [e for e in cov["by_requirement"] if e["status"] == "PASS" and (e["check_id"], e["checked_by"]) not in done]
    sampled_this_round = any(p.get("round") == rnd for p in fs.get("pass_checks", []))
    pool = [] if sampled_this_round else [e for e in passes if recent(e)]
    n = len(pool)
    k = min(n, max(a.pass_min, math.ceil(a.pass_rate * n)))
    rng = random.Random(f"{fs['run']['run_id']}/{rnd}")
    sample = rng.sample(sorted(pool, key=lambda e: e["check_id"]), k)
    suspects = set(filter(None, a.pass_from_checkers.split(",")))
    sample += [e for e in passes if e["checked_by"] in suspects and e not in sample]
    for i, e in enumerate(sorted(sample, key=lambda e: e["check_id"])):
        plan[vids[i % len(vids)]]["pass_sample"].append({"check_id": e["check_id"], "entry_checked_by": e["checked_by"]})

    os.makedirs(a.out_dir, exist_ok=True)
    for i, v in enumerate(vids):
        name = f"v{a.first + i:02d}.json"
        json.dump(plan[v], open(os.path.join(a.out_dir, name), "w"), indent=1)
        print(f"{name} {v}: {len(plan[v]['clusters'])} clusters, {load[v]} findings to verify, "
              f"{len(plan[v]['pass_sample'])} PASS to spot-check")
    print(f"PASS pool {n}, sampled {len(sample)}" + (" (already sampled this round)" if sampled_this_round else ""))
    ck = json.load(open(a.checklist))
    want = {r for f in fs["findings"] for r in f["requirement_refs"]}
    reqs = []
    for i in ck["items"]:
        ids = [i["check_id"]] + i["merged_ids"]
        if want & set(ids):
            reqs.append({"check_id": i["check_id"], "merged_ids": i["merged_ids"], "level": i["level"], "text": i["text"]})
    json.dump(reqs, open(os.path.join(a.out_dir, "requirements.json"), "w"), indent=1, ensure_ascii=False)


if __name__ == "__main__":
    main()
