#!/usr/bin/env python3
"""Apply one verifier's output (Stage 4) to findings.json.

Usage: apply_verification.py <findings.json> <plan vNN.json> <verification.json> > findings.verified.json
Apply verifiers one after another (the output of one is the input of the next).

verification.json:
  {"verifier": ACTOR,
   "results": [{"finding_id", "verification": {verdict, attempted, verifier, evidence},
                "corrections": {FIELD: new value, ...} | null, "corrections_why": "..."}],
   "cluster_splits": [{"finding_id", "why"}],
   "new_findings": [finding without verification and cluster, found_by = the verifier, local id NEW-n],
   "pass_checks": [{"check_id", "outcome": "upheld"|"challenged", "reason", "evidence"}]}

- Every finding in the plan's 'verify' lists gets exactly one result; no others. verifier != found_by.
- corrections: only primary_location, affected_locations, cwe, requirement_refs (the first, primary ref stays),
  severity, impact_reachable, remediation. The finding is changed and verification.corrections keeps
  {field, from, to}; after the change impact_reachable must match the severity basis.
  A different root cause is not a correction: it is a cluster split or a new finding.
- cluster_splits (only of findings in this verifier's clusters) become 'split' cluster decisions; clusters
  are recomputed.
- new_findings get global FND numbers (and M-OTHER numbers) and stay unverified: the next
  plan_verification.py pass sends them to a different verifier. Their found_by + dedup_key must be unique.
- pass_checks must cover the plan's pass_sample exactly.
Validate the result with validate.py findings (and --pre-verification while new findings are unverified).
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import clusters  # noqa: E402

CORRECTABLE = ("primary_location", "affected_locations", "cwe", "requirement_refs", "severity", "impact_reachable",
               "remediation")


def num(s):
    return int(re.search(r"(\d+)$", s).group(1))


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    fs = json.load(open(sys.argv[1]))
    plan = json.load(open(sys.argv[2]))
    vr = json.load(open(sys.argv[3]))
    me = plan["verifier"]
    by_id = {f["id"]: f for f in fs["findings"]}
    todo = {x for c in plan["clusters"] for x in c["verify"]}
    errs, done = [], set()
    if vr.get("verifier") != me:
        errs.append(f"verification.json verifier {vr.get('verifier')} != plan verifier {me}")
    for r in vr["results"]:
        fid = r["finding_id"]
        if fid not in todo:
            errs.append(f"{fid}: not in this verifier's plan")
            continue
        if fid in done:
            errs.append(f"{fid}: verified twice")
        if "verification" in by_id[fid]:
            errs.append(f"{fid}: already verified")
        done.add(fid)
        v = dict(r["verification"])
        if v["verifier"] != me:
            errs.append(f"{fid}: verification.verifier != {me}")
        if v["verifier"] == by_id[fid]["found_by"]:
            errs.append(f"{fid}: verifier == found_by")
        corr = r.get("corrections") or {}
        bad = set(corr) - set(CORRECTABLE)
        if bad:
            errs.append(f"{fid}: fields that cannot be corrected: {sorted(bad)}")
            continue
        if corr:
            if not r.get("corrections_why"):
                errs.append(f"{fid}: corrections without corrections_why")
            if "requirement_refs" in corr and (not corr["requirement_refs"]
                                               or corr["requirement_refs"][0] != by_id[fid]["requirement_refs"][0]):
                errs.append(f"{fid}: a correction cannot change the primary requirement; a different root cause "
                            f"is a new finding")
                continue
            v["corrections"] = [{"field": k, "from": by_id[fid].get(k), "to": val} for k, val in corr.items()]
            v["corrections_why"] = r.get("corrections_why", "")
            for k, val in corr.items():
                by_id[fid][k] = val
            if by_id[fid]["impact_reachable"] != (by_id[fid]["severity"].get("basis") == "cvss"):
                errs.append(f"{fid}: after corrections impact_reachable={by_id[fid]['impact_reachable']} does not match "
                            f"severity basis {by_id[fid]['severity'].get('basis')} (correct both)")
        by_id[fid]["verification"] = v
    errs += [f"{x}: not verified" for x in sorted(todo - done)]

    mine = {x for c in plan["clusters"] for x in c["verify"] + c["context"]}
    for s in vr.get("cluster_splits", []):
        f = by_id.get(s["finding_id"])
        if not f or s["finding_id"] not in mine:
            errs.append(f"cluster split: {s['finding_id']} is not in this verifier's clusters")
            continue
        fs.setdefault("cluster_decisions", []).append({"op": "split", "finding": clusters.key(f), "by": me,
                                                       "why": s["why"]})
        if f["id"] in done:
            f["verification"]["split_from_cluster"] = s["why"]

    fn = max(num(f["id"]) for f in fs["findings"])
    on = max([num(r) for f in fs["findings"] for r in f["requirement_refs"] if r.startswith("M-OTHER-")] or [0])
    added = []
    keys = {(f["found_by"], f["dedup_key"]) for f in fs["findings"]}
    for nf in vr.get("new_findings", []):
        k = (nf.get("found_by"), nf.get("dedup_key"))
        if k in keys:
            errs.append(f"new finding {nf.get('id')}: found_by + dedup_key {k} already used; make the source part unique")
        keys.add(k)
        if nf.get("found_by") != me:
            errs.append(f"new finding {nf.get('id')}: found_by must be {me}")
        if "verification" in nf or "cluster" in nf:
            errs.append(f"new finding {nf.get('id')}: must not carry verification or cluster")
        fn += 1
        nf = dict(nf, id=f"FND-{fn}")
        omap, refs = {}, []
        for r in nf["requirement_refs"]:
            if r.startswith("M-OTHER-"):
                if r not in omap:
                    on += 1
                    omap[r] = f"M-OTHER-{on}"
                r = omap[r]
            refs.append(r)
        nf["requirement_refs"] = refs
        fs["findings"].append(nf)
        added.append(nf["id"])

    want = {p["check_id"]: p["entry_checked_by"] for p in plan["pass_sample"]}
    got = set()
    for p in vr.get("pass_checks", []):
        if p["check_id"] not in want:
            errs.append(f"pass check {p['check_id']}: not in this verifier's sample")
            continue
        got.add(p["check_id"])
        if p["outcome"] == "challenged" and not p.get("evidence"):
            errs.append(f"pass check {p['check_id']}: challenged without evidence")
        fs.setdefault("pass_checks", []).append(dict(p, entry_checked_by=want[p["check_id"]], verifier=me,
                                                     round=plan["round"]))
    errs += [f"pass check {c}: sampled but not reported" for c in sorted(set(want) - got)]

    cl, cerrs = clusters.compute(fs["findings"], fs.get("cluster_decisions", []))
    errs += cerrs
    if errs:
        print("\n".join(errs), file=sys.stderr)
        sys.exit(1)
    for f in fs["findings"]:
        f["cluster"] = cl[f["id"]]
    if added:
        print(f"new findings by {me} (verify them with another verifier): {added}", file=sys.stderr)
    json.dump(fs, sys.stdout, indent=1, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
