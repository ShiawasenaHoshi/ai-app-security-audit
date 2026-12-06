#!/usr/bin/env python3
"""Assemble Stage 3 batch outputs into findings.json and a draft coverage (by_requirement only), and
group findings into clusters (docs/formats.md §4 "Clusters").

Usage: assemble.py <checklist.json> <architecture.json> <out_dir> [--previous-findings F --previous-coverage C]
                   [--cluster-decisions FILE] <batch.json>...
Writes <out_dir>/findings.json, <out_dir>/coverage.draft.json and <out_dir>/merge-candidates.json.

- Local FND-/H-/M-OTHER- IDs of each batch are renumbered globally; entry references are rewritten.
- N/A items get an NA entry carrying their N/A review evidence (an N/A without an upheld review is an error).
- Delegated items get a NEEDS_EVIDENCE entry: the delegating trigger's gap request and absence evidence.
- Clusters: tools/clusters.py (narrow automatic rule + decisions). No finding is removed or rewritten.
- Candidates for a join decision go to merge-candidates.json (Stage 3b). Decisions file:
  {"decisions": [{"op": "join"|"apart", "a": KEY, "b": KEY, "by": ACTOR, "why": "..."},
                 {"op": "split", "finding": KEY, "by": ACTOR, "why": "..."}]}, KEY = {"found_by", "dedup_key"}.
  Decisions are stored in findings.json (cluster_decisions) and re-applied on every later assembly.

Re-check rounds (§5 finalization loop): pass the finalized findings and coverage of the previous round
with --previous-*; give only the new batches. Earlier findings keep their IDs, verdicts and decisions;
new ones are numbered after them. A new batch entry replaces the previous entry for that item; other
applicable items keep their previous entry (an NA entry of an item that is no longer N/A must be replaced).
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import clusters  # noqa: E402


def num(s):
    return int(re.search(r"(\d+)$", s).group(1))


def main():
    args = sys.argv[1:]
    opts = {}
    for flag in ("--previous-findings", "--previous-coverage", "--cluster-decisions"):
        if flag in args:
            i = args.index(flag)
            opts[flag] = args[i + 1]
            del args[i:i + 2]
    if len(args) < 3 or ("--previous-findings" in opts) != ("--previous-coverage" in opts):
        sys.exit(__doc__)
    ck = json.load(open(args[0]))
    arch = json.load(open(args[1]))
    out = args[2]
    batches = [json.load(open(p)) for p in args[3:]]
    items = {i["check_id"]: i for i in ck["items"]}

    prev_fs = json.load(open(opts["--previous-findings"])) if "--previous-findings" in opts else \
        {"findings": [], "hypotheses": [], "cluster_decisions": [], "pass_checks": []}
    prev_cov = json.load(open(opts["--previous-coverage"])) if "--previous-coverage" in opts else None
    findings = [dict(f) for f in prev_fs["findings"]]
    hyps = list(prev_fs.get("hypotheses", []))
    fn = max([num(f["id"]) for f in findings] or [0])
    hn = max([num(h["id"]) for h in hyps] or [0])
    on = max([num(r) for f in findings for r in f["requirement_refs"] if r.startswith("M-OTHER-")] or [0])

    new_entries, errs = {}, []
    for b in batches:
        fmap, hmap, omap = {}, {}, {}
        for f in b["findings"]:
            fn += 1
            fmap[f["id"]] = f"FND-{fn}"
            f = dict(f, id=fmap[f["id"]])
            refs = []
            for r in f["requirement_refs"]:          # M-OTHER-n are local to a batch
                if r.startswith("M-OTHER-"):
                    if r not in omap:
                        on += 1
                        omap[r] = f"M-OTHER-{on}"
                    r = omap[r]
                refs.append(r)
            f["requirement_refs"] = refs
            findings.append(f)
        for h in b.get("hypotheses", []):
            hn += 1
            hmap[h["id"]] = f"H-{hn}"
            h = dict(h, id=hmap[h["id"]])
            if h.get("status") == "promoted" and h.get("resolution") in fmap:
                h["resolution"] = fmap[h["resolution"]]
            hyps.append(h)
        for e in b["entries"]:
            e = dict(e)
            if "finding_ids" in e:
                e["finding_ids"] = [fmap[x] for x in e["finding_ids"]]
            if "hypothesis_ids" in e:
                e["hypothesis_ids"] = [hmap[x] for x in e["hypothesis_ids"]]
            if e["check_id"] in new_entries:
                errs.append(f"{e['check_id']}: entries in more than one batch")
            new_entries[e["check_id"]] = e

    prev_entries = {e["check_id"]: e for e in (prev_cov or {}).get("by_requirement", [])}
    dropped = sorted(set(prev_entries) - set(items))
    if dropped:
        print(f"previous entries for items no longer in the checklist dropped: {dropped}", file=sys.stderr)
    entries = []
    for cid, it in items.items():
        if it["applicability"] == "na":
            r = it.get("na_review")
            if not r or r["outcome"] != "upheld":
                errs.append(f"{cid}: N/A without an upheld review (run the N/A review first)")
                continue
            if cid in new_entries:
                errs.append(f"{cid}: batch entry for an N/A item")
            entries.append({"check_id": cid, "status": "NA", "na_reason": it["na_reason"], "evidence": r["evidence"],
                            "checked_by": r["reviewer"]})
        elif it["applicability"] == "delegated":
            ev, req = [], []
            for t in it["delegated_to"].split("|"):
                tr = arch["triggers"][t]
                ev += tr["evidence"]
                g = next((x for x in arch["gaps"] if x["id"] == tr.get("gap")), None)
                if g:
                    req.append(g["request"])
            entries.append({"check_id": cid, "status": "NEEDS_EVIDENCE", "evidence": ev,
                            "evidence_request": " / ".join(dict.fromkeys(req)) or f"Provide evidence for {cid}",
                            "checked_by": "script:assemble",
                            "note": f"delegated to deployment via {it['delegated_to']}"})
        elif cid in new_entries:
            entries.append(new_entries[cid])
        elif cid in prev_entries and prev_entries[cid]["status"] != "NA":
            entries.append(prev_entries[cid])
        else:
            errs.append(f"{cid}: applicable item has no entry in any batch"
                        + (" (its previous entry is NA: the N/A was refuted, re-check it)" if cid in prev_entries else ""))
    errs += [f"{c}: entry for an item that is not applicable" for c in new_entries
             if c in items and items[c]["applicability"] != "applicable"]
    errs += [f"{c}: entry for an item outside the checklist" for c in new_entries if c not in items]

    decisions = list(prev_fs.get("cluster_decisions", []))
    if "--cluster-decisions" in opts:
        for d in json.load(open(opts["--cluster-decisions"]))["decisions"]:
            if d not in decisions:
                decisions.append(d)
    for f in findings:
        f.pop("cluster", None)
    cl, cerrs = clusters.compute(findings, decisions)
    errs += cerrs
    if errs:
        print("\n".join(errs), file=sys.stderr)
        sys.exit(1)
    for f in findings:
        f["cluster"] = cl[f["id"]]
    cand = clusters.candidates(findings)

    rounds = (prev_cov or {}).get("rounds", 0) + 1
    os.makedirs(out, exist_ok=True)
    json.dump({"run": dict(ck["run"]), "findings": findings, "hypotheses": hyps, "cluster_decisions": decisions,
               "pass_checks": prev_fs.get("pass_checks", [])},
              open(os.path.join(out, "findings.json"), "w"), indent=1, ensure_ascii=False)
    json.dump({"rounds": rounds, "by_requirement": entries}, open(os.path.join(out, "coverage.draft.json"), "w"),
              indent=1, ensure_ascii=False)
    json.dump(cand, open(os.path.join(out, "merge-candidates.json"), "w"), indent=1, ensure_ascii=False)
    sizes = {}
    for c in cl.values():
        sizes[c] = sizes.get(c, 0) + 1
    print(f"round {rounds}: {len(findings)} findings ({len(findings) - len(prev_fs['findings'])} new) in {len(sizes)} clusters "
          f"({sum(1 for n in sizes.values() if n > 1)} with several members), {len(hyps)} hypotheses, "
          f"{len(entries)} entries, {len(cand)} merge candidates for review", file=sys.stderr)


if __name__ == "__main__":
    main()
