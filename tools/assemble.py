#!/usr/bin/env python3
"""Assemble Stage 3 batch outputs into findings.json and a draft coverage (by_requirement only),
then run the merge step (docs/formats.md §4 "Merge").

Usage: assemble.py <checklist.json> <out_dir> <batch.json>...
Writes <out_dir>/findings.json (pre-verification) and <out_dir>/coverage.draft.json.

- Local FND-/H- IDs of each batch are renumbered globally; entry references are rewritten.
- N/A items of the checklist get an NA entry carrying their N/A review evidence.
- Merge: findings whose primary_location is in the same file with overlapping lines (±TOL)
  and that share a CWE are grouped; the highest-scoring one is kept, the others get duplicate_of,
  and their requirement_refs and affected locations are added to the kept finding.
"""
import json
import os
import sys

TOL = 15
GENERIC_CWE = {"NVD-CWE-noinfo", "NVD-CWE-Other", "CWE-693", "CWE-284", "CWE-20", "CWE-710", "CWE-664", "CWE-707"}
FAMILIES = [  # CWEs in one family are treated as compatible for merging
    {"CWE-77", "CWE-78", "CWE-88"}, {"CWE-74", "CWE-1427", "CWE-94", "CWE-95"},
    {"CWE-862", "CWE-863", "CWE-285", "CWE-639", "CWE-306", "CWE-287"},
    {"CWE-200", "CWE-209", "CWE-532", "CWE-497", "CWE-538"}, {"CWE-400", "CWE-770", "CWE-1325", "CWE-834", "CWE-799"},
    {"CWE-79", "CWE-80", "CWE-116"}, {"CWE-89", "CWE-564"}, {"CWE-362", "CWE-366", "CWE-367"},
    {"CWE-22", "CWE-23", "CWE-36"}, {"CWE-918"}, {"CWE-502"}, {"CWE-798", "CWE-259", "CWE-522", "CWE-312"},
]


def family(c):
    for fam in FAMILIES:
        if c in fam:
            return frozenset(fam)
    return frozenset([c])


def compatible(a, b):
    fa = {family(c) for c in a if c not in GENERIC_CWE}
    fb = {family(c) for c in b if c not in GENERIC_CWE}
    return bool(fa & fb)


def overlap(a, b):
    return a["path"] == b["path"] and a["line_start"] <= b["line_end"] + TOL and b["line_start"] <= a["line_end"] + TOL


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    ck = json.load(open(sys.argv[1]))
    out = sys.argv[2]
    batches = [json.load(open(p)) for p in sys.argv[3:]]
    items = {i["check_id"]: i for i in ck["items"]}

    findings, hyps, entries = [], [], []
    fn = hn = on = 0
    ck_refs = {r for i in ck["items"] for r in [i["check_id"]] + i["related_ids"] + i["merged_ids"]}
    for b in batches:
        fmap, hmap = {}, {}
        omap = {}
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
            entries.append(e)

    seen = {e["check_id"] for e in entries}
    errs = []
    for cid, it in items.items():
        if it["applicability"] == "na":
            r = it.get("na_review")
            if not r or r["outcome"] != "upheld":
                errs.append(f"{cid}: N/A without an upheld review")
                continue
            entries.append({"check_id": cid, "status": "NA", "na_reason": it["na_reason"], "evidence": r["evidence"],
                            "checked_by": r["reviewer"]})
        elif cid not in seen:
            errs.append(f"{cid}: applicable item has no entry in any batch")
    dup = [c for c in seen if sum(1 for e in entries if e["check_id"] == c) > 1]
    errs += [f"{c}: entries in more than one batch" for c in dup]
    if errs:
        print("\n".join(errs), file=sys.stderr)
        sys.exit(1)

    # Merge step
    order = sorted(findings, key=lambda f: -f["severity"]["score"])
    kept = []
    for f in order:
        home = next((k for k in kept if overlap(k["primary_location"], f["primary_location"])
                     and compatible(k["cwe"], f["cwe"])), None)
        if home is None:
            kept.append(f)
            continue
        f["duplicate_of"] = home["id"]
        for r in f["requirement_refs"]:
            if r not in home["requirement_refs"] and (r in ck_refs or "out_of_checklist" in home):
                home["requirement_refs"].append(r)
        locs = home.setdefault("affected_locations", [])
        for loc in [f["primary_location"]] + f.get("affected_locations", []):
            if loc not in locs and loc != home["primary_location"]:
                locs.append(loc)
        print(f"merge: {f['id']} -> {home['id']} ({f['primary_location']['path']})", file=sys.stderr)

    run = {k: v for k, v in ck["run"].items()}
    os.makedirs(out, exist_ok=True)
    json.dump({"run": run, "findings": findings, "hypotheses": hyps},
              open(os.path.join(out, "findings.json"), "w"), indent=1, ensure_ascii=False)
    json.dump({"by_requirement": entries}, open(os.path.join(out, "coverage.draft.json"), "w"), indent=1,
              ensure_ascii=False)
    print(f"{len(findings)} findings ({len(findings) - len(kept)} merged as duplicates), {len(hyps)} hypotheses, "
          f"{len(entries)} entries", file=sys.stderr)


if __name__ == "__main__":
    main()
