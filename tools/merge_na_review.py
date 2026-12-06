#!/usr/bin/env python3
"""Merge an N/A reviewer's output into checklist.json.

Usage: merge_na_review.py <checklist.json> <na_review.json> > checklist.merged.json

Rules (docs/formats.md §3):
  - every N/A item of the checklist must be reviewed exactly once; no reviews for other items;
  - upheld → stays N/A, review attached (must contain absence evidence — enforced by the schema);
  - refuted → applicability becomes 'applicable', review attached;
  - the reviewer must differ from the proposer of a checker-sourced N/A;
  - findings listed in na_findings_to_consider must appear in the review's findings_considered.
Trigger fixes (trigger_fixes) are listed on stderr; apply them with apply_trigger_fixes.py and
rebuild with build_checklist.py --previous <merged checklist>.
The merged checklist is then validated with validate.py checklist.
"""
import json
import sys


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    ck = json.load(open(sys.argv[1]))
    rv = json.load(open(sys.argv[2]))
    errs = []
    reviews = {}
    for it in rv["items"]:
        cid = it["check_id"]
        if cid in reviews:
            errs.append(f"{cid}: reviewed twice")
        reviews[cid] = it["na_review"]
    na = {i["check_id"]: i for i in ck["items"] if i["applicability"] == "na" and "na_review" not in i}
    for cid in sorted(set(na) - set(reviews)):
        errs.append(f"{cid}: N/A item not reviewed")
    for cid in sorted(set(reviews) - set(na)):
        errs.append(f"{cid}: review for an item that is not an unreviewed N/A")
    for cid, r in reviews.items():
        if cid not in na:
            continue
        it = na[cid]
        if it.get("na_proposed_by") and it["na_proposed_by"] == r.get("reviewer"):
            errs.append(f"{cid}: reviewer is the proposer")
        need = set(it.get("na_findings_to_consider", [])) - set(r.get("findings_considered", []))
        if need:
            errs.append(f"{cid}: review must consider findings {sorted(need)} (findings_considered)")
        it.pop("na_findings_to_consider", None)
        it["na_review"] = r
        if r["outcome"] == "refuted":
            it["applicability"] = "applicable"
    for t in rv.get("trigger_fixes", []):
        print(f"trigger fix: {t['trigger']} -> {t['present']} ({t['why'][:120]}); apply with apply_trigger_fixes.py",
              file=sys.stderr)
    if errs:
        print("\n".join(errs), file=sys.stderr)
        sys.exit(1)
    json.dump(ck, sys.stdout, indent=1, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
