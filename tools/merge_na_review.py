#!/usr/bin/env python3
"""Merge an N/A reviewer's output into checklist.json.

Usage: merge_na_review.py <checklist.json> <na_review.json> > checklist.merged.json

Rules (docs/formats.md §3):
  - every N/A item of the checklist must be reviewed exactly once; no reviews for other items;
  - upheld → stays N/A, review attached (must contain absence evidence — enforced by the schema);
  - refuted → applicability becomes 'applicable', review attached;
  - the reviewer must differ from the proposer of a checker-sourced N/A.
Architecture fixes suggested in by_trigger are printed to stderr; apply them to
architecture.json and rebuild with build_checklist.py --previous <merged checklist>.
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
        it["na_review"] = r
        if r["outcome"] == "refuted":
            it["applicability"] = "applicable"
    for t in rv.get("by_trigger", []):
        if t.get("architecture_fix"):
            print(f"architecture fix suggested for {t['trigger']} ({t['verdict']}): {t['architecture_fix']}", file=sys.stderr)
    if errs:
        print("\n".join(errs), file=sys.stderr)
        sys.exit(1)
    json.dump(ck, sys.stdout, indent=1, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
