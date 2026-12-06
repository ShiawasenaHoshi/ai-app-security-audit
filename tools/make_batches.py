#!/usr/bin/env python3
"""Split the applicable checklist items into checker batches.

Usage: make_batches.py <checklist.json> <out_dir> [--max N]
Writes <out_dir>/gNN.json per batch: {"batch", "checker", "items", "gaps", "related_status"}.

- Batches are whole checklist batch keys (chapters), packed in catalog order up to --max items (default 25);
  a chapter larger than --max gets a batch of its own.
- related_status covers both directions: the related_ids of the batch's items, and the items of other
  batches whose related_ids point at this batch's items (e.g. AISVS specializations of an ASVS check).
  Values: this_batch | applicable:<batch key> | na | delegated | not_in_checklist.
"""
import argparse
import json
import os


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("checklist"); ap.add_argument("out_dir")
    ap.add_argument("--max", type=int, default=25)
    a = ap.parse_args()
    ck = json.load(open(a.checklist))
    owner = {}
    for i in ck["items"]:
        owner[i["check_id"]] = i
        for m in i["merged_ids"]:
            owner[m] = i
    reverse = {}
    for i in ck["items"]:
        for r in i["related_ids"]:
            o = owner.get(r)
            if o:
                reverse.setdefault(o["check_id"], []).append(i["check_id"])

    order, counts = [], {}
    for i in ck["items"]:
        if i["applicability"] == "applicable":
            if i["batch"] not in counts:
                order.append(i["batch"])
            counts[i["batch"]] = counts.get(i["batch"], 0) + 1
    groups, cur, n = [], [], 0
    for key in order:
        if cur and n + counts[key] > a.max:
            groups.append(cur); cur, n = [], 0
        cur.append(key); n += counts[key]
    if cur:
        groups.append(cur)

    def status(cid, keys):
        o = owner.get(cid)
        if not o:
            return "not_in_checklist"
        if o["applicability"] != "applicable":
            return o["applicability"]
        return "this_batch" if o["batch"] in keys else f"applicable:{o['batch']}"

    os.makedirs(a.out_dir, exist_ok=True)
    for n_, keys in enumerate(groups, 1):
        items = [i for i in ck["items"] if i["batch"] in keys and i["applicability"] == "applicable"]
        rel = {}
        for i in items:
            for r in i["related_ids"] + reverse.get(i["check_id"], []):
                rel[r] = status(r, keys)
        name = f"g{n_:02d}"
        json.dump({"batch": "+".join(keys), "checker": f"agent:checker:{n_}", "items": items, "gaps": ck["gaps"],
                   "related_status": rel}, open(os.path.join(a.out_dir, name + ".json"), "w"), indent=1,
                  ensure_ascii=False)
        print(f"{name} {'+'.join(keys)} {len(items)} items, {len(rel)} related")


if __name__ == "__main__":
    main()
