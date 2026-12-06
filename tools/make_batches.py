#!/usr/bin/env python3
"""Split the applicable checklist items into checker batches.

Usage: make_batches.py <checklist.json> <out_dir> [--max N]
Writes <out_dir>/gNN.json per batch: {"batch", "checker", "check_ids", "items", "gaps", "related_status"}.

- Batches are whole checklist batch keys (chapters), packed in catalog order up to --max items (default 25);
  a chapter larger than --max gets a batch of its own.
- check_ids: the items the checker must give a status to (the checker copies it to its output).
- related_status covers both directions: the related_ids of the batch's items, and the items of other
  batches whose related_ids point at this batch's items (e.g. AISVS specializations of an ASVS check).
  Values: this_batch | applicable:<batch key> | na | delegated | not_in_checklist.
Re-check rounds use make() through tools/requeue.py with a selection of items and a 'previous' map.
"""
import argparse
import json
import os


def make(ck, out_dir, max_items=25, select=None, first=1, prefix="g", previous=None):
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

    chosen = [i for i in ck["items"] if i["applicability"] == "applicable" and (select is None or i["check_id"] in select)]
    order, counts = [], {}
    for i in chosen:
        if i["batch"] not in counts:
            order.append(i["batch"])
        counts[i["batch"]] = counts.get(i["batch"], 0) + 1
    groups, cur, n = [], [], 0
    for key in order:
        if cur and n + counts[key] > max_items:
            groups.append(cur); cur, n = [], 0
        cur.append(key); n += counts[key]
    if cur:
        groups.append(cur)

    def status(cid, ids):
        o = owner.get(cid)
        if not o:
            return "not_in_checklist"
        if o["applicability"] != "applicable":
            return o["applicability"]
        return "this_batch" if o["check_id"] in ids else f"applicable:{o['batch']}"

    os.makedirs(out_dir, exist_ok=True)
    names = []
    for n_, keys in enumerate(groups):
        items = [i for i in chosen if i["batch"] in keys]
        ids = {i["check_id"] for i in items}
        rel = {}
        for i in items:
            for r in i["related_ids"] + reverse.get(i["check_id"], []):
                rel[r] = status(r, ids)
        name = f"{prefix}{n_ + 1:02d}"
        b = {"batch": "+".join(keys), "checker": f"agent:checker:{first + n_}", "check_ids": [i["check_id"] for i in items],
             "items": items, "gaps": ck["gaps"], "related_status": rel}
        if previous is not None:
            b["previous"] = {i["check_id"]: previous[i["check_id"]] for i in items if i["check_id"] in previous}
        json.dump(b, open(os.path.join(out_dir, name + ".json"), "w"), indent=1, ensure_ascii=False)
        names.append(name)
        print(f"{name} {b['checker']} {b['batch']} {len(items)} items, {len(rel)} related")
    return names


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("checklist"); ap.add_argument("out_dir")
    ap.add_argument("--max", type=int, default=25)
    a = ap.parse_args()
    make(json.load(open(a.checklist)), a.out_dir, a.max)


if __name__ == "__main__":
    main()
