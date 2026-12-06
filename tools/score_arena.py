#!/usr/bin/env python3
"""Score findings.json against the security-audit-arena ground truth, using the arena's own matcher,
so results are comparable with the arena's other arms.

Usage: score_arena.py <findings.json> <arena_root> <target_id> --out <file outside the run dir>

Scores one finding per cluster (its lead: tools/clusters.py) in six variants: verdicts {confirmed | confirmed+inconclusive}
× locations {primary | primary+affected (both ends) | primary+affected+path steps}. The arena's other
arms get credit for trace lines too, so 'path' is the closest comparison; 'primary' the strictest.
'affected' and 'path' also include the locations of the cluster's other members.
Run it only after the re-check loop is finished: the output names ground-truth IDs.
"""
import argparse
import json
import os
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from clusters import lead  # noqa: E402


def to_items(fs, verdicts, mode):
    out, by_cl = [], {}
    for f in fs["findings"]:
        if f.get("verification", {}).get("verdict") in verdicts:
            by_cl.setdefault(f["cluster"], []).append(f)
    for members in by_cl.values():
        f = lead(members)
        others = [m for m in members if m is not f]
        locs = []
        if mode in ("affected", "path"):
            for l in f.get("affected_locations", []) + [x for m in others for x in
                                                         [m["primary_location"]] + m.get("affected_locations", [])]:
                locs += [{"file": l["path"], "line": l["line_start"]}, {"file": l["path"], "line": l["line_end"]}]
        if mode == "path":
            for st in [st for m in [f] + others for st in m.get("path", [])]:
                for e in st["evidence"]:
                    if e.get("kind") == "code":
                        locs.append({"file": e["path"], "line": e["line_start"]})
        out.append({"id": f["id"], "verdict": f["verification"]["verdict"], "title": f["title"],
                    "file": f["primary_location"]["path"],
                    "lines": [f["primary_location"]["line_start"], f["primary_location"]["line_end"]],
                    "function": None, "cwe": f["cwe"][0], "mechanism": f["description"],
                    "severity": f["severity"].get("score", 0.0),
                    "confidence": "high" if f["verification"]["verdict"] == "confirmed" else "medium",
                    "locations": locs, "requirement": f["requirement_refs"][0]})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("findings"); ap.add_argument("arena_root"); ap.add_argument("target_id")
    ap.add_argument("--out", required=True, help="where to write the detailed score (keep it outside the run directory)")
    a = ap.parse_args()
    sys.path.insert(0, a.arena_root)
    from arena.score import score_run   # the arena's matcher

    targets = yaml.safe_load(open(os.path.join(a.arena_root, "targets.yaml")))
    tlist = targets["targets"] if isinstance(targets, dict) else targets
    target = next(t for t in tlist if t["id"] == a.target_id)
    hunks = json.load(open(os.path.join(a.arena_root, "snapshots",
                                        f"{a.target_id}-{target['vuln_commit'][:12]}-fix-hunks.json")))["hunks"]
    fs = json.load(open(a.findings))
    detail = {}
    print(f"target {a.target_id}: {len(target['known'])} known vulnerabilities")
    print(f"{'variant':34} found  scored  unmatched")
    for vname, verdicts in (("confirmed", {"confirmed"}), ("confirmed+inconclusive", {"confirmed", "inconclusive"})):
        for mode in ("primary", "affected", "path"):
            items = to_items(fs, verdicts, mode)
            rows = score_run(items, target, hunks)
            matched = {h["finding"] for r in rows for h in r["hits"]}
            key = f"{vname}/{mode}"
            print(f"{key:34} {sum(r['found'] for r in rows)}/{len(rows)}    {len(items):5}   {len(items) - len(matched)}")
            detail[key] = {"rows": [{"ghsa": r["ghsa"], "found": r["found"],
                                     "by": [items[h["finding"]]["id"] + " " + items[h["finding"]]["requirement"]
                                            for h in r["hits"]]} for r in rows],
                           "unmatched": [{"id": x["id"], "requirement": x["requirement"], "file": x["file"],
                                          "line": x["lines"][0], "title": x["title"]}
                                         for i, x in enumerate(items) if i not in matched]}
    json.dump(detail, open(a.out, "w"), indent=1, ensure_ascii=False)
    print(f"detail written to {a.out}")


if __name__ == "__main__":
    main()
