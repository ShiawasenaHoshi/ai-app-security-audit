#!/usr/bin/env python3
"""Finalization after Stage 4 (docs/formats.md §5).

Usage: finalize.py <checklist.json> <findings.json> <coverage.draft.json> <architecture.json> <out_dir>
                   [--accepted accepted-elements.json]
Writes <out_dir>/coverage.json and <out_dir>/requeue.json (the work of the next round, §5 loop).
accepted-elements.json: {"elements": [{"element": "CI-6", "accepted_by": "human:<name>" | ACTOR, "reason": "..."}]};
pass the same file on every later run (it is the record of the decision).

Every finding must be verified first (plan_verification.py until no finding is unverified).
- An entry's finding_ids that no longer cite the item (a verifier corrected requirement_refs) are dropped;
  a FAIL or NEEDS_EVIDENCE left without findings → NOT_CHECKED, re-check.
- FAIL whose findings are all refuted → NOT_CHECKED, re-check.
- FAIL with inconclusive and no confirmed findings → NEEDS_EVIDENCE.
- Any non-NA entry whose check_id or merged_ids contains a ref of a confirmed finding → FAIL.
- NA entry hit by a confirmed finding → requeue refute_na (the N/A is refuted by that finding).
- Inconclusive finding referenced by no entry → added to the first of its refs' entries that is not NA
  (FAIL or NEEDS_EVIDENCE keep their status, others become NEEDS_EVIDENCE); if all are NA → requeue
  review_na, unless the N/A review already considered it.
- PASS challenged by a verifier spot-check (findings.json pass_checks) and not re-checked since → NOT_CHECKED, re-check.
- NOT_CHECKED + proposed_na → requeue propose_na, grouped by na_condition, for the second N/A review;
  if that N/A was refuted before, the item is re-checked instead (no proposal ping-pong).
- suspect_checkers: checkers with a challenged PASS (plan_verification.py --pass-from-checkers).
- by_architecture, summary (with the PASS spot-check rate) and run_complete are derived.
"""
import hashlib
import json
import os
import sys


def main():
    accepted = {}
    if len(sys.argv) == 8 and sys.argv[6] == "--accepted":
        accepted = {x["element"]: x for x in json.load(open(sys.argv[7]))["elements"]}
        sys.argv = sys.argv[:6]
    if len(sys.argv) != 6:
        sys.exit(__doc__)
    ck_raw = open(sys.argv[1], "rb").read()
    ck = json.loads(ck_raw)
    fs = json.load(open(sys.argv[2]))
    draft = json.load(open(sys.argv[3]))
    arch = json.load(open(sys.argv[4]))
    out = sys.argv[5]
    by_id = {f["id"]: f for f in fs["findings"]}

    unverified = [f["id"] for f in fs["findings"] if "verification" not in f]
    if unverified:
        sys.exit(f"findings without verification (plan_verification.py, verify, apply): {unverified}")

    def verdict(fid):
        return by_id[fid]["verification"]["verdict"] if fid in by_id else None

    items = {i["check_id"]: i for i in ck["items"]}
    owner = {}
    for i in ck["items"]:
        owner[i["check_id"]] = i["check_id"]
        for m in i["merged_ids"]:
            owner[m] = i["check_id"]
    entries = {e["check_id"]: dict(e) for e in draft["by_requirement"]}
    recheck, refute_na, review_na = [], [], []

    # finding_ids that no longer cite the item (requirement_refs corrected by a verifier)
    for cid, e in list(entries.items()):
        if not e.get("finding_ids"):
            continue
        keep = [x for x in e["finding_ids"] if x not in by_id or cid in {owner.get(r) for r in by_id[x]["requirement_refs"]}]
        if keep == e["finding_ids"]:
            continue
        if keep:
            e["finding_ids"] = keep
        elif e["status"] in ("FAIL", "NEEDS_EVIDENCE"):
            gone = sorted(set(e["finding_ids"]))
            entries[cid] = {"check_id": cid, "status": "NOT_CHECKED", "checked_by": e["checked_by"],
                            "reason": f"its findings {gone} no longer cite this requirement (corrected by the verifier), recheck"}
            recheck.append(cid)
        else:
            del e["finding_ids"]

    # FAIL entries by verdict
    for cid, e in entries.items():
        if e["status"] != "FAIL":
            continue
        vs = [verdict(x) for x in e.get("finding_ids", [])]
        if "confirmed" in vs:
            continue
        if vs and all(v == "refuted" for v in vs):
            entries[cid] = {"check_id": cid, "status": "NOT_CHECKED", "reason": "findings refuted, recheck",
                            "finding_ids": e["finding_ids"], "checked_by": e["checked_by"]}
            recheck.append(cid)
        else:
            entries[cid] = {"check_id": cid, "status": "NEEDS_EVIDENCE", "finding_ids": e["finding_ids"],
                            "evidence_request": "Confirm whether these issues apply in your deployment: " + "; ".join(
                                by_id[x]["title"] for x in e["finding_ids"] if verdict(x) == "inconclusive"),
                            "elements_examined": e.get("elements_examined", []), "checked_by": e["checked_by"]}
            if e.get("evidence"):
                entries[cid]["evidence"] = e["evidence"]

    # PASS entries challenged by a spot-check, unless re-checked since (checked_by changed)
    for p in fs.get("pass_checks", []):
        e = entries.get(p["check_id"])
        if p["outcome"] == "challenged" and e and e["status"] == "PASS" and e["checked_by"] == p["entry_checked_by"]:
            entries[p["check_id"]] = {"check_id": p["check_id"], "status": "NOT_CHECKED", "checked_by": e["checked_by"],
                                      "reason": f"PASS challenged by {p['verifier']}: {p['reason'][:300]}"}
            recheck.append(p["check_id"])

    # confirmed findings fail every check they cite
    for f in fs["findings"]:
        if f["verification"]["verdict"] != "confirmed":
            continue
        src = next((e for e in entries.values() if f["id"] in e.get("finding_ids", [])), None)
        for r in f["requirement_refs"]:
            cid = owner.get(r)
            if not cid or cid not in entries:
                continue
            e = entries[cid]
            if e["status"] == "NA":
                if cid not in [x["check_id"] for x in refute_na]:
                    refute_na.append({"check_id": cid, "finding_id": f["id"]})
                continue
            if e["status"] != "FAIL":
                ex = e.get("elements_examined") or (src or {}).get("elements_examined") or \
                    [s["element"] for s in f.get("path", [])] or items[cid]["focus_elements"]
                entries[cid] = {"check_id": cid, "status": "FAIL", "finding_ids": list(e.get("finding_ids", [])),
                                "elements_examined": ex, "checked_by": e["checked_by"],
                                "note": f"set to FAIL by finalization (was {e['status']}): confirmed {f['id']} cites {r}"}
                if e.get("evidence"):
                    entries[cid]["evidence"] = e["evidence"]
                if cid in recheck:
                    recheck.remove(cid)
                e = entries[cid]
            if f["id"] not in e["finding_ids"]:
                e["finding_ids"].append(f["id"])

    # inconclusive findings referenced by no entry go to their owner entry as NEEDS_EVIDENCE
    referenced = {x for e in entries.values() for x in e.get("finding_ids", [])}
    for f in fs["findings"]:
        if f["verification"]["verdict"] != "inconclusive" or f["id"] in referenced or "out_of_checklist" in f:
            continue
        owners = list(dict.fromkeys(owner[r] for r in f["requirement_refs"] if owner.get(r) in entries))
        cid = next((c for c in owners if entries[c]["status"] != "NA"), None)
        if cid is None:
            for c in owners:
                if f["id"] not in items[c].get("na_review", {}).get("findings_considered", []):
                    review_na.append({"check_id": c, "finding_id": f["id"]})
            continue
        e = entries[cid]
        if e["status"] in ("FAIL", "NEEDS_EVIDENCE"):
            e.setdefault("finding_ids", []).append(f["id"])
        else:
            entries[cid] = {"check_id": cid, "status": "NEEDS_EVIDENCE", "finding_ids": [f["id"]],
                            "evidence_request": f"Confirm whether this issue applies in your deployment: {f['title']}",
                            "elements_examined": e.get("elements_examined", []), "checked_by": e["checked_by"],
                            "note": f"set to NEEDS_EVIDENCE by finalization (was {e['status']}): inconclusive {f['id']}"}
            if cid in recheck:
                recheck.remove(cid)

    groups = {}
    for cid, e in entries.items():
        refuted_before = any(r.get("outcome") == "refuted" for r in
                             [items[cid].get("na_review", {})] + items[cid].get("na_review_history", []))
        if e["status"] == "NOT_CHECKED" and e.get("proposed_na") and not refuted_before:
            groups.setdefault(e.get("na_condition") or "unspecified", []).append(cid)
        elif e["status"] == "NOT_CHECKED" and cid not in recheck:
            recheck.append(cid)

    # derived parts
    want = sorted({i["id"] for i in arch["interfaces"] if i.get("boundary")}
                  | {x["id"] for x in arch["context_inputs"]} | {x["id"] for x in arch["output_sinks"]},
                  key=lambda s: (s.split("-")[0], int(s.split("-")[1])))
    derived = {}
    for e in entries.values():
        if e["status"] in ("PASS", "FAIL", "NEEDS_EVIDENCE"):
            for x in e.get("elements_examined", []):
                derived.setdefault(x, set()).add(e["check_id"])
    elements = [{"element": x, "examined_by": sorted(derived.get(x, set()))} for x in want]
    uncovered = []
    for x in want:
        if not derived.get(x):
            acc = accepted.get(x)
            uncovered.append({"element": x, "accepted": True, "reason": acc["reason"], "accepted_by": acc["accepted_by"]}
                             if acc else {"element": x, "accepted": False, "reason": "no check examined this element"})
    statuses = ("PASS", "FAIL", "NA", "NEEDS_EVIDENCE", "NOT_CHECKED")
    ordered = [entries[i["check_id"]] for i in ck["items"] if i["check_id"] in entries]
    by_batch = {}
    for i in ck["items"]:
        e = entries.get(i["check_id"])
        if e:
            b = by_batch.setdefault(i["batch"], {s: 0 for s in statuses})
            b[e["status"]] += 1
    pc = fs.get("pass_checks", [])
    summary = {"total": len(ordered), **{s: sum(1 for e in ordered if e["status"] == s) for s in statuses},
               "by_batch": by_batch,
               "pass_spot_check": {"sampled": len(pc), "challenged": sum(1 for p in pc if p["outcome"] == "challenged")}}
    open_elements = [u["element"] for u in uncovered if not u["accepted"]]
    suspects = sorted({p["entry_checked_by"] for p in pc if p["outcome"] == "challenged"})
    requeue = {"round": draft.get("rounds", 1) + 1, "recheck": recheck, "refute_na": refute_na, "review_na": review_na,
               "propose_na": [{"condition": c, "check_ids": ids} for c, ids in sorted(groups.items())],
               "uncovered_elements": open_elements, "suspect_checkers": suspects}
    complete = summary["NOT_CHECKED"] == 0 and not open_elements and not recheck and not refute_na and not groups \
        and not review_na
    cov = {"run": fs["run"], "checklist_sha256": hashlib.sha256(ck_raw).hexdigest(), "run_complete": complete,
           "rounds": draft.get("rounds", 1), "limitations": [], "by_requirement": ordered,
           "by_architecture": {"elements": elements, "uncovered_elements": uncovered}, "summary": summary}
    os.makedirs(out, exist_ok=True)
    json.dump(cov, open(os.path.join(out, "coverage.json"), "w"), indent=1, ensure_ascii=False)
    json.dump(requeue, open(os.path.join(out, "requeue.json"), "w"), indent=1, ensure_ascii=False)
    print(json.dumps({k: v for k, v in summary.items() if k != "by_batch"}), file=sys.stderr)
    print(f"requeue for round {requeue['round']}: recheck {len(recheck)}, refute_na {len(refute_na)}, "
          f"review_na {len(review_na)}, "
          f"propose_na {sum(len(g) for g in groups.values())} in {len(groups)} condition(s), "
          f"uncovered elements {len(open_elements)}, checkers with a challenged PASS {suspects}", file=sys.stderr)


if __name__ == "__main__":
    main()
