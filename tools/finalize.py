#!/usr/bin/env python3
"""Finalization after Stage 4 (docs/formats.md §5), steps 1–2 and 5.

Usage: finalize.py <checklist.json> <findings.json> <coverage.draft.json> <architecture.json> <out_dir> [--challenges verification.json]
Writes <out_dir>/coverage.json and <out_dir>/requeue.json.

- Duplicates are resolved to kept findings.
- FAIL whose findings are all refuted → NOT_CHECKED (re-queued).
- FAIL with only inconclusive findings → NEEDS_EVIDENCE.
- Any non-NA entry whose check_id or merged_ids contains a ref of a confirmed finding → FAIL.
- NA entry hit by a confirmed finding → listed in requeue.json as an N/A to refute (manual step 3).
- Checker proposals (NOT_CHECKED + proposed_na) → listed in requeue.json for the second N/A review.
- PASS entries challenged by the verifier (verification.json pass_challenges) → NOT_CHECKED, re-queued.
- by_architecture, summary and run_complete are derived; uncovered elements start unaccepted.
"""
import hashlib
import json
import os
import sys


def main():
    challenges = []
    if len(sys.argv) == 8 and sys.argv[6] == "--challenges":
        challenges = json.load(open(sys.argv[7])).get("pass_challenges", [])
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

    def kept(fid):
        f = by_id.get(fid)
        while f and f.get("duplicate_of"):
            f = by_id[f["duplicate_of"]]
        return f

    def verdict(fid):
        k = kept(fid)
        return k.get("verification", {}).get("verdict") if k else None

    unverified = [f["id"] for f in fs["findings"] if not f.get("duplicate_of") and "verification" not in f]
    if unverified:
        sys.exit(f"findings without verification (run the verifier on them first): {unverified}")

    items = {i["check_id"]: i for i in ck["items"]}
    owner = {}
    for i in ck["items"]:
        owner[i["check_id"]] = i["check_id"]
        for m in i["merged_ids"]:
            owner[m] = i["check_id"]
    entries = {e["check_id"]: dict(e) for e in draft["by_requirement"]}
    requeue = {"recheck": [], "refute_na": [], "proposed_na": []}

    # step 2a: FAIL entries by verdict
    for cid, e in entries.items():
        if e["status"] != "FAIL":
            continue
        e["finding_ids"] = list(dict.fromkeys(kept(x)["id"] for x in e.get("finding_ids", []) if kept(x)))
        vs = [verdict(x) for x in e["finding_ids"]]
        if "confirmed" in vs:
            continue
        if vs and all(v == "refuted" for v in vs):
            entries[cid] = {"check_id": cid, "status": "NOT_CHECKED", "reason": "findings refuted, recheck",
                            "finding_ids": e["finding_ids"], "checked_by": e["checked_by"]}
            requeue["recheck"].append(cid)
        else:
            entries[cid] = {"check_id": cid, "status": "NEEDS_EVIDENCE", "finding_ids": e["finding_ids"],
                            "evidence_request": "Confirm whether these issues apply in your deployment: " + "; ".join(
                                by_id[x]["title"] for x in e["finding_ids"]),
                            "elements_examined": e.get("elements_examined", []), "checked_by": e["checked_by"]}
            if e.get("evidence"):
                entries[cid]["evidence"] = e["evidence"]

    # step 2b: confirmed findings fail every check they cite
    for f in fs["findings"]:
        if f.get("duplicate_of") or f.get("verification", {}).get("verdict") != "confirmed":
            continue
        src = next((e for e in entries.values() if f["id"] in e.get("finding_ids", [])), None)
        for r in f["requirement_refs"]:
            cid = owner.get(r)
            if not cid or cid not in entries:
                continue
            e = entries[cid]
            if e["status"] == "NA":
                if cid not in requeue["refute_na"]:
                    requeue["refute_na"].append(cid)
                continue
            if e["status"] != "FAIL":
                ex = e.get("elements_examined") or (src or {}).get("elements_examined") or \
                    [s["element"] for s in f.get("path", [])] or items[cid]["focus_elements"]
                entries[cid] = {"check_id": cid, "status": "FAIL", "finding_ids": list(e.get("finding_ids", [])),
                                "elements_examined": ex, "checked_by": e["checked_by"],
                                "note": f"set to FAIL by finalization (was {e['status']}): confirmed {f['id']} cites {r}"}
                if e.get("evidence"):
                    entries[cid]["evidence"] = e["evidence"]
                if cid in requeue["recheck"]:
                    requeue["recheck"].remove(cid)
                e = entries[cid]
            if f["id"] not in e["finding_ids"]:
                e["finding_ids"].append(f["id"])

    for ch in challenges:
        cid = ch["check_id"]
        if entries.get(cid, {}).get("status") == "PASS":
            entries[cid] = {"check_id": cid, "status": "NOT_CHECKED", "checked_by": entries[cid]["checked_by"],
                            "reason": f"PASS challenged by verifier: {ch['reason'][:300]}"}
            requeue["recheck"].append(cid)

    # step 2c: inconclusive findings referenced by no entry go to their owner entry as NEEDS_EVIDENCE
    referenced = {x for e in entries.values() for x in e.get("finding_ids", [])}
    for f in fs["findings"]:
        if f.get("duplicate_of") or f.get("verification", {}).get("verdict") != "inconclusive" or f["id"] in referenced \
                or "out_of_checklist" in f:
            continue
        cid = owner.get(f["requirement_refs"][0])
        e = entries.get(cid)
        if not e or e["status"] in ("FAIL", "NA"):
            if e and e["status"] == "NA" and cid not in requeue["refute_na"]:
                requeue["refute_na"].append(cid)
            continue
        if e["status"] == "NEEDS_EVIDENCE":
            e.setdefault("finding_ids", []).append(f["id"])
        else:
            entries[cid] = {"check_id": cid, "status": "NEEDS_EVIDENCE", "finding_ids": [f["id"]],
                            "evidence_request": f"Confirm whether this issue applies in your deployment: {f['title']}",
                            "elements_examined": e.get("elements_examined", []), "checked_by": e["checked_by"],
                            "note": f"set to NEEDS_EVIDENCE by finalization (was {e['status']}): inconclusive {f['id']}"}
            if cid in requeue["recheck"]:
                requeue["recheck"].remove(cid)

    for cid, e in entries.items():
        if e["status"] == "NOT_CHECKED" and e.get("proposed_na"):
            requeue["proposed_na"].append(cid)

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
    uncovered = [{"element": x, "accepted": False, "reason": "no check examined this element"}
                 for x in want if not derived.get(x)]
    statuses = ("PASS", "FAIL", "NA", "NEEDS_EVIDENCE", "NOT_CHECKED")
    ordered = [entries[i["check_id"]] for i in ck["items"] if i["check_id"] in entries]
    by_batch = {}
    for i in ck["items"]:
        e = entries.get(i["check_id"])
        if e:
            b = by_batch.setdefault(i["batch"], {s: 0 for s in statuses})
            b[e["status"]] += 1
    summary = {"total": len(ordered), **{s: sum(1 for e in ordered if e["status"] == s) for s in statuses},
               "by_batch": by_batch}
    complete = summary["NOT_CHECKED"] == 0 and not uncovered and not any(requeue.values())
    cov = {"run": fs["run"], "checklist_sha256": hashlib.sha256(ck_raw).hexdigest(), "run_complete": complete,
           "limitations": [], "by_requirement": ordered,
           "by_architecture": {"elements": elements, "uncovered_elements": uncovered}, "summary": summary}
    os.makedirs(out, exist_ok=True)
    json.dump(cov, open(os.path.join(out, "coverage.json"), "w"), indent=1, ensure_ascii=False)
    json.dump(requeue, open(os.path.join(out, "requeue.json"), "w"), indent=1)
    print(json.dumps({k: v for k, v in summary.items() if k != "by_batch"}), file=sys.stderr)
    print(f"requeue: { {k: len(v) for k, v in requeue.items()} }, uncovered elements: {len(uncovered)}", file=sys.stderr)


if __name__ == "__main__":
    main()
