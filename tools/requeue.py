#!/usr/bin/env python3
"""The finalization loop (docs/formats.md §5): turn requeue.json into the next round's work.

  requeue.py apply-na <checklist.json> <coverage.json> <requeue.json> <findings.json> [--max-rounds 3] > checklist.json
      - propose_na items become N/A with na_source 'checker' (na_reason, na_condition, na_proposed_by),
        unreviewed: run the N/A reviewer (Stage 2 prompt, second pass) and merge_na_review.py next;
      - refute_na items become applicable, their N/A refuted by the confirmed finding (reviewer = its verifier);
      - review_na items (an inconclusive finding cites only N/A items) lose their review and list the finding
        in na_findings_to_consider: the N/A reviewer must consider it.
      Earlier reviews are kept in na_review_history.
  requeue.py review-from-fixes <checklist.json> <file with trigger_fixes>... > checklist.json
      - after apply_trigger_fixes.py narrowed a trigger to false and the checklist was rebuilt: the items that
        became N/A through it get an 'upheld' review with the fix's absence evidence, by the reviewer who made
        the fix. A confirmed finding under such an item refutes it in the next finalize (refute_na).
  requeue.py batches <checklist.json> <coverage.json> <out_dir> --first K [--requeue requeue.json] [--max 25]
                     [--max-rounds 3]
      - batches of the applicable items with no usable entry: NOT_CHECKED (including a proposed N/A the
        reviewer refuted), NA (refuted since) or missing; with --requeue also, per uncovered element, up to
        --per-element (default 4) items whose focus_elements include it (items already re-checked count). Each batch carries 'previous': the old entry and why it came back.

Round order: finalize → apply-na → N/A review → merge_na_review (→ apply_trigger_fixes → build_checklist
--previous → review-from-fixes) → batches → checkers → assemble --previous-* → Stage 3b →
plan_verification / verify / apply until no finding is unverified → finalize. Rounds are counted from 1
(the first pass); apply-na and batches refuse to start a round beyond --max-rounds. What is left then stays
NOT_CHECKED with its reason, uncovered elements are accepted or not (finalize --accepted).
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from make_batches import make  # noqa: E402


def check_round(cov, max_rounds):
    nxt = cov.get("rounds", 1) + 1
    if nxt > max_rounds:
        sys.exit(f"round {nxt} would exceed --max-rounds {max_rounds}: stop the loop; what is left stays NOT_CHECKED")


def archive(it):
    if "na_review" in it:
        it.setdefault("na_review_history", []).append(it.pop("na_review"))


def apply_na(a):
    ck = json.load(open(a.checklist))
    cov = json.load(open(a.coverage))
    rq = json.load(open(a.requeue))
    fs = json.load(open(a.findings))
    check_round(cov, a.max_rounds)
    items = {i["check_id"]: i for i in ck["items"]}
    entries = {e["check_id"]: e for e in cov["by_requirement"]}
    by_id = {f["id"]: f for f in fs["findings"]}
    errs = []
    for g in rq["propose_na"]:
        for cid in g["check_ids"]:
            it, e = items.get(cid), entries.get(cid, {})
            if not it or it["applicability"] != "applicable" or not e.get("proposed_na"):
                errs.append(f"{cid}: not an applicable item with a proposed N/A")
                continue
            if any(r.get("outcome") == "refuted" for r in [it.get("na_review", {})] + it.get("na_review_history", [])):
                errs.append(f"{cid}: its N/A was refuted before; re-check it instead of proposing N/A again")
                continue
            archive(it)
            it.update(applicability="na", na_source="checker", na_reason=e["proposed_na"], na_condition=g["condition"],
                      na_proposed_by=e["checked_by"])
            it.pop("na_trigger", None)
            it.pop("prefilled_evidence_requests", None)   # the builder attaches gap requests to applicable items only
    for r in rq["refute_na"]:
        it, f = items.get(r["check_id"]), by_id.get(r["finding_id"])
        if not it or it["applicability"] != "na" or not f or f["verification"]["verdict"] != "confirmed":
            errs.append(f"{r['check_id']}: refute_na needs an N/A item and a confirmed finding")
            continue
        loc = f["primary_location"]
        archive(it)
        it["applicability"] = "applicable"
        it["na_review"] = {"outcome": "refuted", "reviewer": f["verification"]["verifier"],
                           "evidence": [{"kind": "code", "path": loc["path"], "line_start": loc["line_start"],
                                         "line_end": loc["line_end"], "note": f"confirmed {f['id']}: {f['title']}"}],
                           "findings_considered": [f["id"]],
                           "note": f"refuted by confirmed finding {f['id']}, which cites this requirement"}
    for r in rq.get("review_na", []):
        it = items.get(r["check_id"])
        if not it or it["applicability"] != "na":
            errs.append(f"{r['check_id']}: review_na needs an N/A item")
            continue
        archive(it)
        it.setdefault("na_findings_to_consider", [])
        if r["finding_id"] not in it["na_findings_to_consider"]:
            it["na_findings_to_consider"].append(r["finding_id"])
    if errs:
        print("\n".join(errs), file=sys.stderr)
        sys.exit(1)
    json.dump(ck, sys.stdout, indent=1, ensure_ascii=False)
    sys.stdout.write("\n")


def review_from_fixes(a):
    ck = json.load(open(a.checklist))
    fixes = {}
    for p in a.files:
        for fx in json.load(open(p)).get("trigger_fixes", []):
            if fx["present"] is False and fx["by"].startswith("agent:na_reviewer:"):
                fixes[fx["trigger"]] = fx
    n = 0
    for it in ck["items"]:
        fx = fixes.get(it.get("na_trigger"))
        if it["applicability"] == "na" and it.get("na_source") == "trigger" and "na_review" not in it and fx:
            it["na_review"] = {"outcome": "upheld", "reviewer": fx["by"],
                               "evidence": [e for e in fx["evidence"] if e["kind"] == "absence"],
                               "note": f"N/A through trigger fix {fx['trigger']} -> false: {fx['why']}"}
            n += 1
    print(f"{n} item(s) reviewed through trigger fixes", file=sys.stderr)
    json.dump(ck, sys.stdout, indent=1, ensure_ascii=False)
    sys.stdout.write("\n")


def batches(a):
    ck = json.load(open(a.checklist))
    cov = json.load(open(a.coverage))
    check_round(cov, a.max_rounds)
    uncovered = set(json.load(open(a.requeue)).get("uncovered_elements", [])) if a.requeue else set()
    entries = {e["check_id"]: e for e in cov["by_requirement"]}
    select, previous = set(), {}

    def take(i, why):
        e = entries.get(i["check_id"])
        select.add(i["check_id"])
        previous[i["check_id"]] = dict({k: e[k] for k in ("status", "reason", "finding_ids", "checked_by") if k in e}
                                       if e else {}, why=why)
    app = [i for i in ck["items"] if i["applicability"] == "applicable"]
    for i in app:
        e = entries.get(i["check_id"])
        if e is None or e["status"] in ("NA", "NOT_CHECKED"):    # after apply-na, an applicable item with a
            take(i, "no usable entry")                            # proposed N/A had that N/A refuted
    # an uncovered element needs a few checks that examine it, not every check that could: up to
    # --per-element items per element (re-checked items count), preferring items not yet FAIL
    for x in sorted(uncovered):
        note = f"also examine uncovered element {x} and list it in elements_examined if you do"
        have = [c for c in select if x in next(i for i in app if i["check_id"] == c)["focus_elements"]]
        for c in have:
            previous[c]["why"] += f"; {note}"
        cand = [i for i in app if x in i["focus_elements"] and i["check_id"] not in select]
        cand.sort(key=lambda i: entries.get(i["check_id"], {}).get("status") == "FAIL")
        for i in cand[:max(0, a.per_element - len(have))]:
            take(i, f"re-check: {note}")
    if not select:
        print("nothing to re-check", file=sys.stderr)
        return
    make(ck, a.out_dir, a.max, select=select, first=a.first, prefix=f"r{cov.get('rounds', 1) + 1}-", previous=previous)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p1 = sub.add_parser("apply-na")
    for x in ("checklist", "coverage", "requeue", "findings"):
        p1.add_argument(x)
    p1.add_argument("--max-rounds", type=int, default=3)
    p2 = sub.add_parser("batches")
    p2.add_argument("checklist"); p2.add_argument("coverage"); p2.add_argument("out_dir")
    p2.add_argument("--first", type=int, required=True, help="first checker number (after those already used)")
    p2.add_argument("--requeue")
    p2.add_argument("--max", type=int, default=25)
    p2.add_argument("--max-rounds", type=int, default=3)
    p2.add_argument("--per-element", type=int, default=4)
    p3 = sub.add_parser("review-from-fixes")
    p3.add_argument("checklist"); p3.add_argument("files", nargs="+")
    a = ap.parse_args()
    {"apply-na": apply_na, "batches": batches, "review-from-fixes": review_from_fixes}[a.cmd](a)


if __name__ == "__main__":
    main()
