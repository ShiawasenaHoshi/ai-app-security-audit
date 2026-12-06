#!/usr/bin/env python3
"""Stage 6: render report.md from the JSON artifacts. Deterministic: no model involved.

Usage: render_report.py <architecture.json> <checklist.json> <findings.json> <coverage.json> [--architecture-md FILE] > report.md

Sections: executive summary; summary; scope and triggers; issues with an exploitable path; control gaps;
unconfirmed issues; refuted findings; open hypotheses; what to ask the team; coverage by chapter;
N/A requirements; not checked; appendix with the architecture document.

An issue is a cluster of findings with one root cause (tools/clusters.py). It is shown once, led by its
most urgent confirmed finding, with the other members' requirements and locations.
"""
import argparse
import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from clusters import lead  # noqa: E402
from severity import band, label, rank  # noqa: E402

BANDS = ["Critical", "High", "Medium", "Low", "None"]


def loc(l):
    return f"`{l['path']}:{l['line_start']}`" + (f"–{l['line_end']}" if l["line_end"] != l["line_start"] else "")


def short(t, n=140):
    return t if len(t) <= n else t[:n].rstrip() + "…"


def finding_md(f, req_text, others=()):
    """One issue: the lead finding f plus the other members of its cluster."""
    s = f["severity"]
    conf = [o for o in others if o["verification"]["verdict"] == "confirmed"]
    refs = list(dict.fromkeys(f["requirement_refs"] + [r for o in conf for r in o["requirement_refs"]]))
    locs = [x for x in f.get("affected_locations", [])] + [o["primary_location"] for o in conf]
    locs = [x for i, x in enumerate(locs) if x != f["primary_location"] and x not in locs[:i]]
    ids = f["id"] + (" + " + ", ".join(o["id"] for o in others) if others else "")
    out = [f"### {f['title']} ({ids})", "",
           f"**{label(f)}**" + (f" · `{s['vector']}`" if s["basis"] == "cvss" else "") + f" · {', '.join(f['cwe'])} · "
           f"verified: {f['verification']['verdict']} · evidence level {f['evidence_level']}", "",
           f["description"], "",
           "**Requirements:** " + "; ".join(f"`{r}`" + (f" — {short(req_text[r])}" if r in req_text else "")
                                           for r in refs), "",
           f"**Where:** {loc(f['primary_location'])}" + ("; also " + ", ".join(loc(x) for x in locs[:8]) if locs else ""), ""]
    if s["basis"] == "control_gap":
        out += [f"**Why no reachable consequence:** {s['rationale']}", ""]
    if f.get("path"):
        out.append(f"**Path** (attacker {f.get('attacker')}):")
        for st in f["path"]:
            ev = next((e for e in st["evidence"] if e.get("kind") == "code"), None)
            out.append(f"{st['step']}. {st['element']}: {st['action']}" + (f" ({loc(ev)})" if ev else ""))
        out.append("")
    if f.get("preconditions"):
        out.append("**Preconditions:** " + "; ".join(f"{p['condition']} (not exploitable if: {p['broken_by']})"
                                                     for p in f["preconditions"]))
        out.append("")
    out += [f"**Impact:** {f['impact']['description']}", "",
            f"**Fix ({f['remediation']['priority']}):** {f['remediation']['text']}", "",
            f"<details><summary>Verification</summary>\n\n{f['verification']['attempted']}"
            + "".join(f"\n\nCorrected {c['field']}: {json.dumps(c['from'])} → {json.dumps(c['to'])}"
                      for c in f["verification"].get("corrections", []))
            + (f"\n\nWhy corrected: {f['verification']['corrections_why']}" if f["verification"].get("corrections_why") else "")
            + "".join(f"\n\n{o['id']} ({o['found_by']}, `{o['requirement_refs'][0]}`): {o['verification']['verdict']}"
                      for o in others) + "\n\n</details>", ""]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("architecture"); ap.add_argument("checklist"); ap.add_argument("findings"); ap.add_argument("coverage")
    ap.add_argument("--architecture-md")
    a = ap.parse_args()
    arch = json.load(open(a.architecture)); ck = json.load(open(a.checklist))
    fs = json.load(open(a.findings)); cov = json.load(open(a.coverage))
    run = fs["run"]
    items = {i["check_id"]: i for i in ck["items"]}
    req_text = {}
    for i in ck["items"]:
        parts = i["text"].split("\n\nMerged ")
        req_text[i["check_id"]] = parts[0]
        for p in parts[1:]:
            mid, _, txt = p.partition(": ")
            req_text[mid] = txt
    unverified = [f["id"] for f in fs["findings"] if "verification" not in f]
    if unverified:
        raise SystemExit(f"findings without verification, run Stage 4 first: {unverified}")
    by_cl = collections.defaultdict(list)
    for f in fs["findings"]:
        by_cl[f["cluster"]].append(f)
    issues = []          # (lead, other members, status of the issue)
    for c, members in by_cl.items():
        vs = {f["verification"]["verdict"] for f in members}
        st = "confirmed" if "confirmed" in vs else "inconclusive" if "inconclusive" in vs else "refuted"
        if st == "refuted":
            continue
        ld = lead([f for f in members if f["verification"]["verdict"] == st])
        issues.append((ld, [f for f in members if f is not ld and f["verification"]["verdict"] != "refuted"], st))
    issues.sort(key=lambda x: (rank(x[0]), x[0]["id"]))
    conf = [x for x in issues if x[2] == "confirmed"]
    exploit = [x for x in conf if x[0]["severity"]["basis"] == "cvss"]
    gaps = [x for x in conf if x[0]["severity"]["basis"] == "control_gap"]
    unconf = [x for x in issues if x[2] == "inconclusive"]
    by_v = collections.defaultdict(list)
    for f in fs["findings"]:
        by_v[f["verification"]["verdict"]].append(f)
    S = cov["summary"]
    psc = S.get("pass_spot_check", {"sampled": 0, "challenged": 0})

    o = [f"# Security audit report — {run['target']['name']}", "",
         f"Commit `{run['target']['commit']}` · level {ck['run']['level']} · ASVS {run['catalogs']['asvs']} + AISVS "
         f"{run['catalogs']['aisvs']} (mapping {run['catalogs']['mapping']}) · run `{run['run_id']}`"
         + (f" · models: " + ", ".join(f"{k} {v}" for k, v in run.get("models", {}).items()) if run.get("models") else ""), ""]
    # executive summary: what a reader needs if they read nothing else
    decided = S["PASS"] + S["FAIL"] + S["NA"]
    gaps_by_id = {g["id"]: g for g in arch["gaps"]}
    ask = collections.Counter(p["gap"] for e in cov["by_requirement"] if e["status"] == "NEEDS_EVIDENCE"
                              for p in items.get(e["check_id"], {}).get("prefilled_evidence_requests", []))
    o += ["## Executive summary", "",
          f"{len(exploit)} issue(s) with a reachable consequence and {len(gaps)} control gap(s) without one were confirmed"
          + (f"; the most severe is {label(exploit[0][0])}." if exploit else "."), ""]
    first = [x for x in conf if rank(x[0])[0] <= 1][:5]      # Critical/High/Medium and high-priority gaps
    if first:
        o += ["**Fix first:**", ""] + [f"- **{label(x[0])}** — {x[0]['title']} ({loc(x[0]['primary_location'])})"
                                       for x in first] + [""]
    if ask:
        o += ["**Most decisive questions for the team:**", ""] + [
            f"- {gaps_by_id.get(g, {}).get('description', g)} (decides {n} requirement(s))" for g, n in ask.most_common(3)] + [""]
    o += [f"**How complete this is:** {decided} of {S['total']} in-scope requirements are decided (PASS, FAIL or N/A); "
          f"{S['NEEDS_EVIDENCE']} need evidence from the team, {S['NOT_CHECKED']} were not checked."
          + (f" Verifiers re-examined a random sample of {psc['sampled']} PASS results and overturned {psc['challenged']}"
             f" ({100 * psc['challenged'] // max(psc['sampled'], 1)}%): read the remaining PASS results with that error rate in mind."
             if psc["sampled"] else " PASS results were not spot-checked."), ""]
    o += ["## Summary", "",
          f"- **{len(conf)} confirmed issues** ({len(by_v['confirmed'])} findings before grouping by root cause): "
          f"{len(exploit)} with a reachable consequence, {len(gaps)} control gaps. " +
          (f"By severity: " + ", ".join(f"{b} {n}" for b in BANDS for n in [sum(1 for x in exploit if band(x[0]['severity']['score']) == b)] if n) + "." if exploit else ""),
          f"- {len(unconf)} unconfirmed issues, {len(by_v['refuted'])} findings refuted by the verifier; "
          f"{sum(1 for h in fs.get('hypotheses', []) if h['status'] == 'open')} open hypotheses.",
          f"- **Requirements:** {S['total']} in scope at this level — PASS {S['PASS']}, FAIL {S['FAIL']}, "
          f"NEEDS_EVIDENCE {S['NEEDS_EVIDENCE']}, N/A {S['NA']}, NOT_CHECKED {S['NOT_CHECKED']}.",
          f"- **Coverage complete:** {'yes' if cov['run_complete'] else 'no'}"
          + (f" — {len(cov['by_architecture']['uncovered_elements'])} architecture element(s) not examined" if cov['by_architecture']['uncovered_elements'] else "") + ".", ""]
    if cov.get("limitations"):
        o += ["**Limitations:** " + "; ".join(cov["limitations"]), ""]

    o += ["## Scope", "", arch["summary"], "", "Target type: " + ", ".join(arch["target_type"]) + ".", "",
          "| Trigger | Value | Note |", "|---|---|---|"]
    for t, v in arch["triggers"].items():
        if v["present"] is not False:
            val = str(v["present"]).lower() if isinstance(v["present"], bool) else v["present"]
            o.append(f"| {t} | {val} | {(v.get('note') or '')[:120]} |")
    o += ["", "Triggers not listed are absent (with a documented search).", ""]

    o += ["## Issues with a reachable consequence", "", "Scored with CVSS 4.0 of the consequence an attacker can reach.", ""]
    for f, others, _ in exploit:
        o += finding_md(f, req_text, others)
    if not exploit:
        o += ["None.", ""]
    o += ["## Control gaps", "", "Requirements of the standards that the code does not meet, with no consequence shown to "
          "be reachable. Priority comes from the requirement level and the sensitivity of the data the control protects "
          "(L1 and sensitive data: high; one of the two: medium; neither: low).", ""]
    for f, others, _ in gaps:
        o += finding_md(f, req_text, others)
    if not gaps:
        o += ["None.", ""]

    if unconf:
        o += ["## Unconfirmed issues", ""]
        for f, others, _ in unconf:
            o += finding_md(f, req_text, others)
    if by_v["refuted"]:
        o += ["## Refuted by the verifier", ""] + [f"- {f['id']} — {f['title']}: {f['verification']['attempted'][:300]}"
                                                  for f in by_v["refuted"]] + [""]
    hyp = [h for h in fs.get("hypotheses", []) if h["status"] == "open"]
    if hyp:
        o += ["## Open hypotheses", ""] + [f"- **{h['id']}** ({', '.join(h['check_ids'])}): {h['description']} "
                                          f"*Missing:* {h['missing']}" for h in hyp] + [""]

    # What to ask: first the open questions about the deployment (gaps), each with the requirements that
    # depend on it; then remaining per-requirement requests.
    by_gap, per_item = collections.defaultdict(list), []
    for e in cov["by_requirement"]:
        if e["status"] != "NEEDS_EVIDENCE":
            continue
        it = items.get(e["check_id"], {})
        gs = [p["gap"] for p in it.get("prefilled_evidence_requests", [])]
        if gs:
            for g in gs:
                by_gap[g].append(e["check_id"])
        else:
            per_item.append(e)
    o += ["## What to ask the team", "", "Questions that cannot be answered from the repository.", ""]
    for gid, ids in sorted(by_gap.items(), key=lambda x: -len(x[1])):
        g = gaps_by_id.get(gid, {})
        o.append(f"- **{g.get('description', gid)}** {g.get('request', '')} — *decides {len(ids)} requirement(s):* "
                 + ", ".join(f"`{i}`" for i in ids[:10]) + (" …" if len(ids) > 10 else ""))
    for g in arch["gaps"]:
        if g["id"] not in by_gap:
            o.append(f"- **{g['description']}** {g['request']}")
    if per_item:
        o += ["", "Per requirement:", ""] + [f"- `{e['check_id']}`: {e.get('evidence_request', '')}" for e in per_item]
    o.append("")

    o += ["## Coverage by chapter", "", "| Chapter | PASS | FAIL | NEEDS_EVIDENCE | N/A | NOT_CHECKED |", "|---|---|---|---|---|---|"]
    for b, c in S["by_batch"].items():
        o.append(f"| {b} | {c['PASS']} | {c['FAIL']} | {c['NEEDS_EVIDENCE']} | {c['NA']} | {c['NOT_CHECKED']} |")
    o.append("")
    na, na_checker = collections.defaultdict(list), []
    for i in ck["items"]:
        if i["applicability"] == "na":
            if i.get("na_source") == "checker":
                na_checker.append(i)
            else:
                na[i["na_trigger"]].append(i["check_id"])
    o += ["## Not applicable", ""] + [f"- **{t}** absent: {len(ids)} requirement(s)" for t, ids in sorted(na.items())]
    o += [f"- `{i['check_id']}`: {i.get('na_reason', '')}" for i in na_checker] + [""]
    nc = [e for e in cov["by_requirement"] if e["status"] == "NOT_CHECKED"]
    if nc:
        o += ["## Not checked", ""] + [f"- `{e['check_id']}`: {e.get('reason', '')}" + (f" (proposed N/A: {e['proposed_na']})" if e.get("proposed_na") else "") for e in nc] + [""]
    if a.architecture_md:
        o += ["## Appendix: architecture", "", open(a.architecture_md).read()]
    print("\n".join(o))


if __name__ == "__main__":
    main()
