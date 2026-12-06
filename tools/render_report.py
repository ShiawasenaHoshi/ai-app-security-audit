#!/usr/bin/env python3
"""Stage 6: render report.md from the JSON artifacts. Deterministic: no model involved.

Usage: render_report.py <architecture.json> <checklist.json> <findings.json> <coverage.json> [--architecture-md FILE] > report.md

Sections: summary; scope and triggers; findings with an exploitable path (shape dataflow); control gaps
(missing_control / misconfiguration); unconfirmed findings; open hypotheses; what to ask the team;
coverage by chapter; N/A requirements; not checked; appendix with the architecture document.
"""
import argparse
import collections
import json


BANDS = ["Critical", "High", "Medium", "Low", "None"]


def band(score):
    return "Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4 else "Low" if score > 0 else "None"


def loc(l):
    return f"`{l['path']}:{l['line_start']}`" + (f"–{l['line_end']}" if l["line_end"] != l["line_start"] else "")


def short(t, n=140):
    return t if len(t) <= n else t[:n].rstrip() + "…"


def finding_md(f, req_text):
    s = f["severity"]
    out = [f"### {f['id']} — {f['title']}", "",
           f"**{band(s['score'])} {s['score']}** · `{s['vector']}` · {', '.join(f['cwe'])} · "
           f"verified: {f['verification']['verdict']} · evidence level {f['evidence_level']}", "",
           f["description"], "",
           "**Requirements:** " + "; ".join(f"`{r}`" + (f" — {short(req_text[r])}" if r in req_text else "")
                                           for r in f["requirement_refs"]), "",
           f"**Where:** {loc(f['primary_location'])}" + (
               "; also " + ", ".join(loc(x) for x in f.get("affected_locations", [])[:6]) if f.get("affected_locations") else ""), ""]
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
            f"<details><summary>Verification</summary>\n\n{f['verification']['attempted']}\n\n</details>", ""]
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
    unverified = [f["id"] for f in fs["findings"] if not f.get("duplicate_of") and "verification" not in f]
    if unverified:
        raise SystemExit(f"findings without verification, run Stage 4 first: {unverified}")
    kept = [f for f in fs["findings"] if not f.get("duplicate_of")]
    by_v = collections.defaultdict(list)
    for f in kept:
        by_v[f["verification"]["verdict"]].append(f)
    conf = sorted(by_v["confirmed"], key=lambda f: -f["severity"]["score"])
    exploit = [f for f in conf if f["shape"] == "dataflow"]
    gaps = [f for f in conf if f["shape"] != "dataflow"]
    S = cov["summary"]

    o = [f"# Security audit report — {run['target']['name']}", "",
         f"Commit `{run['target']['commit']}` · level {ck['run']['level']} · ASVS {run['catalogs']['asvs']} + AISVS "
         f"{run['catalogs']['aisvs']} (mapping {run['catalogs']['mapping']}) · run `{run['run_id']}`"
         + (f" · models: " + ", ".join(f"{k} {v}" for k, v in run.get("models", {}).items()) if run.get("models") else ""), ""]
    o += ["## Summary", "",
          f"- **{len(conf)} confirmed findings**: {len(exploit)} with an exploitable path, {len(gaps)} control gaps. " +
          (f"By severity: " + ", ".join(f"{b} {n}" for b in BANDS for n in [sum(1 for f in conf if band(f['severity']['score']) == b)] if n) + "." if conf else ""),
          f"- {len(by_v['inconclusive'])} unconfirmed, {len(by_v['refuted'])} refuted by the verifier; "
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

    o += ["## Findings with an exploitable path", ""]
    for f in exploit:
        o += finding_md(f, req_text)
    if not exploit:
        o += ["None.", ""]
    o += ["## Control gaps", "", "Requirements of the standards that the code does not meet. Severity is CVSS 4.0 of "
          "the reachable consequence; for detective and hardening controls it overstates urgency.", ""]
    for f in gaps:
        o += finding_md(f, req_text)
    if not gaps:
        o += ["None.", ""]

    if by_v["inconclusive"]:
        o += ["## Unconfirmed findings", ""]
        for f in by_v["inconclusive"]:
            o += finding_md(f, req_text)
    if by_v["refuted"]:
        o += ["## Refuted by the verifier", ""] + [f"- {f['id']} — {f['title']}: {f['verification']['attempted'][:300]}"
                                                  for f in by_v["refuted"]] + [""]
    hyp = [h for h in fs.get("hypotheses", []) if h["status"] == "open"]
    if hyp:
        o += ["## Open hypotheses", ""] + [f"- **{h['id']}** ({', '.join(h['check_ids'])}): {h['description']} "
                                          f"*Missing:* {h['missing']}" for h in hyp] + [""]

    # What to ask: first the open questions about the deployment (gaps), each with the requirements that
    # depend on it; then remaining per-requirement requests.
    gaps_by_id = {g["id"]: g for g in arch["gaps"]}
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
