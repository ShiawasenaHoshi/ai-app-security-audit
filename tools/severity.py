#!/usr/bin/env python3
"""Severity of a finding (docs/formats.md §4 "Severity").

basis cvss        — a reachable consequence: CVSS 4.0 base score of the vector.
basis control_gap — a lost control with no reachable consequence: priority from
                    (a) the level of the finding's primary (first) requirement and
                    (b) the most sensitive data asset in impact.data_assets:
                    L1 and a sensitive asset → high; L1 or a sensitive asset → medium; otherwise low.
                    A sensitive asset is one whose architecture impact has any 'high' value,
                    or whose class is secret / credential / session_token / access_token.

Usage: severity.py <finding.json> <checklist.json> <architecture.json>   prints the expected severity.
"""
import json
import sys

SENSITIVE_CLASSES = {"secret", "credential", "session_token", "access_token"}
PRIORITY_RANK = {"high": 3, "medium": 2, "low": 1}


def cvss_score(vector):
    from cvss import CVSS4
    return float(CVSS4(vector).base_score)


def band(score):
    return "Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4 else "Low" if score > 0 else "None"


def owner_levels(ck):
    lv = {}
    for i in ck["items"]:
        for r in [i["check_id"]] + i["merged_ids"]:
            lv[r] = i["level"]
    return lv


def gap_priority(f, ck, arch):
    l1 = owner_levels(ck).get(f["requirement_refs"][0]) == "L1"
    assets = {d["id"]: d for d in arch.get("data_assets", [])}
    sensitive = False
    for did in f["impact"].get("data_assets", []):
        d = assets.get(did)
        if d and (d["class"] in SENSITIVE_CLASSES or "high" in (d["impact"]["confidentiality"],
                                                                 d["impact"]["integrity"], d["impact"]["availability"])):
            sensitive = True
    return "high" if l1 and sensitive else "medium" if l1 or sensitive else "low"


def expected(f, ck, arch):
    s = f["severity"]
    if s.get("basis") == "control_gap":
        return {"priority": gap_priority(f, ck, arch)}
    return {"score": cvss_score(s["vector"])}


def rank(f):
    """Sort key, most urgent first: Critical/High/Medium consequences, then high-priority control gaps,
    then Low consequences, then medium and low control gaps."""
    s = f["severity"]
    if s.get("basis") == "control_gap":
        return ({"high": 1, "medium": 3, "low": 4}[s["priority"]], 0.0)
    return (0 if s["score"] >= 4 else 2, -s["score"])


def label(f):
    s = f["severity"]
    if s.get("basis") == "control_gap":
        return f"Control gap, priority {s['priority']}"
    return f"{band(s['score'])} {s['score']}"


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    print(json.dumps(expected(json.load(open(sys.argv[1])), json.load(open(sys.argv[2])), json.load(open(sys.argv[3])))))
