#!/usr/bin/env python3
"""Stage 2: build checklist.json from architecture.json, the target level, the
catalogs and the AISVS→ASVS mapping. No model decides what is in scope.

Usage: build_checklist.py <architecture.json> <L1|L2|L3> [--catalogs DIR] [--previous checklist.json] > checklist.json

--previous carries over, keyed by check_id:
  - checker-sourced N/A (na_source: checker) with its review;
  - N/A reviews whose na_trigger is unchanged: 'upheld' stays N/A, 'refuted' overrides
    the trigger and makes the item applicable (a requirement can apply although its
    trigger is absent, e.g. third-party JWT validation without OAuth).

The same build() is used by validate.py to recompute the checklist and diff it.
"""
import argparse
import csv
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BUILDER_VERSION = "0.4"
ASVS_VER, AISVS_VER = "5.0.0", "1.01"
UNIVERSAL_RE = re.compile(r"\b(all|every|only)\b", re.I)
TRIGGERS = {"LLM", "RAG", "AGENT", "MCP", "TRAIN", "SELFHOST", "EXPOSE", "HW", "EDGE", "TENANT", "MEDIA",
            "WEB_FRONTEND", "OAUTH", "FILE_HANDLING", "SELF_CONTAINED_TOKENS", "GRAPHQL", "WEBSOCKET", "WEBRTC",
            "AUTHN", "SESSION", "HTTP_API", "always",
            "LDAP", "XPATH", "LATEX", "SVG", "JNDI", "MEMCACHE", "MAIL", "XML", "COOKIES", "POSTMESSAGE", "PASSWORDS",
            "MTLS", "STATEFUL_FLOWS", "STATE_CHANGES", "MEMORY", "MULTIMODAL_INPUT"}

# Where in the architecture to look, by chapter. Best effort; empty is allowed.
FOCUS = {
    "V1": ["S", "I"], "V2": ["I"], "V4": ["I"], "V5": ["I"], "V6": ["I", "P"], "V7": ["I", "P"], "V8": ["I", "P"],
    "V9": ["I", "P"], "V10": ["I", "P"], "V12": ["I"], "V13": ["X"], "V14": ["D"], "V16": ["I"],
    "C2": ["CI"], "C5": ["P", "I"], "C7": ["S"], "C8": ["CI", "D"], "C9": ["S", "P"], "C10": ["I", "S", "CI"],
    "C11": ["I"], "C12": ["I", "S"],
}


def lvl(n):
    return int(str(n).lstrip("L"))


def asvs_id(req):          # V8.2.1 -> v5.0.0-8.2.1
    return f"v{ASVS_VER}-{req[1:]}"


def aisvs_id(req):         # C9.5.3 -> v1.01-C9.5.3
    return f"v{AISVS_VER}-{req}"


def rule_for(req, rules, default):
    """Most specific prefix match on dot-separated parts: C9.5.3, then C9.5, then C9."""
    return rule_chain(req, rules, default)[0]


def rule_chain(req, rules, default):
    """All matching rules from the most specific to the broadest, then the default."""
    parts = req.split(".")
    chain = [rules[".".join(parts[:n])] for n in range(len(parts), 0, -1) if ".".join(parts[:n]) in rules]
    return chain + [default]


def names(rule):
    return rule if isinstance(rule, list) else [rule]


def present(triggers, name):
    if name == "always":
        return True
    t = triggers.get(name)
    return bool(t) and t.get("present") in (True, "unknown")


def delegated(triggers, name):
    t = triggers.get(name)
    return bool(t) and t.get("present") == "delegated"


def decide(triggers, rule_names):
    """'applicable' if any trigger present; else 'delegated' if any delegated; else 'na'."""
    if any(present(triggers, n) for n in rule_names):
        return "applicable"
    if any(delegated(triggers, n) for n in rule_names):
        return "delegated"
    return "na"


def load_catalogs(cat):
    asvs = list(csv.DictReader(open(os.path.join(cat, f"asvs-{ASVS_VER}.csv"), encoding="utf-8-sig")))
    aisvs = [r for r in csv.DictReader(open(os.path.join(cat, f"aisvs-{AISVS_VER}.csv"), encoding="utf-8-sig"))
             if r["removed"] != "True"]
    mapping = {r["aisvs_id"]: r for r in csv.DictReader(open(os.path.join(cat, f"mapping-aisvs-{AISVS_VER}-asvs-{ASVS_VER}.csv")))}
    appl = json.load(open(os.path.join(cat, "applicability.json")))
    methods = json.load(open(os.path.join(cat, "method-checks.json")))["checks"]
    # catalog sanity: every trigger name used by a rule exists
    used = [appl["asvs"]["default"], appl["aisvs"]["default"]]
    for rules in (appl["asvs"]["rules"], appl["aisvs"]["rules"]):
        for r in rules.values():
            used += names(r)
    for c in methods:
        used += names(c.get("trigger", "always")) + c.get("trigger_delegated", [])
    unknown = set(used) - TRIGGERS
    assert not unknown, f"unknown trigger names in catalogs: {unknown}"
    missing = {r["req_id"] for r in aisvs} - set(mapping)
    assert not missing, f"AISVS requirements missing from mapping: {sorted(missing)}"
    return asvs, aisvs, mapping, appl, methods


def focus(arch, chapter):
    out = []
    for pfx in FOCUS.get(chapter, []):
        if pfx == "I":
            out += [i["id"] for i in arch.get("interfaces", []) if i.get("boundary")]
        else:
            sec = {"CI": "context_inputs", "S": "output_sinks", "P": "principals", "D": "data_assets",
                   "X": "external_dependencies"}[pfx]
            out += [x["id"] for x in arch.get(sec, [])]
    return out


def build(arch_raw, level, catalogs, previous=None):
    arch = json.loads(arch_raw)
    triggers = arch["triggers"]
    target = lvl(level)
    asvs, aisvs, mapping, appl, methods = load_catalogs(catalogs)
    aisvs_by_id = {r["req_id"]: r for r in aisvs}

    # DUPLICATE: merge each AISVS requirement into the first listed ASVS requirement.
    merged_into, merged_aisvs = {}, set()
    for r in aisvs:
        m = mapping[r["req_id"]]
        if m["relation"] == "DUPLICATE":
            merged_into.setdefault(m["asvs_ids"].split(";")[0], []).append(r["req_id"])
            merged_aisvs.add(r["req_id"])

    items, gated_by = [], {}   # gated_by: check_id -> trigger names that gate it

    def state_for(req, rules, default, parents=None):
        """The requirement's own rule decides; if it gives N/A but a broader rule (or a declared
        delegation parent) is delegated, the requirement is delegated."""
        chain = [names(r) for r in rule_chain(req, rules, default)]
        chain += [names(p) for p in rule_chain(req, parents or {}, [])[:-1]]
        st = decide(triggers, chain[0])
        if st == "na" and any(decide(triggers, r) == "delegated" for r in chain[1:]):
            return "delegated", list(dict.fromkeys(chain[0] + [n for r in chain[1:] for n in r if delegated(triggers, n)]))
        return st, chain[0]

    def add(check_id, standard, relation, level_, text, rule_names, cv, chapter, batch,
            related=(), merged=(), pulled=None, expected=None, applicable=None):
        state = decide(triggers, rule_names) if applicable is None else applicable
        it = {
            "check_id": check_id, "standard": standard, "mapping_relation": relation,
            "related_ids": list(related), "merged_ids": list(merged), "level": f"L{level_}",
            "text": text, "applicability": state,
            "code_verifiable": cv,
            "expected_evidence": expected or ("both" if UNIVERSAL_RE.search(text) else "presence"),
            "focus_elements": focus(arch, chapter),
            "batch": batch,
        }
        if pulled:
            it["level_pulled_from"] = pulled
        if state == "na":
            nt = "|".join(n for n in rule_names if n != "always")
            why = "delegated" if check_id.startswith("M-DELEG") else "present"
            it.update(na_reason=f"Trigger {nt} not {why} in architecture.json", na_source="trigger", na_trigger=nt)
        elif state == "delegated":
            it["delegated_to"] = "|".join(n for n in rule_names if delegated(triggers, n))
        items.append(it)
        gated_by[check_id] = [n for n in rule_names if n != "always"]

    # ASVS (with merged DUPLICATEs)
    for r in asvs:
        rid = r["req_id"]
        own_l = lvl(r["L"])
        members = [m for m in merged_into.get(rid, []) if lvl(aisvs_by_id[m]["L"]) <= target]
        eff = min([own_l] + [lvl(aisvs_by_id[m]["L"]) for m in members])
        if eff > target:
            continue
        own_state, own_rule = state_for(rid, appl["asvs"]["rules"], appl["asvs"]["default"],
                                        appl["asvs"].get("delegation_parents"))
        mem = {m: state_for(m, appl["aisvs"]["rules"], appl["aisvs"]["default"]) for m in members}
        mem_rules = {m: v[1] for m, v in mem.items()}
        states = ([own_state] if own_l <= target else []) + [v[0] for v in mem.values()]
        merged_state = "applicable" if "applicable" in states else "delegated" if "delegated" in states else "na"
        rule_names = list(dict.fromkeys(own_rule + [n for mr in mem_rules.values() for n in mr]))
        text = r["req_description"] + "".join(
            f"\n\nMerged {aisvs_id(m)}: {aisvs_by_id[m]['req_description']}" for m in members)
        pulled = None
        if eff < own_l:
            pulled = aisvs_id(min(members, key=lambda m: lvl(aisvs_by_id[m]["L"])))
        add(asvs_id(rid), "ASVS", "DUPLICATE" if members else "ASVS_ONLY", eff, text, rule_names,
            "PARTIAL" if "Documentation" in r["section_name"] else "YES", r["chapter_id"], f"ASVS-{r['chapter_id']}",
            merged=[aisvs_id(m) for m in members], pulled=pulled, applicable=merged_state)

    # AISVS (not merged)
    for r in aisvs:
        rid = r["req_id"]
        if rid in merged_aisvs or lvl(r["L"]) > target:
            continue
        m = mapping[rid]
        chapter = rid.split(".")[0]
        related = [asvs_id(x) for x in m["asvs_ids"].split(";") if x] if m["relation"] == "AI_SPECIALIZATION" else []
        st, rn = state_for(rid, appl["aisvs"]["rules"], appl["aisvs"]["default"])
        add(aisvs_id(rid), "AISVS", m["relation"], lvl(r["L"]), r["req_description"], rn,
            m["code_verifiable"], chapter, f"AISVS-{chapter}", related=related, applicable=st)

    # Method checks
    for c in methods:
        if lvl(c["level"]) > target:
            continue
        if "trigger_delegated" in c:   # applicable when any listed trigger is delegated
            on = any(delegated(triggers, n) for n in c["trigger_delegated"])
            add(c["id"], "METHOD", "METHOD", lvl(c["level"]), c["text"], c["trigger_delegated"], c["code_verifiable"],
                c["batch"], c["batch"], expected=c["expected_evidence"], applicable="applicable" if on else "na")
        else:
            add(c["id"], "METHOD", "METHOD", lvl(c["level"]), c["text"], names(c["trigger"]), c["code_verifiable"],
                c["batch"], c["batch"], expected=c["expected_evidence"])

    # Carry over checker-sourced N/A and reviews
    if previous:
        prev = {i["check_id"]: i for i in previous["items"]}
        for it in items:
            p = prev.get(it["check_id"])
            if not p:
                continue
            if p.get("na_source") == "checker":
                if p["applicability"] == "na" or p.get("na_review", {}).get("outcome") == "refuted":
                    for k in ("applicability", "na_reason", "na_source", "na_proposed_by", "na_condition", "na_review",
                              "na_review_history", "na_findings_to_consider"):
                        if k in p:
                            it[k] = p[k]
                        else:
                            it.pop(k, None)
                    it.pop("na_trigger", None)
            elif "na_review" in p and p.get("na_trigger") and p.get("na_trigger") == it.get("na_trigger"):
                it["na_review"] = p["na_review"]
                for k in ("na_review_history", "na_findings_to_consider"):
                    if k in p:
                        it[k] = p[k]
                if p["na_review"]["outcome"] == "refuted":
                    it["applicability"] = "applicable"

    # Gaps: a trigger's gap goes to every item that trigger gates; other gaps are listed at checklist level.
    trigger_gap = {t: v["gap"] for t, v in triggers.items() if v.get("gap")}
    gap_by_id = {g["id"]: g for g in arch.get("gaps", [])}
    attached = set()
    for it in items:
        for t in gated_by[it["check_id"]]:
            g = trigger_gap.get(t)
            if g and g in gap_by_id and it["applicability"] in ("applicable", "delegated"):
                it.setdefault("prefilled_evidence_requests", []).append({"gap": g, "request": gap_by_id[g]["request"]})
                attached.add(g)
    gaps = [{"gap": g["id"], "request": g["request"], "related_elements": g.get("related_elements", [])}
            for g in arch.get("gaps", []) if g["id"] not in attached]

    ids = [i["check_id"] for i in items]
    assert len(ids) == len(set(ids)), "duplicate check_id"
    return {"run": dict(arch["run"], level=level),
            "built_from": {"architecture_sha256": hashlib.sha256(arch_raw).hexdigest(), "builder_version": BUILDER_VERSION},
            "gaps": gaps,
            "items": items}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("architecture")
    ap.add_argument("level", choices=["L1", "L2", "L3"])
    ap.add_argument("--catalogs", default=os.path.join(HERE, "..", "catalogs"))
    ap.add_argument("--previous")
    a = ap.parse_args()
    prev = json.load(open(a.previous)) if a.previous else None
    out = build(open(a.architecture, "rb").read(), a.level, a.catalogs, prev)
    json.dump(out, sys.stdout, indent=1, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
