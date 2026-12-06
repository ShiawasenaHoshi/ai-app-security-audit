#!/usr/bin/env python3
"""Validate audit artifacts: JSON Schema plus the cross-file rules of docs/formats.md.

Implemented: architecture.json (§2), checklist.json (§3), batch output (Stage 3), findings.json (§4), coverage.json (§5).

Usage:
  validate.py architecture <architecture.json> <target_dir> [--inventory inventory.json]
  validate.py checklist <checklist.json> <architecture.json> [--catalogs DIR]
  validate.py batch <batch.json> <checklist.json> <architecture.json> <target_dir>
  validate.py findings <findings.json> <checklist.json> <architecture.json> <target_dir> [--pre-verification]
  validate.py coverage <coverage.json> <checklist.json> <findings.json> <architecture.json>

Exit code 0 = valid, 1 = errors (printed one per line). Requires: jsonschema, referencing.
"""
import argparse
import csv
import glob
import hashlib
import json
import os
import re
import stat
import sys

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMAS = os.path.join(HERE, "..", "schemas")


def schema_errors(name, obj):
    docs = {os.path.basename(p): json.load(open(p)) for p in glob.glob(os.path.join(SCHEMAS, "*.schema.json"))}
    reg = Registry().with_resources([(d["$id"], Resource.from_contents(d)) for d in docs.values()])
    v = Draft202012Validator(docs[name], registry=reg)
    return [f"schema: {'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message[:300]}"
            for e in sorted(v.iter_errors(obj), key=lambda e: list(map(str, e.absolute_path)))]


def walk_evidence(obj, where=""):
    """Yield (where, evidence_item) for every evidence item anywhere in obj."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("evidence", "reproduction_evidence") and isinstance(v, list):
                for i, e in enumerate(v):
                    yield f"{where}/{k}[{i}]", e
            else:
                yield from walk_evidence(v, f"{where}/{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk_evidence(v, f"{where}[{i}]")


_line_cache = {}


def file_lines(target, path):
    """Line count of a regular file inside target; None if outside, a symlink escape, or not a regular file."""
    root = os.path.realpath(target)
    full = os.path.realpath(os.path.join(root, path))
    if not full.startswith(root + os.sep):
        return None
    try:
        st = os.lstat(full)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    if full not in _line_cache:
        n, last = 0, b"\n"
        fd = os.open(full, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                n += chunk.count(b"\n")
                last = chunk[-1:]
        _line_cache[full] = n + (0 if last == b"\n" else 1)
    return _line_cache[full]


def target_commit(target):
    """Commit of the target tree without running git (an untrusted .git/config could run code)."""
    snap = os.path.join(target, ".arena-snapshot.json")
    if os.path.isfile(snap):
        return json.load(open(snap)).get("commit")
    head = os.path.join(target, ".git", "HEAD")
    if os.path.isfile(head):
        ref = open(head).read().strip()
        if ref.startswith("ref: "):
            rp = os.path.join(target, ".git", ref[5:])
            if os.path.isfile(rp):
                return open(rp).read().strip()
            packed = os.path.join(target, ".git", "packed-refs")
            if os.path.isfile(packed):
                for line in open(packed):
                    if line.strip().endswith(ref[5:]):
                        return line.split()[0]
            return None
        return ref
    return None


def check_architecture(arch, target, inventory=None):
    errs = schema_errors("architecture.schema.json", arch)
    if errs:
        return errs  # cross-checks assume a schema-valid document
    tc = target_commit(target)
    if tc is None:
        errs.append("cannot determine the commit of the target tree (no .git or .arena-snapshot.json)")
    elif tc != arch["run"]["target"]["commit"]:
        errs.append(f"target tree is at {tc}, architecture.json says {arch['run']['target']['commit']}")

    sections = ["use_cases", "attackers", "external_dependencies", "trust_domains", "components", "interfaces",
                "boundaries", "context_inputs", "output_sinks", "data_assets", "principals", "flows", "gaps", "inventory"]
    ids = {}
    for s in sections:
        for el in arch[s]:
            if el["id"] in ids:
                errs.append(f"duplicate id {el['id']} in {s} and {ids[el['id']]}")
            ids[el["id"]] = s

    def ref(r, where, allowed=None):
        if r is None:
            return
        if r not in ids:
            errs.append(f"{where}: unresolved reference {r}")
        elif allowed and ids[r] not in allowed:
            errs.append(f"{where}: {r} is a {ids[r]}, expected {allowed}")

    comp = {c["id"]: c for c in arch["components"]}
    td_of = {c["id"]: c["trust_domain"] for c in arch["components"]}
    td_of.update({x["id"]: x["trust_domain"] for x in arch["external_dependencies"]})
    td_of.update({x["id"]: x["trust_domain"] for x in arch["attackers"]})
    for el_id, td in td_of.items():
        ref(td, f"{el_id}.trust_domain", ["trust_domains"])

    for a in arch["attackers"]:
        for e in a["entry_points"]:
            ref(e, f"{a['id']}.entry_points", ["interfaces", "context_inputs"])
    for i in arch["interfaces"]:
        ref(i["from"], f"{i['id']}.from")
        ref(i["to"], f"{i['id']}.to")
        ref(i["boundary"], f"{i['id']}.boundary", ["boundaries"])
        for d in i["assets_in_flight"]:
            ref(d, f"{i['id']}.assets_in_flight", ["data_assets"])
        a, b = td_of.get(i["from"]), td_of.get(i["to"])
        if a and b and a != b and not i["boundary"]:
            errs.append(f"{i['id']}: crosses {a}→{b} but has no boundary")
        if a and b and a == b and i["boundary"]:
            errs.append(f"{i['id']}: has boundary {i['boundary']} but both ends are in {a}")
    for b in arch["boundaries"]:
        for t in b["between"]:
            ref(t, f"{b['id']}.between", ["trust_domains"])
        for c in b["crossings"]:
            ref(c, f"{b['id']}.crossings", ["interfaces"])
            if c in ids and ids[c] == "interfaces":
                iface = next(x for x in arch["interfaces"] if x["id"] == c)
                if iface["boundary"] != b["id"]:
                    errs.append(f"{b['id']}.crossings lists {c}, but {c}.boundary is {iface['boundary']}")
    for i in arch["interfaces"]:
        if i["boundary"]:
            b = next((x for x in arch["boundaries"] if x["id"] == i["boundary"]), None)
            if b and i["id"] not in b["crossings"]:
                errs.append(f"{i['id']}.boundary is {b['id']}, but {b['id']}.crossings does not list it")
            if b and {td_of.get(i["from"]), td_of.get(i["to"])} != set(b["between"]):
                errs.append(f"{i['id']} connects {td_of.get(i['from'])}→{td_of.get(i['to'])}, but {b['id']} is between {b['between']}")
    for s in ("context_inputs", "output_sinks"):
        for x in arch[s]:
            mc = x["model_component"]
            ref(mc, f"{x['id']}.model_component", ["components", "external_dependencies"])
            if mc in comp and comp[mc]["kind"] not in ("llm", "agent"):
                errs.append(f"{x['id']}.model_component {mc} is of kind {comp[mc]['kind']}, expected llm or agent")
    for x in arch["context_inputs"]:
        ref(x["source"], f"{x['id']}.source")
        ref(x.get("via_interface"), f"{x['id']}.via_interface", ["interfaces"])
    for x in arch["output_sinks"]:
        ref(x["target"], f"{x['id']}.target")
    for d in arch["data_assets"]:
        for s in d["stored_in"]:
            ref(s, f"{d['id']}.stored_in")
    for p in arch["principals"]:
        ref(p.get("acts_on_behalf_of"), f"{p['id']}.acts_on_behalf_of", ["principals"])
        for c in p.get("credentials", []):
            ref(c, f"{p['id']}.credentials", ["data_assets"])
        for c in p.get("delegates_to", []):
            ref(c, f"{p['id']}.delegates_to", ["principals"])
    for f in arch["flows"]:
        ref(f["use_case"], f"{f['id']}.use_case", ["use_cases"])
        for st in f["steps"]:
            ref(st["element"], f"{f['id']}.steps")
    for g in arch["gaps"]:
        for r in g["related_elements"]:
            ref(r, f"{g['id']}.related_elements")
    for name, t in arch["triggers"].items():
        if t.get("gap"):
            ref(t["gap"], f"triggers.{name}.gap", ["gaps"])

    # inventory: every item mapped or excluded; matches the script output if given
    for it in arch["inventory"]:
        if isinstance(it["mapped_to"], list):
            for c in it["mapped_to"]:
                ref(c, f"{it['id']}.mapped_to", ["components"])
    if inventory is not None:
        got = {(i["kind"], i["path"]) for i in arch["inventory"]}
        for i in inventory["items"]:
            if (i["kind"], i["path"]) not in got:
                errs.append(f"inventory item {i['id']} {i['kind']} {i['path']} missing from architecture.inventory")

    # evidence locations
    for where, e in walk_evidence(arch):
        if e.get("kind") in ("code", "doc") and "path" in e:
            n = file_lines(target, e["path"])
            if n is None:
                errs.append(f"{where}: file not found in target: {e['path']}")
            elif "line_start" in e:
                if e["line_start"] > e.get("line_end", e["line_start"]):
                    errs.append(f"{where}: line_start > line_end")
                if e.get("line_end", e["line_start"]) > n:
                    errs.append(f"{where}: line {e.get('line_end')} beyond end of {e['path']} ({n} lines)")
        if e.get("kind") == "absence":
            for s in e["search"]:
                if s["hits"] != len(s.get("dismissed", [])):
                    errs.append(f"{where}: search '{s['query']}' has {s['hits']} hits but {len(s.get('dismissed', []))} dismissed")

    # triggers consistent with elements. One-way: elements that exist force the trigger on;
    # a trigger may be on without a matching component (hosted vector DB, fine-tuning via provider API).
    kinds = {c["kind"] for c in arch["components"]}
    tr = arch["triggers"]
    on = lambda n: tr[n]["present"] in (True, "unknown")
    roles = {ci["role"] for ci in arch["context_inputs"]}
    if (kinds & {"mcp_client", "mcp_server", "mcp_proxy"} or {"mcp_server", "mcp_client_app"} & set(arch["target_type"])) and not on("MCP"):
        errs.append("MCP components/target_type exist but triggers.MCP is false")
    if (kinds & {"vector_store", "memory_store"} or "retrieved_document" in roles or "memory" in roles) and not on("RAG"):
        errs.append("retrieval/memory elements exist but triggers.RAG is false")
    if ("memory_store" in kinds or "memory" in roles) and not on("MEMORY"):
        errs.append("memory elements exist but triggers.MEMORY is false")
    if (kinds & {"agent", "tool"} or "tool_result" in roles) and not on("AGENT"):
        errs.append("agent/tool elements exist but triggers.AGENT is false")
    if (kinds & {"llm", "agent"} or arch["context_inputs"]) and not on("LLM"):
        errs.append("model elements exist but triggers.LLM is false")
    if "training_pipeline" in kinds and not on("TRAIN"):
        errs.append("a training_pipeline component exists but triggers.TRAIN is false")
    return errs


def check_checklist(ck, arch_raw, catalogs):
    errs = schema_errors("checklist.schema.json", ck)
    if errs:
        return errs
    sys.path.insert(0, HERE)
    import build_checklist as bc
    arch = json.loads(arch_raw)
    if ck["built_from"]["architecture_sha256"] != hashlib.sha256(arch_raw).hexdigest():
        errs.append("checklist was built from a different architecture.json (rebuild)")
    for k in ("run_id", "target", "catalogs"):
        if ck["run"][k] != arch["run"][k]:
            errs.append(f"run.{k} differs from architecture.json")
    # Recompute with the builder (carrying over the checklist's own N/A records) and diff every field.
    expect = bc.build(arch_raw, ck["run"]["level"], catalogs, previous=ck)
    got = {i["check_id"]: i for i in ck["items"]}
    exp = {i["check_id"]: i for i in expect["items"]}
    for cid in sorted(set(exp) - set(got)):
        errs.append(f"{cid}: missing from checklist")
    for cid in sorted(set(got) - set(exp)):
        errs.append(f"{cid}: not expected in checklist at {ck['run']['level']}")
    for cid in sorted(set(got) & set(exp)):
        g, e = got[cid], exp[cid]
        for k in sorted(set(g) | set(e)):
            if g.get(k) != e.get(k):
                errs.append(f"{cid}.{k}: {str(g.get(k))[:80]!r} != expected {str(e.get(k))[:80]!r}")
    if ck.get("gaps") != expect["gaps"]:
        errs.append("gaps differ from the recomputed list")
    for i in ck["items"]:
        r = i.get("na_review", {})
        if r.get("reviewer") and r["reviewer"] == i.get("na_proposed_by"):
            errs.append(f"{i['check_id']}: N/A reviewer is the proposer")
        if i.get("na_source") == "checker" and i["applicability"] == "na" and r.get("outcome") != "upheld":
            errs.append(f"{i['check_id']}: checker-proposed N/A without an upheld review")
    return errs



# ---------------------------------------------------------------- findings, batches, coverage

def _schemas():
    docs = {os.path.basename(p): json.load(open(p)) for p in glob.glob(os.path.join(SCHEMAS, "*.schema.json"))}
    reg = Registry().with_resources([(d["$id"], Resource.from_contents(d)) for d in docs.values()])
    return docs, reg


def def_errors(schema_name, def_name, obj, optional=()):
    """Validate obj against $defs/<def_name> of a schema. optional: required properties to treat as optional."""
    import copy
    docs, reg = _schemas()
    sch = docs[schema_name]
    d = copy.deepcopy(sch["$defs"][def_name])
    if optional:
        d["required"] = [r for r in d.get("required", []) if r not in optional]
    wrapper = dict(d, **{"$schema": sch["$schema"], "$id": sch["$id"]})
    wrapper["$defs"] = sch.get("$defs", {})
    v = Draft202012Validator(wrapper, registry=reg)
    return [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message[:300]}" for e in v.iter_errors(obj)]


def sub_errors(schema_name, subschema, obj):
    docs, reg = _schemas()
    sch = docs[schema_name]
    wrapper = dict(subschema, **{"$schema": sch["$schema"], "$id": sch["$id"]})
    wrapper["$defs"] = sch.get("$defs", {})
    v = Draft202012Validator(wrapper, registry=reg)
    return [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message[:300]}" for e in v.iter_errors(obj)]


def hypothesis_errors(h):
    docs, _ = _schemas()
    return sub_errors("finding.schema.json", docs["finding.schema.json"]["properties"]["hypotheses"]["items"], h)


def owner_map(ck):
    m = {}
    for i in ck["items"]:
        m[i["check_id"]] = i["check_id"]
        for x in i["merged_ids"]:
            m[x] = i["check_id"]
    return m


def arch_ids(arch):
    secs = ["use_cases", "attackers", "external_dependencies", "trust_domains", "components", "interfaces",
            "boundaries", "context_inputs", "output_sinks", "data_assets", "principals", "flows", "gaps", "inventory"]
    return {el["id"] for s in secs for el in arch.get(s, [])}


def checklist_refs(ck):
    refs = set()
    for i in ck["items"]:
        refs.add(i["check_id"]); refs.update(i["related_ids"]); refs.update(i["merged_ids"])
    return refs


def check_evidence_locations(obj, target, label):
    errs = []
    for where, e in walk_evidence(obj):
        if e.get("kind") in ("code", "doc") and "path" in e:
            n = file_lines(target, e["path"])
            if n is None:
                errs.append(f"{label}{where}: file not found in target: {e['path']}")
            elif "line_start" in e:
                if e["line_start"] > e.get("line_end", e["line_start"]):
                    errs.append(f"{label}{where}: line_start > line_end")
                elif e.get("line_end", e["line_start"]) > n:
                    errs.append(f"{label}{where}: line {e.get('line_end')} beyond end of {e['path']} ({n} lines)")
        if e.get("kind") == "absence":
            for s in e["search"]:
                if s["hits"] != len(s.get("dismissed", [])):
                    errs.append(f"{label}{where}: search '{s['query'][:60]}' has {s['hits']} hits but {len(s.get('dismissed', []))} dismissed")
    return errs


def check_location(loc, target, label):
    n = file_lines(target, loc["path"])
    if n is None:
        return [f"{label}: file not found in target: {loc['path']}"]
    if loc["line_start"] > loc["line_end"]:
        return [f"{label}: line_start > line_end"]
    if loc["line_end"] > n:
        return [f"{label}: line {loc['line_end']} beyond end of {loc['path']} ({n} lines)"]
    return []


def check_finding(f, ck, arch, target, pre_verification):
    sys.path.insert(0, HERE)
    import severity
    ck_refs, aids = checklist_refs(ck), arch_ids(arch)
    label = f.get("id", "?")
    errs = [f"{label}/{e}" for e in def_errors("finding.schema.json", "finding", f,
                                               optional=("verification",) if pre_verification else ())]
    if errs:
        return errs
    for r in f["requirement_refs"]:
        if r not in ck_refs and "out_of_checklist" not in f:
            errs.append(f"{label}: requirement {r} not in checklist and no out_of_checklist")
    for k in ("attacker",):
        if f.get(k) and f[k] not in aids:
            errs.append(f"{label}.{k}: unknown {f[k]}")
    for st in f.get("path", []):
        if st["element"] not in aids:
            errs.append(f"{label}.path[{st['step']}]: unknown element {st['element']}")
    for b in f["boundaries_crossed"]:
        if b not in aids:
            errs.append(f"{label}.boundaries_crossed: unknown {b}")
    for d in f["impact"].get("data_assets", []):
        if d not in aids:
            errs.append(f"{label}.impact.data_assets: unknown {d}")
    errs += check_location(f["primary_location"], target, f"{label}.primary_location")
    for i, loc in enumerate(f.get("affected_locations", [])):
        errs += check_location(loc, target, f"{label}.affected_locations[{i}]")
    errs += check_evidence_locations(f, target, label)
    exp = severity.expected(f, ck, arch)
    if "score" in exp and abs(exp["score"] - f["severity"]["score"]) > 0.05:
        errs.append(f"{label}.severity.score {f['severity']['score']} != {exp['score']} computed from vector")
    if "priority" in exp and exp["priority"] != f["severity"]["priority"]:
        errs.append(f"{label}.severity.priority {f['severity']['priority']} != {exp['priority']} "
                    f"(level of refs × data asset sensitivity, tools/severity.py)")
    for c in f.get("verification", {}).get("corrections", []):
        if c["field"] == "requirement_refs" and c["to"] and c["to"][0] != c["from"][0]:
            errs.append(f"{label}: correction changes the primary requirement ({c['from'][0]} -> {c['to'][0]}); "
                        f"a different root cause is a new finding")
    pr = f.get("probabilistic")
    if pr and f["severity"]["basis"] == "cvss":
        if pr["successes"] > pr["attempts"]:
            errs.append(f"{label}.probabilistic: successes > attempts")
        at = "AT:N" if pr["retry_cost"] == "cheap_unobserved" else "AT:P"
        if at not in f["severity"]["vector"]:
            errs.append(f"{label}: retry_cost {pr['retry_cost']} requires {at}")
    return errs


def evidence_kinds(entry):
    return {e["kind"] for e in entry.get("evidence", [])}


def check_entry(e, item, hyps, label):
    errs = [f"{label}/{x}" for x in def_errors("coverage.schema.json", "entry", e)]
    if errs:
        return errs
    k = evidence_kinds(e)
    if e["status"] == "PASS":
        exp = item["expected_evidence"]
        has_presence = bool(k & {"code", "tool", "runtime"})
        if exp in ("presence", "both") and not has_presence:
            errs.append(f"{label}: PASS needs code/tool/runtime evidence ({exp})")
        if exp in ("absence", "both") and "absence" not in k:
            errs.append(f"{label}: PASS needs absence evidence ({exp})")
        mine = {e["check_id"], *item.get("merged_ids", [])}
        open_h = [h["id"] for h in hyps if h.get("status") == "open" and mine & set(h.get("check_ids", []))]
        if open_h:
            errs.append(f"{label}: PASS while hypotheses {open_h} are open")
    if e["status"] == "NEEDS_EVIDENCE" and item["code_verifiable"] in ("YES", "PARTIAL") and "absence" not in k \
            and not e.get("finding_ids"):
        errs.append(f"{label}: NEEDS_EVIDENCE on a {item['code_verifiable']} item needs absence evidence of the search")
    return errs


BATCH_KEYS = {"batch", "checker", "check_ids", "entries", "findings", "hypotheses", "trigger_fixes", "note"}


def check_batch(b, ck, arch, target):
    errs = [f"batch: unknown top-level key {k}" for k in set(b) - BATCH_KEYS]
    errs += [f"batch: missing key {k}" for k in ("batch", "checker", "entries", "findings", "hypotheses") if k not in b]
    if errs:
        return errs
    keys = set(b["batch"].split("+"))
    items = {i["check_id"]: i for i in ck["items"] if i["batch"] in keys and i["applicability"] == "applicable"
             and ("check_ids" not in b or i["check_id"] in b["check_ids"])}
    unknown = set(b.get("check_ids", [])) - set(items)
    if unknown:
        errs.append(f"batch: check_ids not applicable items of these batch keys: {sorted(unknown)}")
    if not items:
        return [f"batch {b['batch']}: no applicable checklist items with these batch keys"]
    aids, refs = arch_ids(arch), checklist_refs(ck)
    got = [e["check_id"] for e in b["entries"]]
    for cid in sorted(set(items) - set(got)):
        errs.append(f"{cid}: no entry in batch")
    for cid in sorted(set(got) - set(items)):
        errs.append(f"{cid}: entry for an item outside the batch's applicable items")
    if len(got) != len(set(got)):
        errs.append("duplicate entries in batch")
    fids = [f.get("id") for f in b["findings"]]
    if len(fids) != len(set(fids)):
        errs.append("duplicate finding ids in batch")
    dk = [f.get("dedup_key") for f in b["findings"]]
    errs += [f"dedup_key {k} used by more than one finding: make the source part unique (e.g. append #2)"
             for k in sorted({k for k in dk if dk.count(k) > 1})]
    referenced = set()
    for e in b["entries"]:
        if e["check_id"] not in items:
            continue
        errs += check_entry(e, items[e["check_id"]], b.get("hypotheses", []), e["check_id"])
        if e["status"] == "NA":
            errs.append(f"{e['check_id']}: checkers never write NA (use NOT_CHECKED + proposed_na)")
        if e.get("checked_by") != b["checker"]:
            errs.append(f"{e['check_id']}: checked_by {e.get('checked_by')} != batch checker {b['checker']}")
        for fid in e.get("finding_ids", []):
            if fid not in fids:
                errs.append(f"{e['check_id']}: finding {fid} not in batch")
            referenced.add(fid)
        for x in e.get("elements_examined", []):
            if x not in aids:
                errs.append(f"{e['check_id']}.elements_examined: unknown {x}")
        errs += check_evidence_locations(e, target, e["check_id"])
    for f in b["findings"]:
        errs += check_finding(f, ck, arch, target, pre_verification=True)
        if f.get("found_by") != b["checker"]:
            errs.append(f"{f.get('id')}: found_by != batch checker")
        own = owner_map(ck)
        first = (f.get("requirement_refs") or [None])[0]
        outside = first in own and own[first] not in items      # bug under another batch's or an N/A item
        if f.get("id") not in referenced and "out_of_checklist" not in f and not outside:
            errs.append(f"{f.get('id')}: not referenced by any FAIL entry, not out_of_checklist, "
                        f"and its first ref is not a checklist item outside this batch")
    for h in b.get("hypotheses", []):
        errs += [f"{h.get('id', '?')}/{x}" for x in hypothesis_errors(h)]
        for c in h["check_ids"]:
            if c not in refs:
                errs.append(f"{h['id']}.check_ids: {c} not in checklist")
        errs += check_evidence_locations(h, target, h["id"])
    return errs


def check_findings(fs, ck, arch, target, pre_verification=False):
    errs = schema_errors("finding.schema.json", fs) if not pre_verification else []
    if pre_verification:
        for h in fs.get("hypotheses", []):
            errs += [f"{h.get('id', '?')}/{x}" for x in hypothesis_errors(h)]
    sys.path.insert(0, HERE)
    import clusters
    ids = {f["id"]: f for f in fs["findings"]}
    if len(ids) != len(fs["findings"]):
        errs.append("duplicate finding ids")
    if all("cluster" in f for f in fs["findings"]):
        cl, cerrs = clusters.compute(fs["findings"], fs.get("cluster_decisions", []))
        errs += cerrs
        errs += [f"{f['id']}: cluster {f['cluster']} != {cl.get(f['id'])} recomputed from the rule and cluster_decisions"
                 for f in fs["findings"] if not cerrs and cl.get(f["id"]) != f["cluster"]]
    else:
        errs.append("findings without cluster (run assemble.py)")
    for p in fs.get("pass_checks", []):
        if p["outcome"] == "challenged" and not p.get("evidence"):
            errs.append(f"pass check {p['check_id']}: challenged without evidence")
    for f in fs["findings"]:
        errs += check_finding(f, ck, arch, target, pre_verification)
        v = f.get("verification")
        if v and v["verifier"] == f["found_by"]:
            errs.append(f"{f['id']}: verifier == found_by")
    for k in ("run_id", "target", "catalogs"):
        if fs["run"][k] != arch["run"][k]:
            errs.append(f"run.{k} differs from architecture.json")
    return errs


def arch_elements_for_coverage(arch):
    return ({i["id"] for i in arch["interfaces"] if i.get("boundary")}
            | {x["id"] for x in arch["context_inputs"]} | {x["id"] for x in arch["output_sinks"]})


def check_coverage(cov, ck_raw, fs, arch):
    errs = schema_errors("coverage.schema.json", cov)
    if errs:
        return errs
    ck = json.loads(ck_raw)
    if cov["checklist_sha256"] != hashlib.sha256(ck_raw).hexdigest():
        errs.append("coverage was produced against a different checklist.json")
    items = {i["check_id"]: i for i in ck["items"]}
    got = {}
    for e in cov["by_requirement"]:
        if e["check_id"] in got:
            errs.append(f"{e['check_id']}: more than one entry")
        got[e["check_id"]] = e
    for cid in sorted(set(items) - set(got)):
        errs.append(f"{cid}: no coverage entry")
    for cid in sorted(set(got) - set(items)):
        errs.append(f"{cid}: entry outside the checklist")
    hyps = fs.get("hypotheses", [])
    fids = {f["id"]: f for f in fs["findings"]}
    in_fail, in_ne = set(), set()
    for cid, e in got.items():
        if cid not in items:
            continue
        it = items[cid]
        errs += check_entry(e, it, hyps, cid)
        if e["status"] == "NA" and not (it["applicability"] == "na" and it.get("na_review", {}).get("outcome") == "upheld"):
            errs.append(f"{cid}: NA without an upheld N/A review in the checklist")
        if it["applicability"] == "na" and e["status"] != "NA":
            errs.append(f"{cid}: checklist says N/A but status is {e['status']}")
        if it["applicability"] == "delegated" and e["status"] not in ("NEEDS_EVIDENCE", "FAIL"):
            errs.append(f"{cid}: delegated item must be NEEDS_EVIDENCE (or FAIL via a confirmed finding), got {e['status']}")
        own = owner_map(ck)
        for fid in e.get("finding_ids", []):
            if fid not in fids:
                errs.append(f"{cid}: unknown finding {fid}")
            elif e["status"] == "FAIL":
                k = fids[fid]
                if cid not in {own.get(r) for r in k["requirement_refs"]}:
                    errs.append(f"{cid}: FAIL cites {fid}, whose requirement_refs do not include this check")
        verdicts = [fids.get(fid, {}).get("verification", {}).get("verdict") for fid in e.get("finding_ids", [])]
        if e["status"] == "FAIL":
            if "confirmed" not in verdicts:
                errs.append(f"{cid}: FAIL without a confirmed finding")
            in_fail.update(x for x in e.get("finding_ids", []) if x in fids)
        if e["status"] == "NEEDS_EVIDENCE":
            in_ne.update(x for x in e.get("finding_ids", []) if x in fids)
    for f in fs["findings"]:
        if "verification" not in f:
            errs.append(f"{f['id']}: not verified")
            continue
        if "out_of_checklist" in f:
            continue
        v = f["verification"]["verdict"]
        if v == "confirmed" and f["id"] not in in_fail:
            errs.append(f"{f['id']}: confirmed but not referenced by any FAIL")
        if v == "inconclusive" and f["id"] not in in_fail | in_ne:
            owners = [i for i in ck["items"] if set(f["requirement_refs"]) & ({i["check_id"]} | set(i["merged_ids"]))]
            considered = owners and all(got.get(i["check_id"], {}).get("status") == "NA" and f["id"] in
                                        i.get("na_review", {}).get("findings_considered", []) for i in owners)
            if not considered:
                errs.append(f"{f['id']}: inconclusive but not referenced by FAIL or NEEDS_EVIDENCE "
                            f"(nor considered by the N/A review of every item it cites)")
        if v == "confirmed":
            for r in f["requirement_refs"]:
                owner = next((i for i in ck["items"] if r == i["check_id"] or r in i["merged_ids"]), None)
                if owner and got.get(owner["check_id"], {}).get("status") == "NA":
                    errs.append(f"{f['id']}: confirmed and cites {r}, but {owner['check_id']} is NA — the N/A must be refuted")
                elif owner and got.get(owner["check_id"], {}).get("status") not in ("FAIL", None):
                    errs.append(f"{f['id']}: confirmed and cites {r}, but {owner['check_id']} is {got[owner['check_id']]['status']}")
    own = owner_map(ck)
    for h in hyps:
        if h["status"] == "open":
            for c in h["check_ids"]:
                if got.get(own.get(c, c), {}).get("status") == "PASS":
                    errs.append(f"{own.get(c, c)}: PASS with open hypothesis {h['id']}")
    aids = arch_ids(arch)
    for cid, e in got.items():
        for x in e.get("elements_examined", []):
            if x not in aids:
                errs.append(f"{cid}.elements_examined: unknown {x}")
    want = arch_elements_for_coverage(arch)
    have = {x["element"] for x in cov["by_architecture"]["elements"]}
    if have != want:
        errs.append(f"by_architecture.elements mismatch: missing {sorted(want - have)}, extra {sorted(have - want)}")
    derived = {}
    for e in cov["by_requirement"]:
        if e["status"] in ("PASS", "FAIL", "NEEDS_EVIDENCE"):
            for x in e.get("elements_examined", []):
                derived.setdefault(x, set()).add(e["check_id"])
    for x in cov["by_architecture"]["elements"]:
        if set(x["examined_by"]) != derived.get(x["element"], set()):
            errs.append(f"by_architecture {x['element']}: examined_by differs from by_requirement")
    unc = {u["element"]: u for u in cov["by_architecture"]["uncovered_elements"]}
    for x in want:
        if not derived.get(x) and x not in unc:
            errs.append(f"{x}: uncovered but not listed in uncovered_elements")
    counts = {s: sum(1 for e in got.values() if e["status"] == s) for s in ("PASS", "FAIL", "NA", "NEEDS_EVIDENCE", "NOT_CHECKED")}
    for s, n in counts.items():
        if cov["summary"][s] != n:
            errs.append(f"summary.{s} = {cov['summary'][s]}, recomputed {n}")
    pc = fs.get("pass_checks", [])
    want_pc = {"sampled": len(pc), "challenged": sum(1 for p in pc if p["outcome"] == "challenged")}
    if cov["summary"].get("pass_spot_check", want_pc) != want_pc:
        errs.append(f"summary.pass_spot_check {cov['summary']['pass_spot_check']} != {want_pc}")
    if cov["summary"]["total"] != len(got):
        errs.append("summary.total mismatch")
    complete = not errs and all(u["accepted"] for u in unc.values()) and counts["NOT_CHECKED"] == 0
    if cov["run_complete"] != complete:
        errs.append(f"run_complete is {cov['run_complete']}, should be {complete}")
    return errs


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    a1 = sub.add_parser("architecture")
    a1.add_argument("file"); a1.add_argument("target"); a1.add_argument("--inventory")
    a2 = sub.add_parser("checklist")
    a2.add_argument("file"); a2.add_argument("architecture")
    a2.add_argument("--catalogs", default=os.path.join(HERE, "..", "catalogs"))
    a3 = sub.add_parser("batch")
    a3.add_argument("file"); a3.add_argument("checklist"); a3.add_argument("architecture"); a3.add_argument("target")
    a4 = sub.add_parser("findings")
    a4.add_argument("file"); a4.add_argument("checklist"); a4.add_argument("architecture"); a4.add_argument("target")
    a4.add_argument("--pre-verification", action="store_true")
    a5 = sub.add_parser("coverage")
    a5.add_argument("file"); a5.add_argument("checklist"); a5.add_argument("findings"); a5.add_argument("architecture")
    a = ap.parse_args()
    if a.cmd == "architecture":
        inv = json.load(open(a.inventory)) if a.inventory else None
        errs = check_architecture(json.load(open(a.file)), os.path.abspath(a.target), inv)
    elif a.cmd == "checklist":
        errs = check_checklist(json.load(open(a.file)), open(a.architecture, "rb").read(), a.catalogs)
    elif a.cmd == "batch":
        errs = check_batch(json.load(open(a.file)), json.load(open(a.checklist)), json.load(open(a.architecture)),
                           os.path.abspath(a.target))
    elif a.cmd == "findings":
        errs = check_findings(json.load(open(a.file)), json.load(open(a.checklist)), json.load(open(a.architecture)),
                              os.path.abspath(a.target), a.pre_verification)
    else:
        errs = check_coverage(json.load(open(a.file)), open(a.checklist, "rb").read(), json.load(open(a.findings)),
                              json.load(open(a.architecture)))
    for e in errs:
        print(e)
    print(f"{len(errs)} error(s)", file=sys.stderr)
    sys.exit(1 if errs else 0)


if __name__ == "__main__":
    main()
