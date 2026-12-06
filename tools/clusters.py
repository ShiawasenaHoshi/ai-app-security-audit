"""Clusters of findings that describe the same root cause (docs/formats.md §4 "Clusters").

Clustering never removes a finding: every finding keeps its own refs, location and verdict. A cluster is
only a grouping that the verifier works through together and the report collapses into one entry.

1. Automatic rule (narrow on purpose): same file, line ranges within ±AUTO_TOL lines, and an identical
   specific CWE (generic CWEs such as CWE-284 do not count; CWE families do not count).
2. Decisions, applied in order, keyed by found_by + dedup_key:
   join  a b    — same root cause (an agent, a verifier or a human decided);
   apart a b    — not the same bug; removes an edge between a and b;
   split x      — x is a different bug from the members it is grouped with at the time of the decision
                  (stored in the decision as 'from', filled in on first application): x is set apart from
                  each of them, and the remaining members stay together. Findings added later can still join x.
3. Candidates for a decision: pairs from different clusters whose CWEs are in one family.
"""
TOL = 15
AUTO_TOL = 5
GENERIC_CWE = {"NVD-CWE-noinfo", "NVD-CWE-Other", "CWE-693", "CWE-284", "CWE-20", "CWE-710", "CWE-664", "CWE-707"}
FAMILIES = [  # CWEs in one family make two findings a merge candidate (never an automatic join)
    {"CWE-77", "CWE-78", "CWE-88"}, {"CWE-74", "CWE-1427", "CWE-94", "CWE-95"},
    {"CWE-862", "CWE-863", "CWE-285", "CWE-639", "CWE-306", "CWE-287"},
    {"CWE-200", "CWE-209", "CWE-532", "CWE-497", "CWE-538"}, {"CWE-400", "CWE-770", "CWE-1325", "CWE-834", "CWE-799"},
    {"CWE-79", "CWE-80", "CWE-116"}, {"CWE-89", "CWE-564"}, {"CWE-362", "CWE-366", "CWE-367"},
    {"CWE-22", "CWE-23", "CWE-36"}, {"CWE-918"}, {"CWE-502"}, {"CWE-798", "CWE-259", "CWE-522", "CWE-312"},
]


def family(c):
    for fam in FAMILIES:
        if c in fam:
            return frozenset(fam)
    return frozenset([c])


def compatible(a, b):
    fa = {family(c) for c in a if c not in GENERIC_CWE}
    fb = {family(c) for c in b if c not in GENERIC_CWE}
    return bool(fa & fb)


def same_cwe(a, b):
    return bool((set(a) - GENERIC_CWE) & (set(b) - GENERIC_CWE))


def overlap(a, b, tol=TOL):
    return a["path"] == b["path"] and a["line_start"] <= b["line_end"] + tol and b["line_start"] <= a["line_end"] + tol


def key(f):
    return {"found_by": f["found_by"], "dedup_key": f["dedup_key"]}


def fnum(fid):
    return int(fid.split("-")[1])


def auto_edges(findings):
    edges = set()
    for i, a in enumerate(findings):
        for b in findings[i + 1:]:
            if overlap(a["primary_location"], b["primary_location"], AUTO_TOL) and same_cwe(a["cwe"], b["cwe"]):
                edges.add(frozenset((a["id"], b["id"])))
    return edges


def resolve(findings, k, errs):
    hits = [f["id"] for f in findings if key(f) == {"found_by": k["found_by"], "dedup_key": k["dedup_key"]}]
    if len(hits) != 1:
        errs.append(f"cluster decision: key {k} matches {len(hits)} findings (need exactly 1)")
        return None
    return hits[0]


def component(edges, x):
    seen, todo = {x}, [x]
    while todo:
        y = todo.pop()
        for e in edges:
            if y in e:
                (z,) = e - {y}
                if z not in seen:
                    seen.add(z)
                    todo.append(z)
    return seen


def compute(findings, decisions):
    """Return ({finding id: CL-n}, errors). Cluster numbers follow the lowest FND number in each cluster.
    Fills in 'from' of split decisions that lack it (the caller stores the decisions)."""
    errs = []
    edges = auto_edges(findings)
    by_id = {f["id"]: f for f in findings}
    cannot = set()       # pairs that must not end in one cluster (apart, split), even through other members
    for d in decisions:
        if d["op"] in ("join", "apart"):
            a, b = resolve(findings, d["a"], errs), resolve(findings, d["b"], errs)
            if not a or not b:
                continue
            if a == b:
                errs.append(f"cluster decision {d['op']}: {a} with itself")
                continue
            pair = frozenset((a, b))
            if d["op"] == "join":
                edges.add(pair)
                cannot.discard(pair)
            else:
                edges.discard(pair)
                cannot.add(pair)
        else:
            x = resolve(findings, d["finding"], errs)
            if not x:
                continue
            if "from" not in d:
                d["from"] = [key(by_id[y]) for y in sorted(component(edges, x) - {x}, key=fnum)]
            others = [y for y in (resolve(findings, k, errs) for k in d["from"]) if y and y != x]
            edges = {e for e in edges if not (x in e and (e - {x}) & set(others))}
            cannot |= {frozenset((x, y)) for y in others}
            for a, b in zip(others, others[1:]):     # the remaining members stay one cluster
                edges.add(frozenset((a, b)))
    parent = {f["id"]: f["id"] for f in findings}

    def root(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    members = {x: {x} for x in parent}
    for e in sorted(edges, key=lambda e: sorted(fnum(x) for x in e)):
        a, b = sorted(e, key=fnum)
        ra, rb = root(a), root(b)
        if ra == rb or any(frozenset((p, q)) in cannot for p in members[ra] for q in members[rb]):
            continue
        lo, hi = min(ra, rb, key=fnum), max(ra, rb, key=fnum)
        parent[hi] = lo
        members[lo] |= members.pop(hi)
    groups = {}
    for f in findings:
        groups.setdefault(root(f["id"]), []).append(f["id"])
    out = {}
    for n, r in enumerate(sorted(groups, key=lambda r: min(fnum(x) for x in groups[r])), 1):
        for x in groups[r]:
            out[x] = f"CL-{n}"
    return out, errs


def candidates(findings):
    """One candidate pair per pair of clusters whose members have CWEs in one family."""
    seen, out = set(), []
    for i, a in enumerate(findings):
        for b in findings[i + 1:]:
            pair = frozenset((a["cluster"], b["cluster"]))
            if a["cluster"] == b["cluster"] or pair in seen or not compatible(a["cwe"], b["cwe"]):
                continue
            seen.add(pair)
            out.append({"a": a["id"], "b": b["id"], "a_cluster": a["cluster"], "b_cluster": b["cluster"],
                        "a_key": key(a), "b_key": key(b), "cwe": [a["cwe"], b["cwe"]],
                        "a_title": a["title"], "b_title": b["title"],
                        "a_location": a["primary_location"], "b_location": b["primary_location"]})
    return out


def lead(members):
    """The finding that represents a cluster in the report: the most urgent confirmed one, else the most urgent."""
    from severity import rank
    conf = [f for f in members if f.get("verification", {}).get("verdict") == "confirmed"]
    return sorted(conf or members, key=lambda f: (rank(f), fnum(f["id"])))[0]
