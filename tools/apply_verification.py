#!/usr/bin/env python3
"""Apply the verifier's output (Stage 4) to findings.json.

Usage: apply_verification.py <findings.json> <verification.json> > findings.verified.json

- Every non-duplicate finding without a verification must be verified exactly once.
- verifier must differ from found_by.
- A severity disagreement is appended to verification.attempted (kept for the report).
- If a kept finding is refuted, its duplicates lose duplicate_of and are listed on stderr:
  they must go to verification on their own (run the verifier again on them).
"""
import json
import sys


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    fs = json.load(open(sys.argv[1]))
    vr = json.load(open(sys.argv[2]))
    by_id = {f["id"]: f for f in fs["findings"]}
    todo = {f["id"] for f in fs["findings"] if not f.get("duplicate_of") and "verification" not in f}
    errs, done = [], set()
    for r in vr["results"]:
        fid = r["finding_id"]
        if fid not in todo:
            errs.append(f"{fid}: not awaiting verification (unknown, duplicate or already verified)")
            continue
        if fid in done:
            errs.append(f"{fid}: verified twice")
        done.add(fid)
        v = dict(r["verification"])
        if v["verifier"] == by_id[fid]["found_by"]:
            errs.append(f"{fid}: verifier == found_by")
        if r.get("severity_disagreement"):
            v["attempted"] += f" | Severity disagreement: {r['severity_disagreement']}"
        by_id[fid]["verification"] = v
    errs += [f"{x}: not verified" for x in sorted(todo - done)]
    if errs:
        print("\n".join(errs), file=sys.stderr)
        sys.exit(1)
    released = []
    for f in fs["findings"]:
        d = f.get("duplicate_of")
        if d and by_id[d]["verification"]["verdict"] == "refuted":
            del f["duplicate_of"]
            released.append(f["id"])
    if released:
        print(f"duplicates of refuted findings released, verify them: {released}", file=sys.stderr)
    json.dump(fs, sys.stdout, indent=1, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
