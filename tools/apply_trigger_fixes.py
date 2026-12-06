#!/usr/bin/env python3
"""Feed trigger errors back into architecture.json (docs/formats.md §5 loop).

Usage: apply_trigger_fixes.py <architecture.json> <file>... > architecture.fixed.json
<file> is an N/A review (na_review.json) or a checker batch output; both may carry
  "trigger_fixes": [{"trigger": "COOKIES", "present": true|false|"unknown"|"delegated",
                     "evidence": [...], "gap": "G-n" (for unknown/delegated), "why": "...", "by": ACTOR}]

- A fix that widens scope (to true or "unknown") may come from any agent: an unneeded check is cheap.
- A fix that narrows scope (to false or "delegated") removes checks, so it is accepted only from an
  N/A reviewer (agent:na_reviewer:n); a checker who thinks a trigger is absent proposes N/A instead.
- 'by' must be the author of the file (its 'reviewer' or 'checker').
- The trigger keeps a note with the old value and who changed it. Then: validate.py architecture,
  build_checklist.py --previous <current checklist>, and the next round re-checks what became applicable.
"""
import json
import sys

WIDEN = (True, "unknown")


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    arch = json.load(open(sys.argv[1]))
    errs, n = [], 0
    for p in sys.argv[2:]:
        doc = json.load(open(p))
        author = doc["checker"] if "checker" in doc else doc.get("reviewer")
        for fx in doc.get("trigger_fixes", []):
            t = fx["trigger"]
            if fx.get("by") != author:
                errs.append(f"{p}: trigger fix by {fx.get('by')} in a file written by {author}")
                continue
            for k in ("present", "evidence", "why"):
                if k not in fx:
                    errs.append(f"{p}: trigger fix for {t} lacks {k}")
            if fx.get("present") is False and not any(e.get("kind") == "absence" for e in fx.get("evidence", [])):
                errs.append(f"{p}: {t} -> false needs absence evidence")
            if fx.get("present") in ("unknown", "delegated") and not fx.get("gap"):
                errs.append(f"{p}: {t} -> {fx['present']} needs a gap")
            if t not in arch["triggers"]:
                errs.append(f"{p}: unknown trigger {t}")
                continue
            old = arch["triggers"][t]["present"]
            if old == fx["present"]:
                continue
            if fx["present"] not in WIDEN and not fx["by"].startswith("agent:na_reviewer:"):
                errs.append(f"{p}: {fx['by']} cannot narrow {t} to {fx['present']} (only an N/A reviewer can)")
                continue
            new = {"present": fx["present"], "evidence": fx["evidence"],
                   "note": f"corrected by {fx['by']} (was {json.dumps(old)}): {fx['why']}"}
            if fx.get("gap"):
                new["gap"] = fx["gap"]
            arch["triggers"][t] = new
            n += 1
            print(f"{t}: {json.dumps(old)} -> {json.dumps(fx['present'])} by {fx['by']}", file=sys.stderr)
    if errs:
        print("\n".join(errs), file=sys.stderr)
        sys.exit(1)
    print(f"{n} trigger(s) changed; validate the architecture, rebuild the checklist with --previous, "
          f"then requeue.py review-from-fixes for triggers narrowed to false", file=sys.stderr)
    json.dump(arch, sys.stdout, indent=1, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
