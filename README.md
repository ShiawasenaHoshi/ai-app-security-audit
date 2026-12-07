# ai-app-security-audit

A security audit methodology for applications built on LLMs: chat bots, RAG, agents with tools, MCP clients and servers.

AI audit harnesses and skills change every few months. This project fixes the parts that should last: **what** is checked, **what counts as a proven finding**, and **what the report looks like**. The harness is treated as a replaceable part.

## What it is built on

- **OWASP ASVS 5.0.0** for general application security.
- **OWASP AISVS 1.01** for the AI-specific layer.
- An AISVS→ASVS mapping, so that the same control is not reported twice: a finding on an AI path carries both IDs and appears once.
- **CVSS 4.0** for issues with a reachable consequence, with an explicit rule for non-deterministic exploits such as prompt injection; a level-and-asset priority for control gaps without one.
- The OpenStack security review architecture page and **CSA MAESTRO** layers for the architecture document.

## How an audit runs

1. **Architecture.** A script inventories the repository, and an agent recovers the architecture: components, interfaces, trust boundaries, where untrusted text enters a model's context, and where model output goes. Every claim has `file:line` evidence.
2. **Checklist.** A script builds the list of requirements from the target level and the applicability triggers found in step 1. A separate agent tries to refute every N/A.
3. **Checking.** Agents check requirements in batches. Every requirement ends with exactly one status: PASS, FAIL, NA, NEEDS_EVIDENCE or NOT_CHECKED. "Not found" must show the search.
4. **Verification.** Findings with one root cause are grouped into clusters. A different agent tries to refute every finding, corrects details, files bugs it notices on its own, and re-examines a random sample of PASS results.
5. **Coverage.** A script checks that nothing was skipped, both by requirement and by architecture element, and queues what is left (refuted findings, N/A proposals, challenged PASS) for another round, up to three in all.
6. **Report.** A human-readable report is rendered from the JSON artifacts. The same artifacts let benchmark scripts score the audit against known vulnerabilities.

## Contents

- [docs/formats.md](docs/formats.md) — the artifact formats and the rules the validation script enforces.
- [schemas/](schemas/) — JSON Schema 2020-12 for `architecture.json`, `checklist.json`, `findings.json` and `coverage.json`.
- [catalogs/](catalogs/) — ASVS 5.0.0 and AISVS 1.01 requirements, the AISVS→ASVS mapping, applicability rules, method checks.
- [prompts/](prompts/) — instructions for the agents of each stage.
- [tools/](tools/) — inventory, checklist builder, validator, assembly and clusters, verification planning, finalization and the re-check loop, report, arena scoring. Python 3.9+, see `tools/requirements.txt`.

## Status

Draft 0.3. The formats went through three rounds of independent review; the tools and prompts through two. Two pilots on benchmark targets (a RAG server and an MCP browser-automation server) ran all stages end to end; this revision applies their findings: clusters instead of destructive merging, verifier corrections and new findings, a split severity for control gaps, the re-check loop, a random PASS spot-check and an executive summary.

## Licence

Code and documentation: MIT, see [LICENSE](LICENSE). OWASP ASVS and AISVS requirement texts in [catalogs/](catalogs/) and the files derived from them: CC BY-SA 4.0, see [catalogs/README.md](catalogs/README.md).
