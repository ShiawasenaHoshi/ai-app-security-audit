# ai-app-security-audit

A security audit methodology for applications built on LLMs: chat bots, RAG, agents with tools, MCP clients and servers.

AI audit harnesses and skills change every few months. This project fixes the parts that should last: **what** is checked, **what counts as a proven finding**, and **what the report looks like**. The harness is treated as a replaceable part.

## What it is built on

- **OWASP ASVS 5.0.0** for general application security.
- **OWASP AISVS 1.01** for the AI-specific layer.
- An AISVS→ASVS mapping, so that the same control is not reported twice: a finding on an AI path carries both IDs and appears once.
- **CVSS 4.0** for severity, with an explicit rule for non-deterministic exploits such as prompt injection.
- The OpenStack security review architecture page and **CSA MAESTRO** layers for the architecture document.

## How an audit runs

1. **Architecture.** A script inventories the repository, and an agent recovers the architecture: components, interfaces, trust boundaries, where untrusted text enters a model's context, and where model output goes. Every claim has `file:line` evidence.
2. **Checklist.** A script builds the list of requirements from the target level and the applicability triggers found in step 1. A separate agent tries to refute every N/A.
3. **Checking.** Agents check requirements in batches. Every requirement ends with exactly one status: PASS, FAIL, NA, NEEDS_EVIDENCE or NOT_CHECKED. "Not found" must show the search.
4. **Verification.** A different agent tries to refute every finding.
5. **Coverage.** A script checks that nothing was skipped, both by requirement and by architecture element.
6. **Report.** A human-readable report is rendered from the JSON artifacts. The same artifacts let benchmark scripts score the audit against known vulnerabilities.

## Contents

- [docs/formats.md](docs/formats.md) — the artifact formats and the rules the validation script enforces.
- [schemas/](schemas/) — JSON Schema 2020-12 for `architecture.json`, `checklist.json`, `findings.json` and `coverage.json`.
- [catalogs/](catalogs/) — ASVS 5.0.0 and AISVS 1.01 requirements, the AISVS→ASVS mapping, applicability rules, method checks.
- [prompts/](prompts/) — instructions for the agents of each stage.
- [tools/](tools/) — inventory, checklist builder, validator, assembly and merge, verification, finalization, arena scoring. Python 3.9+, see `tools/requirements.txt`.

## Status

Draft 0.1. The formats went through three rounds of independent review; the tools and prompts through two. A first pilot on a real target (a RAG server from a benchmark set) ran stages 1–5 end to end; its findings drive the next revision.
