# Artifact formats

Status: draft 0.1, review rounds 1–3 applied (2026-12-06). Schema version for all artifacts: `0.1`.

An audit run produces four machine-readable artifacts. Human-readable documents (`architecture.md`, `report.md`) are rendered from them; the JSON is the source of truth.

| Artifact | Produced by | Schema |
|---|---|---|
| `architecture.json` | Stage 1: inventory (script) + architecture recovery (agent) | [schemas/architecture.schema.json](../schemas/architecture.schema.json) |
| `checklist.json` | Stage 2: checklist build (script) + N/A review (agent) | [schemas/checklist.schema.json](../schemas/checklist.schema.json) |
| `findings.json` (+ `findings.sarif`) | Stage 3: checking (agents), Stage 4: verification (agent) | [schemas/finding.schema.json](../schemas/finding.schema.json) |
| `coverage.json` | Stage 5: ledger (agents write statuses, script derives the rest and validates) | [schemas/coverage.schema.json](../schemas/coverage.schema.json) |

Primary reader of the report is a human (the client), then an LLM. The same artifacts let benchmark scripts (the arena) match findings to ground truth and count coverage without parsing prose.

## 1. Conventions shared by all artifacts

### 1.1 Run header

Every artifact starts with the same `run` object:

- `schema_version` — `"0.1"`; `methodology_version`; `models` — the model used per role (architecture, na_reviewer, checker, verifier, …). The methodology fixes roles, not models.
- `run_id` — unique per audit run.
- `target.commit` — full commit hash audited. All `file:line` references are against this commit.
- `catalogs` — exact versions: `asvs: "5.0.0"`, `aisvs: "1.01"`, `mapping: "<version>"`.
- `level` — `L1` / `L2` / `L3` (required in the checklist).

The script rejects a set of artifacts whose `run_id`, `target.commit` or `catalogs` differ.

### 1.2 Element IDs

Typed, run-local IDs, numbered in order of discovery, never reused within a run.

| Prefix | Element | Prefix | Element |
|---|---|---|---|
| `INV-` | inventory item (script-built) | `B-` | trust boundary |
| `U-` | use case | `CI-` | context input (text entering a model's context) |
| `A-` | attacker | `S-` | model-output sink |
| `X-` | external dependency | `D-` | data asset |
| `C-` | component | `P-` | principal (identity) |
| `TD-` | trust domain | `G-` | gap (not visible from the repository) |
| `I-` | interface | `FL-` | information flow (per use case) |
| `FND-` | finding | `H-` | hypothesis (E1, not a finding) |

Actors (who produced or reviewed something) use `agent:<role>:<n>` or `script:<name>`, so independence can be checked.

### 1.3 Requirement IDs

Each standard's own citation format, always with the version:

- ASVS: `v5.0.0-8.2.1`
- AISVS: `v1.01-C9.5.3`
- Method checks outside both standards: `M-MAL-<n>` (malicious content), `M-XL-P<n>` (MAESTRO cross-layer chains), `M-CONC-<n>` and `M-DELEG-<n>` (profile additions, §3), `M-OTHER-<n>` (a real bug that fits no requirement).

### 1.4 Evidence

`evidence` is a non-empty array wherever required; an empty array is a validation error. Kinds:

| `kind` | Required fields | Meaning |
|---|---|---|
| `code` | `path`, `line_start`, `line_end` | a location in the target at `target.commit` |
| `doc` | `path` (+ lines) | project documentation in the repository |
| `tool` | `tool`, `tool_version`, `analysis` (`static`/`dynamic`), `ref` (+ `rule`, `file`) | output of a deterministic tool; `ref` points to the stored raw output |
| `runtime` | `ref` | a recorded execution: transcript, log, request/response |
| `absence` | `search[]` with `query`, `scope`, `hits` (+ `method`, `dismissed[]`) | a documented negative search |

`absence` exists because "not found" must be shown, not asserted. Each search records how many hits it returned; every dismissed hit is listed with `location` and `why`. A search with 40 hits and no dismissals is invalid (script check: `hits == 0` or `len(dismissed) == hits`, or the search is narrowed).

### 1.5 Statuses

A check ends in exactly one status:

| Status | Meaning | Required |
|---|---|---|
| `PASS` | control present and correct | evidence matching `expected_evidence` (§3); `elements_examined` non-empty; no open hypothesis cites the check; the check ID is not in `requirement_refs` of any confirmed finding |
| `FAIL` | control missing or broken | at least one **confirmed** finding; `elements_examined` non-empty. Only inconclusive findings → `NEEDS_EVIDENCE` with `finding_ids` |
| `NA` | requirement does not apply | allowed only if the checklist item is `na` with `na_review.outcome = upheld` |
| `NEEDS_EVIDENCE` | cannot be decided from the repository | `evidence_request`; if `code_verifiable` is `YES` or `PARTIAL`, also `absence` evidence of what was searched |
| `NOT_CHECKED` | in scope, not examined | `reason`; a checker who thinks the item is N/A writes `NOT_CHECKED` + `proposed_na`, and the N/A reviewer decides |

Silent omission is never allowed. Statuses are finalized after Stage 4 (see §5 "Finalization").

## 2. architecture.json (Stage 1)

Structure follows the OpenStack security review architecture page and diagram guidance, with MAESTRO layers added.

**Inventory first (script).** Before the agent runs, a script lists: entry points, route files, tool and MCP registrations, prompt template files, agent configs and instruction files (CLAUDE.md-like), model files, manifests, CI configs and top-level source directories (`INV-`). The agent must map every inventory item to one or more components or exclude it with a reason. This catches whole subsystems the agent would otherwise miss.

Sections:

1. `target_type[]` — one or more of: `web_app`, `http_api`, `mcp_server`, `mcp_client_app`, `cli_agent`, `chat_bot`, `library`, `batch_pipeline`, `training_pipeline`, `mobile_or_edge`, `other`.
2. `summary`.
3. `inventory[]` (`INV-`) — see above.
4. `use_cases[]` (`U-`).
5. `attackers[]` (`A-`) — `trust_domain`, what they control (a chat message, a RAG document, a tool response, an MCP tool description, a dependency), entry points (I-/CI-).
6. `external_dependencies[]` (`X-`) — with explicit `security_assumptions`.
7. `trust_domains[]` (`TD-`).
8. `components[]` (`C-`) — `kind`, `technology`, `maestro_layer` (L1–L7 or null for non-AI components), `trust_domain`. External dependencies and attackers also carry a `trust_domain`, so edges like Telegram → bot or bot → LLM provider get a boundary.
9. `interfaces[]` (`I-`) — `from` (initiator), `to`, transport, `assets_in_flight`, `authentication`, `purpose`, `boundary`.
10. `boundaries[]` (`B-`) — two trust domains, crossings, controls, `strength` (`strong` / `moderate` / `weak`) with rationale.
11. `context_inputs[]` (`CI-`) — every place where text reaches a model's context: `model_component` is the C- component in the repository that sends the prompt (LLM client wrapper or agent loop), not the provider; X- only when no such code exists in the repository (e.g. an MCP server, whose model lives in the host); source, `trust`, `role` (system, user, tool_result, retrieved_document, memory, tool_description, other_agent…). The prompt-injection map.
12. `output_sinks[]` (`S-`) — every place where model output is consumed: sink kind, target, `privileged`, deterministic `barriers` (human approval, allow-list, schema validation, policy check…), each with evidence and `bypassable_by` (config flags or modes that disable it, e.g. an auto-approve mode).
13. `data_assets[]` (`D-`) — class, where stored, lifecycle, whether it enters prompts / embeddings / logs, impact of loss of C/I/A.
14. `principals[]` (`P-`) — on whose behalf they act, credentials, permissions, delegation.
15. `flows[]` (`FL-`) — one per key use case: ordered I-/CI-/S- steps. Diagrams (service architecture, information flows) are rendered into `architecture.md` as Mermaid.
16. `gaps[]` (`G-`) — what cannot be seen in the repository and what to request, with `absence` evidence of the search.
17. `triggers` — each with `present` (`true` / `false` / `"unknown"` / `"delegated"`) and evidence; `false` requires `absence` evidence; `"unknown"` (depends on deployment, e.g. a library whose exposure is decided by the host) requires a G- gap and is treated as present; `MCP` requires `roles` when `true` or `"unknown"` (list all plausible roles if unsure). When unsure between `false` and `"unknown"`, choose `"unknown"`: a wrong `false` silently removes checks. `"delegated"` means the functionality is expected but provided outside the repository (typically authentication and sessions in a reverse proxy or gateway); it needs a G- gap and `absence` evidence, and its requirements become one evidence request each instead of checks (§3). Allowed only for `AUTHN`, `SESSION`, `OAUTH`, `MTLS`, `PASSWORDS`, `COOKIES`; the evidence should show the delegating component in a shipped deployment artifact where one exists, not only in documentation. Definitions (§2.1).

### 2.1 Trigger definitions

| Trigger | Present when | Not present when | Gates |
|---|---|---|---|
| `LLM` | the code sends text to a generative or embedding model (API or local) | models only appear in docs or tests | AISVS default |
| `RAG` | model context is built from retrieved content: vector search, full-text search, web search, files, long-term memory | retrieval exists but its results never reach a model | AISVS C8, C7.4, C5.2.2–3 |
| `AGENT` | model output selects or parametrizes an action: tool or function calls, code execution, multi-step loops, delegation to other agents | model output is only shown to or returned to the caller | AISVS C9, C12.4, C5.2.5 |
| `MCP` | the code is an MCP client, server or proxy (`roles`) | MCP is only mentioned | AISVS C10 |
| `TRAIN` | the repository trains, fine-tunes (including via a provider's fine-tuning API), labels data or builds training datasets | only inference | AISVS C1, C3.5, parts of C11/C12 |
| `SELFHOST` | the application loads or serves model weights itself (local runtime, open-weights, self-hosted inference server under its control) | models are only reached as an external API | AISVS C3.1–3.3, C4.1, C6 |
| `EXPOSE` | a model the operator owns or fine-tuned is reachable by parties outside the operator (so it can be probed or extracted) | only a third-party provider's stock model is reachable through the app | AISVS C11.3 |
| `HW` | the operator's own accelerators or GPU hosts are in scope | managed infrastructure only | AISVS C4.2 |
| `EDGE` | a model is shipped to user devices (mobile, IoT, desktop bundles) | inference only on servers | AISVS C4.3 |
| `TENANT` | one deployment serves several customers or data-isolation domains | single tenant | AISVS C5.3 |
| `MEDIA` | the application generates images, audio or video | text only | AISVS C7.4.4 |
| `HTTP_API` | the application exposes HTTP endpoints | CLI or library only | ASVS V4 |
| `WEB_FRONTEND` | the application serves HTML/JS rendered in a browser | API only | ASVS V3 |
| `FILE_HANDLING` | it accepts, stores or serves user-supplied files | no file I/O from untrusted parties | ASVS V5 |
| `AUTHN` | it authenticates users or callers itself | authentication is fully absent and not expected — use `"unknown"` if it is expected to be done by a proxy | ASVS V6 |
| `SESSION` | it maintains user sessions (cookies, session tokens) | stateless per-request auth or none | ASVS V7 |
| `SELF_CONTAINED_TOKENS` | it issues or validates JWTs or similar self-contained tokens | opaque tokens only, or no tokens | ASVS V9 |
| `OAUTH` | it acts as an OAuth/OIDC client, resource server or authorization server | none | ASVS V10 |
| `GRAPHQL` | it exposes a GraphQL endpoint | none | ASVS V4.3 |
| `WEBSOCKET` | it exposes WebSocket endpoints | SSE or plain HTTP only | ASVS V4.4 |
| `WEBRTC` | it uses WebRTC (signalling, TURN, media) | none | ASVS V17 |

Technology triggers gate single requirements that are entirely about one technology (pilot finding: without them such requirements could only end as "proposed N/A"):

| Trigger | Present when | Gates |
|---|---|---|
| `LDAP`, `XPATH`, `LATEX`, `JNDI`, `MEMCACHE` | the code builds LDAP / XPath / LaTeX / JNDI / memcache queries or documents | ASVS V1.2.6, V1.2.7, V1.2.8, V1.3.8, V1.3.9 |
| `SVG` | it accepts or renders user- or model-supplied SVG (including SVG inside rendered Markdown/HTML) | ASVS V1.3.4 |
| `MAIL` | it sends or receives mail (SMTP/IMAP) | ASVS V1.3.11 |
| `XML` | it parses XML, including through libraries: docx/xlsx/pptx/epub document loaders, SVG, RSS/sitemap loaders, SAML, SOAP. With document ingestion of unknown formats use `"unknown"` | ASVS V1.5.1 |
| `COOKIES` | it sets cookies | ASVS V3.3 |
| `POSTMESSAGE` | its frontend uses `postMessage` | ASVS V3.5.5 |
| `PASSWORDS` | it stores or verifies user passwords | ASVS V6.1.2, V6.2, V11.4.2 (V11.4.4, deriving keys from passwords, stays ungated) |
| `MTLS` | it authenticates peers by client certificate | ASVS V12.1.3 |
| `STATEFUL_FLOWS` | it has multi-step business flows | ASVS V2.3.1 |
| `STATE_CHANGES` | it performs state-changing writes or transactions on behalf of callers | ASVS V2.3.3, V2.3.4 |
| `MEMORY` | it keeps persistent conversation or agent memory | AISVS C8.3.2 |
| `MULTIMODAL_INPUT` | it accepts image, audio or video input for a model | AISVS C2.2.3, C2.2.4 |

Applicability changes from the pilot: AISVS C9.1.2, C9.5.3, C9.5.4 and C9.6.1 apply to any LLM application (`LLM`), not only agents; C12.2.4 follows `EXPOSE`; ASVS V14.3.1 follows `WEB_FRONTEND` or `SESSION`.

**Inherited delegation.** A technology rule is more specific than its chapter rule (V6.2 → `PASSWORDS` under V6 → `AUTHN`; V3.3 → `COOKIES` under V3 → `WEB_FRONTEND`). If the specific rule gives N/A but a broader rule is `"delegated"`, the requirement is delegated, not N/A: the delegated component's own cookies and password policy still need evidence.

Trigger values are decided on the product code. Demo, example and test code count only if they ship with the product or are deployed; otherwise record them in `inventory` as excluded.

Elements that are derived rather than observed (`trust_domains`, `flows`) do not carry their own evidence; everything else does.

Validation (script, before Stage 2):

- IDs unique and correctly prefixed; every reference resolves;
- every inventory item mapped or excluded;
- every `code` evidence path exists at `target.commit`; `line_start <= line_end`, within file length;
- every interface whose endpoints are in different trust domains has a `boundary`;
- every `context_input` / `output_sink` with a C- model points to a component of kind `llm` or `agent`;
- triggers consistent with elements (e.g. `MCP` present ⇔ a component of kind `mcp_*` or `target_type` containing `mcp_server`).

## 3. checklist.json (Stage 2)

Built by a script from the level, the triggers, the catalogs and the AISVS→ASVS mapping. The model does not decide what is in scope.

**Rule against repetition (revised after review).** "Do not repeat" applies to *findings*, not to *checks*:

- `DUPLICATE` → one check, ASVS ID primary, AISVS ID in `merged_ids`. The ASVS requirement is pulled to the AISVS level if that is lower. The merged item is applicable if **any** member is in scope (otherwise a missing ASVS trigger would silently drop an in-scope AISVS requirement). An AISVS requirement that duplicates several ASVS requirements is merged into the first one only; the others stay as their own checks.
- `AI_SPECIALIZATION` → the AISVS check **and** the ASVS check both stay, because checking the AI path (e.g. prompt validation) says nothing about the same ASVS control elsewhere (e.g. ordinary web forms). The AISVS item lists the ASVS IDs in `related_ids`. A finding on the AI path carries both IDs and is reported once; it fails both checks.
- `AI_ONLY` → one AISVS check.
- Every in-scope catalog requirement appears exactly once, as a `check_id` or in some `merged_ids`. `check_id`s are unique.

Other rules:

- ASVS requirements up to the level, gated by ASVS triggers (no `WEB_FRONTEND` → V3 `na`, etc.); AISVS requirements up to the level whose trigger is present.
- Method checks: `M-MAL-*` always; `M-XL-*` per trigger; `M-CONC-1` with `HTTP_API` (shared state across concurrent requests — ASVS has safe concurrency only at L3, V15.4, while a cross-caller data mix is an L1 confidentiality problem; pilot finding).
- `M-DELEG-1` (L1) is applicable whenever any trigger is `"delegated"`: the delegated control must not be bypassable — the service is not reachable around the delegating component in shipped artifacts and defaults, and identity headers it passes on are not accepted from other callers. Without it, delegation would remove every in-repo check of the delegation itself.
- Items gated only by `"delegated"` triggers get `applicability: "delegated"` and `delegated_to`. They are not given to checkers; assembly turns each into a `NEEDS_EVIDENCE` entry with the trigger's gap request and its absence evidence.
- Gaps from Stage 1 are attached as `prefilled_evidence_requests`.
- `expected_evidence`: `presence` (PASS needs code/tool/runtime evidence of the control), `absence` (the requirement says something must not exist, e.g. M-MAL — PASS needs `absence` evidence) or `both` (universal requirements worded "all / every / only" — PASS needs the control **and** an absence search for counterexamples; one parameterized query does not prove all are). The script defaults requirements worded all/every/only to `both`.

Each item: `check_id`, `standard`, `mapping_relation`, `related_ids`, `merged_ids`, `level`, `level_pulled_from`, `text` (verbatim), `applicability`, `na_reason`, `na_trigger`, `code_verifiable`, `expected_evidence`, `focus_elements`, `prefilled_evidence_requests`, `batch`, `na_review`.

**N/A review.** A separate agent tries to refute each N/A by searching the code. It runs twice: after Stage 2 on trigger-based N/A (`na_source: trigger`), and in the finalization sequence (§5) on checker proposals (`proposed_na` → `na_source: checker`, `na_proposed_by`; no trigger needed). Checker-sourced N/A records are carried over by the builder when the checklist is rebuilt (keyed by `check_id`). Result per item in `na_review`: `upheld` (with `absence` evidence) or `refuted` (with evidence). Refuted → `applicable`, and the architecture is corrected (new `architecture_sha256`, checklist rebuilt). `na_review.reviewer` must differ from whoever proposed the N/A. A confirmed bug under an N/A item refutes that N/A.

## 4. findings.json and findings.sarif (Stages 3–4)

`findings.json` is the source of truth; `findings.sarif` (SARIF 2.1.0) is an export.

Finding fields:

- `kind`: `requirement_violation` (first ref is a standard ID, `M-CONC-*` or `M-DELEG-*`), `malicious_content` (first ref `M-MAL-*`), `cross_layer_chain` (first ref `M-XL-*`), `unmapped` (first ref `M-OTHER-*`, with `out_of_checklist`).
- `shape`: `dataflow` (source → sink; `attacker` and `path` required), `missing_control`, `misconfiguration` (`path` optional; `primary_location` is where the control should be — agents must not invent a sink line).
- `title`, `description` (short narrative for the client).
- `requirement_refs` (primary first), `cwe[]` (at least one; `NVD-CWE-noinfo` / `NVD-CWE-Other` allowed), `taxonomy_tags[]` (each with `taxonomy`, `version`, `id`).
- `out_of_checklist` with `reason_kind` `above_level` (first ref is a standard ID) or `unmapped` (exactly when `kind` is `unmapped`) and a reason. Reported separately, exempt from the FAIL-reference rule. Not for N/A items: a bug there refutes the N/A.
- `duplicate_of`: set in the merge step (§4 "Merge").
- `attacker` (A-ID; an attacker not in the catalog means the architecture is incomplete — fix it first), `preconditions[]` with what breaks each.
- `path[]` (ordered steps, each with an architecture element and `code` evidence), `boundaries_crossed[]`, `barriers_considered[]` with why each is insufficient. Prompt injection: "the model can be fooled" is not a finding; the finding is the absence of a deterministic barrier between the fooled model and the sink.
- `primary_location` (sink, or the place of the missing control) and `affected_locations[]` (other sinks with the same root cause).
- `impact`: narrative + affected D-IDs. C/I/A is expressed only in the CVSS vector.
- `evidence_level`: `E2` full static path; `E3` reproduced (requires `reproduction_evidence` of kind `runtime` or a `dynamic` tool; a static-analysis hit is not a reproduction). `E1` goes to `hypotheses[]` (`H-`) with `status` (`open` / `promoted` / `dropped`), the `check_ids` it concerns and what is missing; never scored.
- `probabilistic` (only with E3): `attempts`, `successes` (≥ 1), `model`, `model_version`, `temperature` (nullable), `setup`, `retry_cost` (`cheap_unobserved` / `limited` / `observed_and_blocked`), `transcripts`. Not part of the score. Required when the path passes through a CI- element and the sink is reached via model output, and the finding is E3.
- `severity`: CVSS 4.0 `vector`, `score`, `rationale`. The script computes the score from the vector (agent value must match) and checks `retry_cost` against AT (`cheap_unobserved` → `AT:N`). Prompt injection is scored by achieved impact (Microsoft AI bug bar).
- `repro[]`.
- `found_by` and `verification` (`verdict` `confirmed` / `refuted` / `inconclusive`, what was attempted, `verifier`, evidence — required for `refuted`). Script: `verifier != found_by`.
- `remediation`: `text`, `fix_locations[]`, `priority` (`immediate` / `next_release` / `planned`).
- `dedup_key`: `<primary requirement ID>|<primary_location.path>|<source>`, where source is the CI-/I- ID of the attacker entry plus the parameter name, or `none`. No line numbers. Used to compare runs.

**Report and arena treatment of verdicts:** `confirmed` — report body, scored; `inconclusive` — report section "unconfirmed", scored separately by the arena; `refuted` — kept in the file, excluded from the report body, not scored as a positive.

**Merge (before verification).** Different batches can report the same bug under different primary IDs. A merge step groups findings whose `primary_location` overlaps (same file, ±N lines) and whose CWE is compatible; one is kept, the others get `duplicate_of` and their requirement IDs are added to the kept finding. Script check after merge: no two kept findings overlap that way. **Second pass:** kept findings with compatible CWEs that the first pass did not merge (different files, or the same file further apart) are listed in `merge-candidates.json` (the same root cause is often reported at the sink by one checker and at the source by another); an agent or a human decides, and decisions are applied by re-running assembly with `--merge-decisions`, keyed by `found_by` + `dedup_key` (FND numbers change between runs). Duplicates carry no `verification`; every rule below that reads a finding's verdict or refs follows `duplicate_of` to the kept finding. If the kept finding is refuted, its duplicates lose `duplicate_of` and go to verification on their own.

**Arena matching** does not rely on `dedup_key` or on the requirement ID: a finding matches a ground-truth vulnerability when its `primary_location` overlaps the ground-truth location (same file, ±N lines) and the CWE is compatible. One finding matches at most one ground-truth item; `affected_locations` are scored separately. Requirement placement is a separate metric.

**Validation (script):** IDs unique; every evidence path exists at `target.commit` with `line_start <= line_end` within the file; `primary_location`/`affected_locations` likewise; `attacker`, D-, B-, path elements resolve in `architecture.json`; every requirement ref is in the checklist (as `check_id`, `related_ids` or `merged_ids`) unless `out_of_checklist`; `verifier != found_by`; score equals the score computed from the vector; `retry_cost` consistent with AT.

SARIF export: `ruleId` = primary requirement ID; `locations[0]` = `primary_location`; `relatedLocations` = `affected_locations`; `codeFlows` = `path`; `partialFingerprints.dedupKey` = `dedup_key`; `level` from score (≥7.0 `error`, ≥4.0 `warning`, else `note`); the full finding in `properties`.

## 5. coverage.json (Stage 5)

**By requirement** (written by checking agents): one entry per checklist item with status (§1.5), evidence, `finding_ids`, `hypothesis_ids`, `na_reason`, `evidence_request`, `reason`, `proposed_na`, `elements_examined`, `checked_by`.

**By architecture** (derived by the script from `elements_examined` of PASS, FAIL and NEEDS_EVIDENCE entries only): for every boundary-crossing interface, every CI- and every S- element, the checks that examined it. Elements with none go to `uncovered_elements`; each is examined later or accepted with a reason and `accepted_by` (an agent or `human:<name>`; required when accepted).

**Finalization (after Stage 4), in this order:**

1. Resolve duplicates (follow `duplicate_of`).
2. Recompute statuses from verdicts:
   - a FAIL whose findings are all refuted → `NOT_CHECKED`, reason "findings refuted, recheck", back to the checking queue;
   - a FAIL with only inconclusive findings → `NEEDS_EVIDENCE` with those `finding_ids`;
   - any non-NA entry (PASS, NEEDS_EVIDENCE, NOT_CHECKED) whose `check_id` or `merged_ids` contains a ref of a confirmed finding → FAIL. This is how an AI_SPECIALIZATION finding fails the ASVS check too;
   - an NA entry in that situation → its N/A is refuted (step 3).
3. Second N/A review on checker proposals and on N/As hit by confirmed findings. Upheld → checklist item `na` (`na_source: checker`), coverage entry `NA`. Refuted → checklist item `applicable`, coverage entry `NOT_CHECKED`, item re-queued.
4. Re-queued items go back to Stage 3 (and their findings through merge and Stage 4); repeat from step 1 until the queue is empty or the remaining items are left `NOT_CHECKED` with a reason.
5. Recompute `checklist_sha256` and derive `by_architecture`.
6. Validation.

**Run level:** `limitations[]` (what could not be run, read or obtained), `run_complete` (set by the script).

Validation (script):

- every checklist item has exactly one entry; no entries outside the checklist;
- status-specific rules of §1.5, including: `NA` only for `na` items with upheld review; `PASS` evidence matches `expected_evidence`; `FAIL` has at least one confirmed finding;
- every `finding_id` exists (duplicates resolved to kept findings); every confirmed finding without `out_of_checklist` is referenced by at least one `FAIL`; every inconclusive finding is referenced by a `FAIL` or a `NEEDS_EVIDENCE` entry; duplicates are exempt;
- every `elements_examined` ID exists in `architecture.json`;
- `by_architecture.elements` equals the set {boundary-crossing I-} ∪ {all CI-} ∪ {all S-};
- `summary` counts equal recomputed counts;
- `run_complete` is true only if all of the above pass and every uncovered element is accepted.

## 6. report.md (Stage 6)

Rendered by `tools/render_report.py` from the four artifacts, without a model. Sections: summary; scope and triggers; findings with an exploitable path (`shape: dataflow`); control gaps (`missing_control`, `misconfiguration`) — the standards' purpose is to mark lost controls, so gaps are findings, but they are presented apart from exploitable paths so the client sees what to fix first; unconfirmed and refuted findings; open hypotheses; what to ask the team (NEEDS_EVIDENCE grouped by request); coverage by chapter; N/A by trigger; not checked; the architecture document as an appendix.

## 7. Running agents

Agents read an untrusted repository and must not see ground truth or other runs. A prohibition in the prompt is not enough: in the pilot, checkers searched the whole disk for a missing dependency's source and saw paths of other benchmark runs. Run every agent in a sandbox whose filesystem contains only the target (read-only), the methodology repository and its own output directory, with no network except the model API. Do not run agents with the target as their working directory: tools that load project instructions (e.g. `.claude/CLAUDE.md`) would treat the target's files as instructions.
