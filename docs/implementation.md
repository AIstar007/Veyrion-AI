# Implementation notes

## From the proposal to this build

The React/TypeScript console uses the same HTTP contract for both Python entry points. The loopback server in app.py is the offline launcher. api.py adds FastAPI and Uvicorn. storage.py selects SQLite or PostgreSQL. The analysis pipeline and policy are shared by both.

- **Scope and inventory.** replay.py generates a fixed set of three historical fixture feeds under harbor.example, including intentionally duplicated records and an outside-scope negative control. The allowlist comes from the lab catalog, not independently verified ownership. Case and trailing dots are normalized. Conflicting rows are rejected. No domains or IPs are contacted. Service kinds, documentation addresses, certificate groups and authentication indications are fabricated inputs. A missing owner stays unverified.
- **Software.** The importer accepts a subset of CycloneDX 1.5 components or SPDX 2.3 packages. It reads name and version or versionInfo and uses the pre-existing service links. Supported releases are 2.1, 3.0 and JSON null. Duplicate names, foreign catalog entries and unsupported versions reject the whole overlay. Direct and transitive labels are fixture data. No arbitrary package resolution, recursive dependency extraction, real CVEs or live fingerprinting.
- **Evidence.** Each asset carries a canonical SHA-256 digest and a snapshot-specific record ID. Each finding has a decision key based on the normalized asset, component, inputs, signal flag, service paths and policy version. It excludes the snapshot observation ID, so identical evidence can recover its previous review after a replay. The digest cannot certify that a source is authentic. The local audit table is mutable by anyone with database access.
- **Threats.** Simulated supplier bulletins and one redacted tip demonstrate source, date, confidence and corroboration. The lab labels are preassigned. A stale claim remains a lead. An optional KEV-style file contributes only aggregate dates and counts. The importer does not infer affected systems from catalog membership. No dark-web access is implemented.
- **Risk.** Each input is scaled to [0,1]. Maximum contributions are severity 25, likelihood 20, exposure 20, business impact 25 and affected service count 10 (five services saturate the term). Bands start at 35, 60 and 80. Missing values give a range. Incomplete attribution or applicability goes to Review. A confirmed KEV-style record with full exposure takes critical precedence. The queue sorts by band, override, descending score, current corroboration and ID. Signals break ties only. Weights and signals are illustrative, not bank policy. Version, backport and prerequisite checks are deterministic.
- **AI.** intelligence.py trains two small multinomial naive Bayes models from embedded phrases with equal priors and Laplace smoothing. One classifies supplied environment labels. The other routes questions to a limited read-only query and template with clickable references. Finding identifiers use exact lookup. Low-confidence or unsupported queries can abstain, but unfamiliar phrasing can also misroute. The assistant cannot run commands or issue decisions. The coordinator delegates dependency checks, policy recomputation and evidence verification to deterministic Python functions. It rebuilds the snapshot to verify each returned finding. These specialists are not independent LLM agents. The optional model selects the order of preverified fields. It cannot introduce new factual text, call tools, or change the risk state.
- **Evaluation.** evaluate.py compares environment classification on 27 manually labeled phrases with an exact prod/dev/stage baseline. Micro precision excludes abstentions and recall includes them. Vocabulary overlaps training and multiple examples are deliberately easy. Scores are uncalibrated. Twelve synthetic advisory cases compare rules, with three unknowns excluded from binary metrics and reported separately. Timings cover 50 in-process pairs of snapshots plus change detection, excluding database, UI and network work. These results are regression checks, not an estimate of production quality or time saved.

## Local API

The UI sends POST requests to /api/ with JSON, a matching local Origin and the X-Session value obtained on session creation. The server checks the host and origin. Writes require the current revision. Database work is serialized in one local process. Optional inference runs after that transaction. The server caps the catalog request at 8 MiB and other JSON bodies at 256 KiB. It has no multi-tenant isolation or hardened session lifecycle.

| Operation | Behavior |
| --- | --- |
| session | Accept a demo role and require the temporary console code for Approver. Tokens last for the server process. |
| state | Full current snapshot plus latest 100 events. |
| refresh | Replay a fixture or simulate failure. Requires exact scope and source. |
| import | Accept an approved lab SBOM overlay. Does not retain original file bytes. |
| catalog | Validate identifiers, dates and row count. Retain an aggregate and digest only. |
| assistant | Route a short question with references. Log result references only. |
| review | Validate ID, evidence key, role, transition, team and rationale. The server records all successful changes. |
| export | Return current snapshot, metadata, changes, decisions and full local event history. |

## Remaining work

The prototype does not claim continuous live discovery, regulatory validation, verified supplier coverage, automated ticketing, production identity, scheduled retries, long-term retention or enterprise scale. For a next iteration, prioritize a mentor-approved redacted dataset, independently labeled evaluation cases, analyst timing studies and controlled deployment review. Keep fixtures and public data separate from any restricted bank information. Cloud use would require the team account, budget checks, applicable regional controls, SSO, resource ownership tags, private access and cleanup from the participant guide. No cloud services are provisioned by this package.
