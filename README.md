<div align="center">

# 🔭 VEYRION | AUreka

**Follow a component from its supplier to the banking services it touches — and see exactly why a finding changed priority.**

![Version](https://img.shields.io/badge/Prototype-0.2.0-blueviolet?style=for-the-badge)
![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![React](https://img.shields.io/badge/React-TypeScript_UI-61DAFB?style=for-the-badge&logo=react&logoColor=black)
![SQLite](https://img.shields.io/badge/SQLite-Local_Workspace-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![Offline](https://img.shields.io/badge/Mode-Offline_First-green?style=for-the-badge)
![Data](https://img.shields.io/badge/Data-Synthetic_Only-gray?style=for-the-badge)

An analyst console that traces a fictional component from supplier to three banking services. Inspect why a finding changed priority, review the records behind it, and compare inventory before and after a simulated release.

</div>

---

> [!WARNING]
> **Single-user local simulation.** It uses a loopback HTTP server, SQLite and a prebuilt React/TypeScript client. The demo role switcher is **not** user authentication. Use **synthetic values only** — including in review notes. Keep the server local; do not host it publicly or use it for sensitive data.

## 🌐 Platform Overview

| Capability | Description |
|---|---|
| **Supply-chain graph** | Supplier → component → asset → business-service paths |
| **Explainable priority** | Score, source IDs, release and overrides behind every finding |
| **Replay snapshots** | Load chronological inventory snapshots; each compares with its predecessor regardless of click order |
| **Ask AI** | Comparisons and supplier questions with clickable evidence citations |
| **Review workflow** | Team assignment, triage, approver acceptance and closure with an audit trail |
| **Release overlays** | Import SBOM-style files to remove or restore a match while keeping supplier relationships |
| **Signals** | KEV-style catalog summary, counted separately from fictional findings |
| **Evaluation** | Classifier vs release-only matching, with measured timing |

---

## 🏗️ Architecture

```mermaid
graph TD
    BROWSER["🖥️ Browser\nReact + TypeScript\nweb/ui.js (prebuilt)"]
    SERVER["⚙️ Local Server\nPortable (app.py) or FastAPI\n127.0.0.1:8765"]
    DB[("🗄️ workspace.sqlite\nor optional PostgreSQL")]

    INV["📦 Inventory\nAssets · components\nsuppliers · services"]
    FIND["🔎 Findings\nScore · exposure\nlikelihood · release"]
    REV["📝 Reviews\nTriage · assign\naccept · close"]
    AUD["📜 Audit Trail\nJSON export"]
    AI["🤖 Ask AI\nValidated facts only\nOptional model step"]

    SAMPLES["🧪 samples/\ncatalog.json\nfixed.cdx.json\nreplay.spdx.json"]

    BROWSER --> SERVER
    SERVER --> DB
    DB --> INV
    DB --> FIND
    DB --> REV
    REV --> AUD
    FIND --> AI
    INV --> AI
    SAMPLES -->|Lab catalog only| SERVER
```

---

## 🎯 How a Finding Becomes Critical

```mermaid
graph LR
    BASE["📊 Base score\nF-014 = 76.5"]
    HIGH["🟠 High"]
    EXP{"🌐 Confirmed\npublic exposure?"}
    KEV{"🚩 Simulated\nknown-exploited flag?"}
    CRIT["🔴 Critical\noverride applied"]
    PATH["🧭 Path to services\nPayments · Cards · Transfers"]
    OTHER["⚪ Stays High\nunless both conditions hold"]

    BASE --> HIGH
    HIGH --> EXP
    EXP -->|Yes| KEV
    EXP -->|No| OTHER
    KEV -->|Yes| CRIT
    KEV -->|No| OTHER
    CRIT --> PATH
```

> **Compare:** F-022 needs ownership verification, and F-004 has an unknown likelihood — neither is promoted on the same evidence.

---

## 🚀 Start

Extract the **entire archive** into a writable folder. Requires **Python 3.10+** and a modern browser. No pip, npm, cloud account or API key needed.

| Platform | Command |
|---|---|
| **Windows** | Double-click `start.cmd` — or `py -3 app.py` |
| **macOS / Linux** | `python3 app.py` |

Open **http://127.0.0.1:8765/** if it doesn't open automatically. Keep the console open — it displays a **temporary code** for the local Approver role. Stop with `Ctrl+C`.

| Variable | Effect |
|---|---|
| `PORT` | Change the port (PowerShell: `$env:PORT=8777` before starting) |
| `NO_BROWSER=1` | Suppress automatic browser launch |

The default mode works offline. No bank systems, live assets or external models are contacted.

---

## ✨ What's New in 0.2.0

| Change | Detail |
|---|---|
| **Compiled UI** | Full React interface in `web/ui.js`; frontend source and npm lockfile included |
| **Backend choice** | Portable server or FastAPI · SQLite or optional PostgreSQL — see [`docs/setup.md`](docs/setup.md) |
| **Ask AI comparisons** | Try *"Compare F-014 and F-031"* or *"Which services does Orchid Cloud support?"* — click a reference to inspect evidence |
| **Supplier ranking** | Ranked by critical and active counts |
| **Changes view** | Separates replay history from overlay differences |
| **Signals import** | Import `samples/catalog.json` for a KEV-style summary; counts stay separate from fictional findings |
| **Optional model step** | Can order validated facts; offline mode needs no credentials |

---

## 🧭 Three-Minute Walkthrough

1. **Overview** — Replay 03 contains **60 assets, 150 components, 8 suppliers, 12 business services and 27 findings** before any reviews. The first path shows Orchid Cloud → Ledger 14 → Payments, Cards and Transfers.
2. **Replay data** — Load 02, search *Ledger 14* with the `/` shortcut (release 3.0 doesn't meet the lab advisory condition). Load 03: **Changes** flags the switch to 2.1 and a newly observed asset.
3. **Ask AI** — Choose *"Why is F-014 critical?"*, follow the citation and inspect the score, source IDs and release. A **76.5 base score is High**; confirmed public exposure plus the simulated known-exploited flag overrides it to **Critical**. Trace the path to three services.
4. **Review** — In the F-014 panel choose a team, enter a synthetic reason (≥ 5 characters) and save the triage. Reopen to assign. **Approvers** can accept a triaged/assigned risk or close a remediated item. Switch roles from the lower left using the server's current code. A review decision never changes a software version.
5. **Components** — Import `samples/fixed.cdx.json`: the release overlay removes the match while keeping the supplier relationship. `samples/replay.spdx.json` restores release 2.1. Only the lab catalog is accepted; both files are minimal field examples, not full standards-conformance samples. A replay clears imported versions.
6. **Failure handling** — In **Replay data**, test the unauthorized scope and simulated feed failure. The server rejects the first, retains the last successful inventory on failure and pauses reviews. Reload a snapshot, open **Audit trail** and export JSON.
7. **Evaluation** — Compare the classifier (three exact keywords + contextual applicability) against release-only matching.

---

## ✅ Evaluation & Verification

```bash
python verify.py      # tests use temporary databases
python evaluate.py    # locally measured timing + classification results
```

| Item | Detail |
|---|---|
| **AWS adapter test** | Skips when `boto3` is absent |
| **Browser checks** | See [`docs/setup.md`](docs/setup.md) |
| **Node** | Only needed to rebuild the interface |
| **Packaged results** | [`docs/verification.txt`](docs/verification.txt) · [`docs/metrics.json`](docs/metrics.json) |

| Status | Scope |
|---|---|
| ✅ **Verified** | Chromium tests on Linux |
| ⚠️ **Unverified** | Windows execution · live model inference · cloud deployment · load testing |

---

## 🗄️ Data & Reset

The demo stores a **single workspace** in `workspace.sqlite`. To start clean:

1. Stop the server.
2. **Move** `workspace.sqlite` to a separate private backup location.
3. A new workspace is created at next start.

JSON reports contain synthetic inventory, evidence, decisions, changes, model metrics and review notes. **Keep real information out of them, and never commit local databases or reports.**

---

## 📚 Documentation

| Document | Purpose |
|---|---|
| [`docs/setup.md`](docs/setup.md) | Installation steps, backend options, browser testing |
| [`docs/implementation.md`](docs/implementation.md) | Design choices, known gaps, evaluation definitions, API contract |
| [`docs/verification.txt`](docs/verification.txt) | Packaged verification run |
| [`docs/metrics.json`](docs/metrics.json) | Packaged evaluation metrics |
| `docs/licenses/` | Bundled frontend licenses |

---

<div align="center">

**Built by [Alen Thomas](https://github.com/AIstar007)**

[![GitHub](https://img.shields.io/badge/GitHub-AIstar007-181717?style=for-the-badge&logo=github)](https://github.com/AIstar007)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-0A66C2?style=for-the-badge&logo=linkedin)](https://linkedin.com/in/alen-thomas-3558bb187/)
[![Portfolio](https://img.shields.io/badge/Portfolio-Visit-FF5722?style=for-the-badge&logo=vercel&logoColor=white)](https://portfolio-website-alpha-nine-69.vercel.app/)

</div>
