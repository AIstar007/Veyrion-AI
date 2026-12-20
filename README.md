# VEYRION | AUreka local prototype 0.2.0

The analyst console follows a fictional component from its supplier to three banking services. Inspect why a finding changed priority, review the records behind it, and compare the inventory before and after a simulated release.

## Start

Extract the entire archive into a writable folder. Use Python 3.10 or newer and a modern browser. Windows users can double-click **start.cmd**. From the extracted directory, the equivalent commands are:

- Windows — `py -3 app.py`
- macOS or Linux — `python3 app.py`

Open http://127.0.0.1:8765/ if it does not open automatically. Keep the console open. It displays a temporary code for the local Approver role. Stop the process with Ctrl+C. No pip, npm, cloud account or API key is needed. Set PORT to change the port and NO_BROWSER=1 to suppress browser launch. On Windows PowerShell, use `$env:PORT=8777` before starting if the default port is occupied.

This is a single-user local simulation. It uses a loopback HTTP server, SQLite and a prebuilt React/TypeScript client. The default mode works offline. No bank systems, live assets or external models are contacted by default. Use synthetic values only, including in review notes. Keep the server local. The demo role switcher is not user authentication. Do not host the server publicly or use it for sensitive data.

## Changes in 0.2.0

- The full React interface is compiled into web/ui.js. Frontend source and the npm lockfile are included.
- Choose the portable server or FastAPI, with SQLite or optional PostgreSQL. Installation steps and testing guidance are in **docs/setup.md**.
- Ask AI now handles comparisons. Try “Compare F-014 and F-031” or “Which services does Orchid Cloud support?” Click a reference to inspect the evidence.
- The supplier table ranks by critical and active counts. The Changes view separates replay history from overlay differences.
- In Signals, import **samples/catalog.json** to see a KEV-style summary. Counts stay separate from fictional findings.
- The optional model step can order validated facts. Offline mode does not require credentials.

## Three-minute walkthrough

1. Open **Overview**. Replay 03 includes 60 assets, 150 components, eight suppliers, 12 business services and 27 findings before any reviews. The first path shows Orchid Cloud, Ledger 14 and the Payments, Cards and Transfers services.
2. Choose **Replay data** and load 02. Search for Ledger 14 using the slash shortcut. Release 3.0 does not meet the lab advisory condition. Load 03. **Changes** flags the switch to 2.1 and a newly observed asset. Each snapshot compares with its chronological predecessor regardless of click order.
3. Click **Ask AI** and choose “Why is F-014 critical?” Follow the citation, inspect the score, source IDs and release. A 76.5 base score is High. Confirmed public exposure plus the simulated known-exploited flag overrides it to Critical. Trace the path to three services. Compare F-022, which needs ownership verification, and F-004, which has an unknown likelihood.
4. In the F-014 panel choose a team, enter a synthetic reason of at least five characters and save the triage. Reopen to assign it. Approvers can accept a triaged or assigned risk or close a remediated item. Switch roles from the lower left using the server's current code. A review decision never changes a software version.
5. In **Components**, import **samples/fixed.cdx.json**. The release overlay removes the match while keeping the supplier relationship. **samples/replay.spdx.json** restores release 2.1. Only the lab catalog is accepted. Both files are minimal field examples, not full standards conformance samples. A replay clears imported versions.
6. In **Replay data**, test the unauthorized scope and simulated feed failure. The server rejects the first, retains the last successful inventory on failure and pauses reviews. Reload a snapshot, open **Audit trail** and export JSON.
7. Open **Evaluation** to compare the classifier with three exact keywords and contextual applicability against release-only matching.

## Evaluation and verification

Run `python verify.py` from this folder. Tests use temporary databases. The AWS adapter test skips when boto3 is absent. For real browser checks, see **docs/setup.md**. Node is only needed to rebuild the interface. Run `python evaluate.py` for locally measured timing and classification results. See **docs/verification.txt** and **docs/metrics.json** for the packaged run. Chromium tests ran on Linux. Windows execution, live model inference, cloud deployment and load testing remain unverified.

The demo stores a single workspace in workspace.sqlite. To start clean, stop the server and **move** that file to a separate private backup location. A new workspace is created at next start. JSON reports contain synthetic inventory, evidence, decisions, changes, model metrics and review notes. Keep any real information out of them. Do not commit local databases or reports.

See **docs/implementation.md** for design choices, known gaps, evaluation definitions and the API contract. See **docs/licenses/** for bundled frontend licenses.
