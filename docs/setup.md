# Running and testing VEYRION 0.2.0

## Portable mode

Use the supplied Windows launcher or run `python app.py`. No dependency installation is necessary for the default SQLite workspace. Open http://127.0.0.1:8765/ and use a single server process. Start with a fresh demo directory. Do not run the app inside the ZIP viewer.

The server reads selection variables at start. A non-empty VEYRION_POSTGRES selects PostgreSQL for either entry point. Leave this variable unset for the portable path. Do not commit credentials, databases, private reports or the competition's confidential attachments.

## FastAPI mode

With Python 3.12, the following commands prepare an isolated Windows environment from the extracted folder.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe api.py
```

Open the same local URL. The health endpoint is /health. The API schema is at /openapi.json. Static assets are local and the API accepts same-origin browser requests only. Do not start the portable server and FastAPI on the same port.

## PostgreSQL option

Use an empty, dedicated local database with schema creation rights. Use a separate database for tests. The app creates tables for configuration, review decisions, audit history and the catalog summary. No data migration is performed. The local fixtures are regenerated from the selected revision.

If your local server is configured with a PostgreSQL service or password file, adjust this example to match your local role and database. Avoid passwords in shell history.

```powershell
$env:VEYRION_POSTGRES = "postgresql://veyrion@127.0.0.1:5432/veyrion_demo"
.\.venv\Scripts\python.exe api.py
```

To return to SQLite, stop the server, remove the environment setting and restart. If a configured PostgreSQL connection fails, the app will fail instead of switching databases silently.

## Optional model ordering

Offline mode is the default. Two trained classifiers support environment labels and general question routing. For one or two finding IDs, the server looks up recorded relationships, recomputes scores, verifies evidence IDs and constructs an answer. The model only orders the four validated sections. Unexpected output or service errors fall back to local ordering. This is constrained summarization, with no free-form model claims.

For an already installed local Ollama model, set VEYRION_MODEL_MODE to ollama and VEYRION_MODEL_ID to its installed name. The adapter calls the local generate endpoint on port 11434. It does not install a model. The code sends one short structured request per eligible question. User messages and notes are excluded.

For an authorized AWS session only, install requirements-bedrock.txt alongside the FastAPI requirements. Set VEYRION_MODEL_MODE to bedrock and VEYRION_MODEL_ID to an approved on-demand model ID with Converse access. The code uses the SDK credential chain in ap-south-1. Use the organizer's team SSO session and MFA, never permanent access keys. An enabled Bedrock request can incur charges. Each eligible request allows one attempt and up to 80 generated tokens. There is no account-wide cost cap in the app. Stop the server and remove the model settings when finished.

No AWS resources were created. The participant guide sets a shared USD 100 budget. Follow the team's budget alerts, regional restrictions, Owner and Project tags, private access and cleanup instructions. Public hosting requires separate production identity, encrypted transport, rate limits, operational monitoring and a proper security review. Do not expose this demo server to the internet.

## Development and tests

The client source lives in frontend. From that directory run `npm ci` and `npm run build` using Node 24. The build checks TypeScript and bundles the UI locally. The stylesheet is web/style.css. Return to the project root to run the commands below.

- `python verify.py` runs isolated policy, import, review, API and assistant checks. The boto3 SDK contract test skips when boto3 is absent.
- `python evaluate.py` prints deterministic classification results plus local timing measurements.
- Optional browser checks use Python Playwright. Install it with `python -m pip install playwright` and install Chromium with `python -m playwright install chromium`, or set CHROME_BIN to a compatible existing Chromium executable.
- `python verify.py --browser` includes the portable desktop and mobile workflow. `python tests/browser.py --api` exercises FastAPI with temporary SQLite.
- For PostgreSQL tests, point VEYRION_TEST_POSTGRES to a fresh disposable test database. Run `python tests/browser.py --api --pg`. This creates records and intentionally changes the test database. Never use the demo workspace or a production database. The browser checks use port 18765.

Provider tests use mock responses and an SDK stub. They verify request shape and fallback behavior, not AWS permissions, service availability or live model quality.
