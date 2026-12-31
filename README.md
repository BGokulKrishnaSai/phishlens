# PhishLens — self-attacking phishing detector with an inbox dashboard

PhishLens is a full-stack portfolio project that checks incoming email for phishing. It connects to Gmail with read-only OAuth access, scores every new inbox message, and explains each verdict with a risk score, plain-English signals, and flagged links. It also includes a demo inbox so the dashboard works before any Google keys are added.

The detector is paired with a self-attacking training loop: one module rewrites phishing emails to slip past the detector, and every rewrite that succeeds is added to the training pool. The model retrains, and a locked test set shows whether held-out evasion actually dropped.

![PhishLens command center](docs/dashboard.png)

![PhishLens threat lab](docs/threat-lab.png)

## What is in the website

- **Command center**: inbox list with risk filters and search, four summary cards, and a detail panel with a risk ring, verdict, signals, full message text, and link flags.
- **Gmail connection**: Google OAuth 2.0 with the read-only Gmail scope, automatic sync of new inbox messages while the dashboard is open, and one-click disconnect.
- **Demo inbox**: 16 safe sample messages (6 high risk, 3 need review, 7 safe) so every feature is usable without sharing a real inbox.
- **Threat lab**: the self-attacking experiment with an SVG chart, round-by-round table, and a **Run a live drill** button that reruns all five rounds.
- **How it works**: the processing pipeline, Gmail setup guide, privacy notes, and honest limits.
- **Responsive layout**: desktop two-panel inbox, tablet drawer for the risk report, and a compact mobile layout.

## Quick start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Open `http://localhost:8000`. The demo inbox loads immediately and all filters, risk reports, and the threat lab work without Gmail credentials.

For the chat preview in this workspace, the server runs on port 3000:

```bash
.venv/bin/python -m uvicorn app.main:app --host 0.0.0.0 --port 3000
```

## Connect a real Gmail inbox

PhishLens uses Google's official OAuth 2.0 flow and the read-only Gmail API. No managed email service or extra Python library is needed.

1. In **Google Cloud Console**, create a project and enable the **Gmail API**.
2. Open **Google Auth Platform → Clients** (or **APIs & Services → Credentials**) and create an **OAuth client ID** for a **Web application**. If Google asks for an audience, choose **External** and add your own Google account as a test user.
3. Add this authorized redirect URI for local use:

   ```text
   http://localhost:8000/auth/google/callback
   ```

4. Copy `.env.example` to `.env` and fill in the two values:

   ```bash
   GOOGLE_CLIENT_ID=...
   GOOGLE_CLIENT_SECRET=...
   ```

5. Restart the server and click **Connect Gmail** in the dashboard.

For a hosted copy, set `APP_BASE_URL` to your public origin (for example `https://phishlens.example.com`) and add `https://phishlens.example.com/auth/google/callback` to the Google client. The setup page in the website shows the exact redirect URI for the current origin.

### How sync works

- The dashboard requests only `https://www.googleapis.com/auth/gmail.readonly`. It cannot send, delete, label, or modify mail.
- While the dashboard is open and Gmail is connected, it checks for new inbox messages every 25 seconds. It also checks when the tab becomes visible again and when **Sync now** is clicked.
- Each check reads the newest inbox messages (`GMAIL_SYNC_LIMIT`, default 50, maximum 100). Messages already stored are skipped, so each new message is scored once.
- The model score, signals, links, and message body are stored in a local SQLite database under `site_data/`.
- **Disconnect** deletes the stored Google tokens and saved Gmail messages, then restores the demo inbox.

`.env`, `site_data/`, and `.venv/` are ignored by Git. For production use, encrypt tokens at rest, add CSRF protection to state-changing routes, and run behind HTTPS.

## The self-attacking detector

The training loop is the research-style part of the project.

- **Detector** (`phish_loop/detector.py`): sparse character n-gram logistic regression trained with SGD. It reads raw lower-cased text, including character 2–5-grams and token features.
- **Attacker** (`phish_loop/attacker.py`): rewrites a phishing sample with leetspeak, lookalike letters, zero-width characters, separators, mixed case, and masked URLs. It queries the detector and keeps the lowest-scoring rewrite within a budget of 24 queries.
- **Closed loop** (`phish_loop/loop.py`): split the corpus once into train, attack-development, and test parts. Each round attacks the 20 development phishing samples with three restarts, adds new misses to the training pool, retrains from scratch, and scores the locked test set.

The bundled split uses 40 phishing + 40 legitimate training emails, 20 attack-development phishing emails, and 20 phishing + 20 legitimate locked test emails. Test samples never train the model or guide rewrites.

Default result (`python3 -m phish_loop run --json report.json`):

| Metric | Round 0 | Round 5 |
| --- | ---: | ---: |
| Clean test accuracy | 97.5% | 100.0% |
| Phishing recall | 95.0% | 100.0% |
| Benign false-positive rate | 0.0% | 0.0% |
| Held-out evasion, mean over restarts | 43.3% | 6.7% |
| Held-out evasion, any restart | 55.0% | 10.0% |

The loop added 25 unique missed attacks to training. These numbers come from a small hand-written corpus, so they show the loop working rather than a general benchmark claim.

The web analyzer uses the same detector trained on all 160 bundled lines. It temperature-scales the raw probability for display so scores are readable (for example 98% instead of 99.999%), while keeping the 0.5 flag boundary.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The 14 unit tests cover the detector, attacker, data split, closure guard, and closed-loop report.

## Project structure

```text
app/
  main.py         FastAPI routes, Gmail sync, OAuth, lab endpoints
  analyzer.py     detector loader, calibrated verdicts, signals, link checks
  gmail.py        OAuth and Gmail REST client using the standard library
  database.py     SQLite storage for emails and the connected account
  demo_data.py    16 synthetic demo emails
  config.py       .env loading and runtime settings
web/
  index.html      dashboard, threat lab, and setup views
  styles.css      responsive editorial design system
  app.js          state, API calls, filters, chart, dialogs, toasts
phish_loop/       detector, attacker, closed-loop runner, CLI, bundled corpus
tests/            unit tests
docs/             screenshots for the README and portfolio
report.json       latest self-attack lab report
```

## API overview

| Route | Purpose |
| --- | --- |
| `GET /api/status` | Connection mode, Gmail setup state, account, poll interval |
| `GET /api/emails` | Inbox summaries for the active source |
| `GET /api/emails/{id}` | Full message, verdict, signals, and links |
| `POST /api/sync` | Check Gmail for new inbox messages (or confirm demo is current) |
| `POST /api/disconnect` | Delete Gmail tokens and saved Gmail mail |
| `GET /api/lab` | Latest closed-loop report |
| `POST /api/lab/run` | Run five fresh attack/retrain rounds and save the report |
| `GET /auth/google` | Start the read-only Gmail OAuth flow |
| `GET /auth/google/callback` | Complete OAuth and scan the newest inbox messages |

## Good to know

- The detector is a bag-of-n-grams model trained on a small hand-written corpus. It catches learned patterns, not every phishing trick. A "looks safe" verdict is a second opinion, not a guarantee.
- The Gmail connection was implemented against Google's documented OAuth and Gmail REST endpoints. A live inbox connection needs your own Google client ID and secret; the demo inbox and OAuth guards work without them.
- The original command-line experiment is still available with `python3 -m phish_loop run`.

## Resume bullets

You can adapt these for a resume or portfolio entry:

- Built **PhishLens**, a full-stack phishing email triage dashboard with FastAPI, SQLite, and a responsive vanilla JavaScript front end, including a demo inbox that works without external credentials.
- Integrated **Gmail read-only OAuth 2.0** and automatic inbox polling; each new message is scored, stored once, and shown with a risk score, plain-English signals, and per-link warning flags.
- Implemented a **self-attacking training loop** where an evasion module rewrites phishing emails and the detector retrains on its misses; held-out mean evasion fell from 43.3% to 6.7% over five rounds on a locked test set, with 100% clean test accuracy in the final round.
- Added an interactive **Threat Lab** with an SVG evasion chart, a round-by-round report table, and a button that reruns the full five-round attack and retraining experiment from the browser.
