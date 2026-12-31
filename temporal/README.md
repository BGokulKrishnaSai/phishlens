# Temporal durable workflow for the closed-loop phishing detector

## What Temporal does

When a step fails, Temporal retries it. When the process crashes, the workflow resumes from the last saved step instead of starting over. Temporal calls this durable execution, and it is open source (MIT).

## The process

Process: closed-loop adversarial retraining of the phishing detector
(`run_closed_loop` in `phish_loop/loop.py`).

The workflow `ClosedLoopWorkflow` (`temporal/workflows.py`) does the same work
as `run_closed_loop`, but as separate steps on a Temporal server. The detector
is deterministic for a fixed seed, so each activity gets plain JSON data and
trains the detector from the training rows it receives. Model weights, tokens
and secrets never go into workflow inputs or results.

Numbered activities (`temporal/activities.py`), each with
`RetryPolicy(maximum_attempts=5)`:

1. `load_dataset` — wraps `phish_loop.data.load_split` to load the bundled
   corpus and build the fixed train/attack-development/test split (runs once).
   Retryable failures: a missing or incomplete corpus file, or a temporary
   read error while the file is being written.
2. `attack_round` — wraps `phish_loop.attacker.EvasionAttacker.attack`. It runs
   the rewrite search on the attack-development phishing samples for the round
   and returns the new misses that fooled the current detector (runs once per
   round). Retryable failures: a temporary compute error or interrupted run
   while searching; the fixed seed and salt make the retry repeatable.
3. `retrain_detector` — wraps `phish_loop.detector.TextDetector.fit`. It trains
   a fresh detector on the training rows plus the new misses (runs once per
   round). Retryable failures: a temporary memory or compute error during
   training.
4. `evaluate_round` — wraps `phish_loop.loop._measure`. It scores the locked
   test set and measures attack evasion (runs once for round 0 and once per
   later round). Retryable failures: a temporary compute error while scoring
   the test samples.

## Files

- `temporal/activities.py` — the four activities. Each one imports the
  project's existing function inside its body, so tests need no app
  dependencies.
- `temporal/workflows.py` — `ClosedLoopWorkflow`, the task queue name
  (`phish-loop`) and the retry policy (`maximum_attempts=5`). It only awaits
  activities and passes plain dicts.
- `temporal/worker.py` — connects with `Client.connect` and runs a `Worker`
  for the workflow and the four activities, with a `ThreadPoolExecutor` for the
  synchronous activity code.
- `temporal/starter.py` — connects a client, starts `ClosedLoopWorkflow` and
  prints the report rows. The workflow ID is derived from the parameters, so
  starting the same parameters twice returns the existing run (idempotency).
- `temporal/server.py` — starts the local development server on port 7233 with
  the Web UI on port 8233. Development only: history lives in memory and is
  lost on stop. Ctrl+C or SIGTERM shuts it down cleanly.
- `temporal/check.py` — isolated retry test. It runs the real workflow with
  stand-in activities under the real names; one stand-in raises on its first
  call, then returns. No real service calls, no account.

## Environment

Python 3.11 or newer. Use the project `.venv` and install the packages listed
in `requirements.txt` (it now includes `temporalio==1.37.0` for Python 3.11+).
The setup steps are in the root `README.md`.

## Commands

Isolated check (uses stand-ins only; safe to run):

```bash
python3 -B temporal/check.py
```

Local server, worker and starter in three terminals (with app dependencies
installed):

Terminal 1:

```bash
python3 temporal/server.py
```

Web UI: http://localhost:8233

Terminal 2:

```bash
python3 temporal/worker.py
```

Terminal 3:

```bash
python3 temporal/starter.py
```

On Windows replace `python3` with `.venv\Scripts\python.exe`.

## Effects and idempotency

The starter runs the real closed loop: it trains the detector, attacks it with
the rewrite search and scores the locked test set. It writes no database rows
and calls no network service, but it does use real CPU time and real project
code. Do not start it together with real application traffic unless you want a
real run.

The starter's workflow ID (`closed-loop-seed7-rounds2-budget24-restarts3`) is
the idempotency key: starting the same parameters again returns the existing
workflow run. Activity inputs and results contain only corpus text, row
counts, metrics and the test fingerprint. No tokens, API keys or secrets are
passed or stored.

## Status of the app

The application code is unchanged. `app/main.py` still calls
`phish_loop.run_closed_loop` directly from `_run_lab`. The Temporal workflow is
not wired into the app yet; wiring it in is a separate change.

Learn more with the Temporal Python tutorials:
https://learn.temporal.io/getting_started/python/

Optional: `npx skills add temporalio/skill-temporal-developer`
