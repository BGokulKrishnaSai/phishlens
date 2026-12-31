"""Isolated retry check for ClosedLoopWorkflow. Uses stand-ins only."""

from __future__ import annotations

import asyncio
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from typing import Any

try:
    import temporalio  # noqa: F401
except ImportError:
    PROJECT_ROOT = Path(__file__).resolve().parent.parent
    VENV_DIR = PROJECT_ROOT / ".venv"
    VENV_PYTHON = VENV_DIR / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if Path(sys.prefix).resolve() != VENV_DIR.resolve() and VENV_PYTHON.exists():
        if os.name == "nt":
            import subprocess

            raise SystemExit(
                subprocess.call([str(VENV_PYTHON), "-B", __file__, *sys.argv[1:]])
            )
        os.execv(str(VENV_PYTHON), [str(VENV_PYTHON), "-B", __file__, *sys.argv[1:]])
    raise

from temporalio import activity
from temporalio.client import Client
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker

import workflows

ATTEMPTS: dict[str, int] = {}

STAND_IN_TRAIN = [
    {"text": "urgent: verify your account at http://evil.example/login", "label": 1},
    {"text": "hi team, the project meeting moved to thursday morning", "label": 0},
]
STAND_IN_TEST = [
    {"text": "urgent: verify your account at http://evil.example/login", "label": 1},
    {"text": "hi team, the project meeting moved to thursday morning", "label": 0},
]


def _bump(name: str) -> int:
    ATTEMPTS[name] = ATTEMPTS.get(name, 0) + 1
    return ATTEMPTS[name]


@activity.defn(name="load_dataset")
def stand_in_load_dataset(payload: dict[str, Any]) -> dict[str, Any]:
    _bump("load_dataset")
    return {
        "train": [dict(row) for row in STAND_IN_TRAIN],
        "attack_dev_phishing": ["urgent: verify your account now"],
        "dev_benign": ["hi team, the meeting moved"],
        "test": [dict(row) for row in STAND_IN_TEST],
        "seed": int(payload.get("seed", 7)),
        "test_fingerprint": "stand-in-fingerprint",
        "counts": {},
    }


@activity.defn(name="attack_round")
def stand_in_attack_round(payload: dict[str, Any]) -> dict[str, Any]:
    if _bump("attack_round") == 1:
        raise RuntimeError("stand-in transient failure on first attempt")
    return {
        "round": int(payload["round"]),
        "misses": ["urgent: ver1fy your account now"],
        "misses_found": 1,
        "misses_added": 1,
    }


@activity.defn(name="retrain_detector")
def stand_in_retrain_detector(payload: dict[str, Any]) -> dict[str, Any]:
    _bump("retrain_detector")
    return {"training_examples": len(payload["train"])}


@activity.defn(name="evaluate_round")
def stand_in_evaluate_round(payload: dict[str, Any]) -> dict[str, Any]:
    _bump("evaluate_round")
    return {
        "round": int(payload["round"]),
        "misses_found": int(payload["misses_found"]),
        "misses_added": int(payload["misses_added"]),
        "training_examples": len(payload["split"]["train"]),
        "clean_test_accuracy": 0.95,
        "phishing_recall": 0.95,
        "benign_false_positive_rate": 0.0,
        "attacked_evasion_rate": 0.1,
        "evaded_by_any_restart": 0.1,
    }


async def main() -> None:
    params = {"seed": 7, "rounds": 1, "budget": 24, "restarts": 3}
    async with await WorkflowEnvironment.start_local(
        dev_server_download_version="v1.10.1",
        dev_server_startup_timeout=timedelta(minutes=1),
    ) as env:
        client: Client = env.client
        with ThreadPoolExecutor() as executor:
            worker = Worker(
                client,
                task_queue=workflows.TASK_QUEUE,
                workflows=[workflows.ClosedLoopWorkflow],
                activities=[
                    stand_in_load_dataset,
                    stand_in_attack_round,
                    stand_in_retrain_detector,
                    stand_in_evaluate_round,
                ],
                activity_executor=executor,
            )
            async with worker:
                result = await client.execute_workflow(
                    workflows.ClosedLoopWorkflow.run,
                    params,
                    id="check-closed-loop-retry",
                    task_queue=workflows.TASK_QUEUE,
                )

    history = result["history"]
    assert len(history) == 2, f"expected 2 history rows, got {len(history)}"
    assert result["test_fingerprint"] == "stand-in-fingerprint"
    assert ATTEMPTS.get("load_dataset") == 1, ATTEMPTS
    assert ATTEMPTS.get("attack_round") == 2, ATTEMPTS
    assert ATTEMPTS.get("retrain_detector") == 1, ATTEMPTS
    assert ATTEMPTS.get("evaluate_round") == 2, ATTEMPTS
    assert history[-1]["training_examples"] == len(STAND_IN_TRAIN) + 1

    print("Completion status: completed (workflow returned a report)")
    print(f"attack_round attempts: {ATTEMPTS['attack_round']}")
    print("check.py passed: first attack_round call failed, the retry succeeded")


if __name__ == "__main__":
    asyncio.run(main())
