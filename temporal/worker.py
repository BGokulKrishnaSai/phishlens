"""Temporal worker for the closed-loop adversarial retraining workflow."""

from __future__ import annotations

import asyncio
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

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

from temporalio.client import Client
from temporalio.envconfig import ClientConfig
from temporalio.worker import Worker

import activities
import workflows


async def main() -> None:
    config = ClientConfig.load_client_connect_config()
    config.setdefault("target_host", "localhost:7233")
    client = await Client.connect(**config)

    with ThreadPoolExecutor() as executor:
        worker = Worker(
            client,
            task_queue=workflows.TASK_QUEUE,
            workflows=[workflows.ClosedLoopWorkflow],
            activities=[
                activities.load_dataset,
                activities.attack_round,
                activities.retrain_detector,
                activities.evaluate_round,
            ],
            activity_executor=executor,
        )
        print(f"Worker listening on task queue {workflows.TASK_QUEUE}", flush=True)
        await worker.run()


if __name__ == "__main__":
    asyncio.run(main())
