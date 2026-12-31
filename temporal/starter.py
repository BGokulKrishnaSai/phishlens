"""Start one closed-loop adversarial retraining workflow on the local server."""

from __future__ import annotations

import asyncio
import os
import sys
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

from temporalio.client import Client
from temporalio.envconfig import ClientConfig

import workflows


async def main() -> None:
    config = ClientConfig.load_client_connect_config()
    config.setdefault("target_host", "localhost:7233")
    client = await Client.connect(**config)

    params: dict[str, Any] = {
        "seed": 7,
        "rounds": 2,
        "budget": 24,
        "restarts": 3,
    }
    # The workflow ID is the idempotency key: starting the same parameters
    # again returns the existing run instead of doing the work twice.
    workflow_id = (
        f"closed-loop-seed{params['seed']}-rounds{params['rounds']}"
        f"-budget{params['budget']}-restarts{params['restarts']}"
    )
    handle = await client.start_workflow(
        workflows.ClosedLoopWorkflow.run,
        params,
        id=workflow_id,
        task_queue=workflows.TASK_QUEUE,
    )
    print(f"Started workflow {handle.id}", flush=True)

    result = await handle.result()
    print(
        f"Completed with test fingerprint {result['test_fingerprint']}",
        flush=True,
    )
    for row in result["history"]:
        print(
            f"round {row['round']}: train={row['training_examples']} "
            f"misses_added={row['misses_added']} "
            f"clean_acc={row['clean_test_accuracy']:.1%} "
            f"evasion={row['attacked_evasion_rate']:.1%}",
            flush=True,
        )


if __name__ == "__main__":
    asyncio.run(main())
