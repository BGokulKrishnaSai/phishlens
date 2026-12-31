"""Local Temporal development server with the Web UI. Development only."""

from __future__ import annotations

import asyncio
import os
import signal
import sys
from datetime import timedelta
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

from temporalio.testing import WorkflowEnvironment


async def main() -> None:
    env = await WorkflowEnvironment.start_local(
        port=7233,
        ui=True,
        ui_port=8233,
        dev_server_download_version="v1.10.1",
        dev_server_startup_timeout=timedelta(minutes=1),
    )
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    print("Temporal dev server is running.", flush=True)
    print("Web UI: http://localhost:8233", flush=True)
    try:
        await stop.wait()
    finally:
        await env.shutdown()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
