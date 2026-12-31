"""Temporal workflow for the closed-loop adversarial retraining process.

The workflow stays deterministic: it only passes plain dicts between
activities and never touches the network, files, database or the model.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from temporalio import workflow
from temporalio.common import RetryPolicy

with workflow.unsafe.imports_passed_through():
    import activities

TASK_QUEUE = "phish-loop"

RETRY_POLICY = RetryPolicy(maximum_attempts=5)

# Timeouts sit well above the slowest observed run of each activity on the
# bundled 160-line corpus (a full five-round loop takes about 12 seconds).
LOAD_TIMEOUT = timedelta(seconds=60)
ATTACK_TIMEOUT = timedelta(minutes=2)
RETRAIN_TIMEOUT = timedelta(minutes=2)
EVALUATE_TIMEOUT = timedelta(minutes=2)


@workflow.defn
class ClosedLoopWorkflow:
    @workflow.run
    async def run(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        options = dict(params or {})
        seed = int(options.get("seed", 7))
        rounds = int(options.get("rounds", 2))
        budget = int(options.get("budget", 24))
        restarts = int(options.get("restarts", 3))
        threshold = float(options.get("threshold", 0.5))
        epochs = int(options.get("epochs", 70))
        data_dir = str(options.get("data_dir") or "")

        dataset = await workflow.execute_activity(
            activities.load_dataset,
            {"seed": seed, "data_dir": data_dir},
            start_to_close_timeout=LOAD_TIMEOUT,
            retry_policy=RETRY_POLICY,
        )
        train: list[dict[str, Any]] = list(dataset["train"])
        test_texts = [str(row["text"]) for row in dataset["test"]]

        def split_payload() -> dict[str, Any]:
            return {
                "train": train,
                "attack_dev_phishing": dataset["attack_dev_phishing"],
                "dev_benign": dataset.get("dev_benign", []),
                "test": dataset["test"],
                "seed": dataset["seed"],
                "test_fingerprint": dataset["test_fingerprint"],
            }

        history = [
            await workflow.execute_activity(
                activities.evaluate_round,
                {
                    "round": 0,
                    "misses_found": 0,
                    "misses_added": 0,
                    "split": split_payload(),
                    "seed": seed,
                    "budget": budget,
                    "restarts": restarts,
                    "threshold": threshold,
                    "epochs": epochs,
                },
                start_to_close_timeout=EVALUATE_TIMEOUT,
                retry_policy=RETRY_POLICY,
            )
        ]

        for round_number in range(1, rounds + 1):
            attack = await workflow.execute_activity(
                activities.attack_round,
                {
                    "round": round_number,
                    "train": train,
                    "attack_dev_phishing": dataset["attack_dev_phishing"],
                    "test_texts": test_texts,
                    "seed": seed,
                    "budget": budget,
                    "restarts": restarts,
                    "threshold": threshold,
                    "epochs": epochs,
                },
                start_to_close_timeout=ATTACK_TIMEOUT,
                retry_policy=RETRY_POLICY,
            )
            misses = [str(text) for text in attack.get("misses", [])]
            train.extend({"text": text, "label": 1} for text in misses)

            await workflow.execute_activity(
                activities.retrain_detector,
                {
                    "train": train,
                    "seed": seed,
                    "threshold": threshold,
                    "epochs": epochs,
                },
                start_to_close_timeout=RETRAIN_TIMEOUT,
                retry_policy=RETRY_POLICY,
            )

            row = await workflow.execute_activity(
                activities.evaluate_round,
                {
                    "round": round_number,
                    "misses_found": int(attack.get("misses_found", 0)),
                    "misses_added": len(misses),
                    "split": split_payload(),
                    "seed": seed,
                    "budget": budget,
                    "restarts": restarts,
                    "threshold": threshold,
                    "epochs": epochs,
                },
                start_to_close_timeout=EVALUATE_TIMEOUT,
                retry_policy=RETRY_POLICY,
            )
            history.append(row)

        return {
            "seed": seed,
            "rounds": rounds,
            "attack_budget": budget,
            "attack_restarts": restarts,
            "threshold": threshold,
            "dataset": dataset.get("counts", {}),
            "test_fingerprint": dataset["test_fingerprint"],
            "history": history,
        }
