"""Temporal activities for the closed-loop adversarial retraining process.

Each activity imports the project's existing functions inside its body, so the
workflow and its tests do not need the application dependencies at import
time. Payloads are plain dicts; no tokens or secrets are passed or returned.
"""

from __future__ import annotations

from typing import Any

from temporalio import activity


def _fit_detector(
    train_rows: list[dict[str, Any]],
    *,
    threshold: float,
    epochs: int,
    seed: int,
) -> Any:
    from phish_loop.detector import TextDetector

    model = TextDetector(threshold=float(threshold))
    model.fit(
        [str(row["text"]) for row in train_rows],
        [int(row["label"]) for row in train_rows],
        epochs=int(epochs),
        seed=int(seed),
    )
    return model


def _split_payload(payload: dict[str, Any]) -> Any:
    from phish_loop.data import DataSplit, Example

    return DataSplit(
        train=tuple(
            Example(str(row["text"]), int(row["label"])) for row in payload["train"]
        ),
        attack_dev_phishing=tuple(str(text) for text in payload["attack_dev_phishing"]),
        dev_benign=tuple(str(text) for text in payload.get("dev_benign", [])),
        test=tuple(
            Example(str(row["text"]), int(row["label"])) for row in payload["test"]
        ),
        seed=int(payload["seed"]),
        test_fingerprint=str(payload["test_fingerprint"]),
    )


@activity.defn
def load_dataset(payload: dict[str, Any]) -> dict[str, Any]:
    """Load the bundled corpus and build the fixed train/dev/test split."""

    from phish_loop.data import load_split

    seed = int(payload.get("seed", 7))
    data_dir = payload.get("data_dir") or None
    split = load_split(data_dir, seed=seed) if data_dir else load_split(seed=seed)
    return {
        "train": [{"text": ex.text, "label": ex.label} for ex in split.train],
        "attack_dev_phishing": list(split.attack_dev_phishing),
        "dev_benign": list(split.dev_benign),
        "test": [{"text": ex.text, "label": ex.label} for ex in split.test],
        "seed": split.seed,
        "test_fingerprint": split.test_fingerprint,
        "counts": split.counts(),
    }


@activity.defn
def attack_round(payload: dict[str, Any]) -> dict[str, Any]:
    """Rewrite attack-development phishing samples and keep the detector misses."""

    from phish_loop.attacker import EvasionAttacker
    from phish_loop.loop import _DEV_SALT_STRIDE

    seed = int(payload["seed"])
    detector = _fit_detector(
        payload["train"],
        threshold=float(payload["threshold"]),
        epochs=int(payload["epochs"]),
        seed=seed,
    )
    attacker = EvasionAttacker(
        max_queries=int(payload["budget"]), seed=seed + 101
    )
    round_number = int(payload["round"])
    seen = {str(row["text"]) for row in payload["train"]}
    test_texts = {str(text) for text in payload.get("test_texts", [])}

    misses_found = 0
    misses: list[str] = []
    for restart in range(int(payload["restarts"])):
        salt = round_number * _DEV_SALT_STRIDE + restart
        for text in payload["attack_dev_phishing"]:
            result = attacker.attack(detector, str(text), salt=salt)
            if not result.success:
                continue
            misses_found += 1
            if result.text not in seen and result.text not in test_texts:
                seen.add(result.text)
                misses.append(result.text)

    return {
        "round": round_number,
        "misses": misses,
        "misses_found": misses_found,
        "misses_added": len(misses),
    }


@activity.defn
def retrain_detector(payload: dict[str, Any]) -> dict[str, Any]:
    """Train a fresh detector on the training set plus the confirmed misses."""

    _fit_detector(
        payload["train"],
        threshold=float(payload["threshold"]),
        epochs=int(payload["epochs"]),
        seed=int(payload["seed"]),
    )
    return {"training_examples": len(payload["train"])}


@activity.defn
def evaluate_round(payload: dict[str, Any]) -> dict[str, Any]:
    """Score the locked test set and measure attack evasion for one round."""

    from phish_loop.attacker import EvasionAttacker
    from phish_loop.loop import _measure

    seed = int(payload["seed"])
    split = _split_payload(payload["split"])
    detector = _fit_detector(
        [{"text": ex.text, "label": ex.label} for ex in split.train],
        threshold=float(payload["threshold"]),
        epochs=int(payload["epochs"]),
        seed=seed,
    )
    attacker = EvasionAttacker(
        max_queries=int(payload["budget"]), seed=seed + 101
    )
    report = _measure(
        int(payload["round"]),
        int(payload["misses_found"]),
        int(payload["misses_added"]),
        len(split.train),
        detector,
        attacker,
        split,
        int(payload["restarts"]),
    )
    return report.as_dict()
