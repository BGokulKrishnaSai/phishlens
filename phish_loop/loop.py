"""Closed-loop train -> attack -> keep misses -> retrain evaluation."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from .attacker import EvasionAttacker
from .data import DataSplit, Example
from .detector import TextDetector

# Salts keep development and test attack runs separate and reproducible.
_DEV_SALT_STRIDE = 100
_TEST_SALT_BASE = 10_000


@dataclass(frozen=True)
class RoundReport:
    round: int
    misses_found: int
    misses_added: int
    training_examples: int
    clean_test_accuracy: float
    phishing_recall: float
    benign_false_positive_rate: float
    attacked_evasion_rate: float
    evaded_by_any_restart: float

    def as_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class LoopReport:
    seed: int
    rounds: int
    attack_budget: int
    attack_restarts: int
    threshold: float
    dataset: dict[str, dict[str, int]]
    test_fingerprint: str
    history: tuple[RoundReport, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "seed": self.seed,
            "rounds": self.rounds,
            "attack_budget": self.attack_budget,
            "attack_restarts": self.attack_restarts,
            "threshold": self.threshold,
            "dataset": self.dataset,
            "test_fingerprint": self.test_fingerprint,
            "history": [round_report.as_dict() for round_report in self.history],
        }


def _clean_metrics(detector: TextDetector, test: tuple[Example, ...]) -> dict[str, float]:
    true_positive = false_negative = false_positive = true_negative = 0
    for example in test:
        predicted = detector.predict(example.text)
        if example.label == 1:
            if predicted == 1:
                true_positive += 1
            else:
                false_negative += 1
        elif predicted == 1:
            false_positive += 1
        else:
            true_negative += 1

    total = len(test)
    phishing_total = true_positive + false_negative
    benign_total = false_positive + true_negative
    return {
        "accuracy": (true_positive + true_negative) / total,
        "recall": true_positive / phishing_total if phishing_total else 0.0,
        "false_positive_rate": (
            false_positive / benign_total if benign_total else 0.0
        ),
    }


def _measure(
    round_number: int,
    misses_found: int,
    misses_added: int,
    training_examples: int,
    detector: TextDetector,
    attacker: EvasionAttacker,
    split: DataSplit,
    restarts: int,
) -> RoundReport:
    clean = _clean_metrics(detector, split.test)
    test_phishing = [ex.text for ex in split.test if ex.label == 1]

    per_restart_rates = []
    ever_evaded = [False] * len(test_phishing)
    for restart in range(restarts):
        salt = _TEST_SALT_BASE + restart
        attacks = [
            attacker.attack(detector, text, salt=salt) for text in test_phishing
        ]
        per_restart_rates.append(
            sum(result.success for result in attacks) / len(attacks)
        )
        for index, result in enumerate(attacks):
            ever_evaded[index] = ever_evaded[index] or result.success

    return RoundReport(
        round=round_number,
        misses_found=misses_found,
        misses_added=misses_added,
        training_examples=training_examples,
        clean_test_accuracy=clean["accuracy"],
        phishing_recall=clean["recall"],
        benign_false_positive_rate=clean["false_positive_rate"],
        attacked_evasion_rate=sum(per_restart_rates) / len(per_restart_rates),
        evaded_by_any_restart=sum(ever_evaded) / len(ever_evaded),
    )


def run_closed_loop(
    split: DataSplit,
    *,
    rounds: int = 5,
    budget: int = 24,
    restarts: int = 3,
    seed: int = 7,
    threshold: float = 0.5,
    epochs: int = 70,
) -> LoopReport:
    """Run adversarial retraining against a locked test set.

    Round 0 is the detector trained only on the clean training split.
    In every later round, the attacker rewrites attack-development phishing
    samples with several deterministic restarts. Each rewrite that fools the
    current detector is added to the training data, then a new detector is
    trained from scratch. The test set is only scored, never used for training
    or for choosing rewrites. The same number of attack restarts is used for
    attack development and for the locked test.
    """

    if rounds < 0:
        raise ValueError("rounds cannot be negative")
    if restarts < 1:
        raise ValueError("restarts must be at least 1")

    train = list(split.train)
    seen_texts = {example.text for example in train}
    test_texts = {example.text for example in split.test}
    if seen_texts & test_texts:
        raise ValueError("train and test sets overlap; the test set is not closed")
    attacker = EvasionAttacker(max_queries=budget, seed=seed + 101)

    def train_detector() -> TextDetector:
        model = TextDetector(threshold=threshold)
        model.fit(
            [example.text for example in train],
            [example.label for example in train],
            epochs=epochs,
            seed=seed,
        )
        return model

    detector = train_detector()
    history = [
        _measure(0, 0, 0, len(train), detector, attacker, split, restarts)
    ]

    for round_number in range(1, rounds + 1):
        misses_found = 0
        added = 0
        for restart in range(restarts):
            salt = round_number * _DEV_SALT_STRIDE + restart
            for text in split.attack_dev_phishing:
                result = attacker.attack(detector, text, salt=salt)
                if not result.success:
                    continue
                misses_found += 1
                # Closed test guard: nothing that matches a test sample may
                # enter the training set, even by coincidence.
                if result.text not in seen_texts and result.text not in test_texts:
                    seen_texts.add(result.text)
                    train.append(Example(result.text, 1))
                    added += 1

        detector = train_detector()
        history.append(
            _measure(
                round_number,
                misses_found,
                added,
                len(train),
                detector,
                attacker,
                split,
                restarts,
            )
        )

    return LoopReport(
        seed=seed,
        rounds=rounds,
        attack_budget=budget,
        attack_restarts=restarts,
        threshold=threshold,
        dataset=split.counts(),
        test_fingerprint=split.test_fingerprint,
        history=tuple(history),
    )
