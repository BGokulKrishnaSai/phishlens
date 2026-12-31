"""Load the bundled corpus and make a fixed, stratified closed split."""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"


@dataclass(frozen=True)
class Example:
    text: str
    label: int  # 1 = phishing, 0 = legitimate


@dataclass(frozen=True)
class DataSplit:
    train: tuple[Example, ...]
    attack_dev_phishing: tuple[str, ...]
    dev_benign: tuple[str, ...]
    test: tuple[Example, ...]
    seed: int
    test_fingerprint: str

    def counts(self) -> dict[str, dict[str, int]]:
        return {
            "train": {
                "total": len(self.train),
                "phishing": sum(ex.label == 1 for ex in self.train),
                "benign": sum(ex.label == 0 for ex in self.train),
            },
            "attack_dev": {
                "phishing": len(self.attack_dev_phishing),
                "benign": len(self.dev_benign),
            },
            "test": {
                "total": len(self.test),
                "phishing": sum(ex.label == 1 for ex in self.test),
                "benign": sum(ex.label == 0 for ex in self.test),
            },
        }


def fingerprint(examples: tuple[Example, ...] | list[Example]) -> str:
    """Return a stable SHA-256 fingerprint for a labeled set."""

    payload = "\n".join(f"{ex.label}\t{ex.text}" for ex in examples)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _read_lines(path: Path) -> list[str]:
    if not path.is_file():
        raise FileNotFoundError(f"missing data file: {path}")
    lines = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            lines.append(line)
    return lines


def load_examples(data_dir: str | Path = DATA_DIR) -> tuple[list[str], list[str]]:
    directory = Path(data_dir)
    phishing = _read_lines(directory / "phishing.txt")
    benign = _read_lines(directory / "legitimate.txt")
    for name, rows in (("phishing", phishing), ("legitimate", benign)):
        if len(set(rows)) != len(rows):
            raise ValueError(f"duplicate lines in {name} corpus")
    if not phishing or not benign:
        raise ValueError("both corpora must contain at least one line")
    return phishing, benign


def split_data(
    phishing: list[str],
    benign: list[str],
    *,
    seed: int = 13,
    train_fraction: float = 0.5,
    attack_dev_fraction: float = 0.25,
    test_fraction: float = 0.25,
) -> DataSplit:
    """Split each class into disjoint train, attack-development and test parts.

    The test part is returned once and must be used only for evaluation.
    The attacker develops rewrites on attack-development phishing samples.
    """

    fractions = train_fraction + attack_dev_fraction + test_fraction
    if abs(fractions - 1.0) > 1e-9:
        raise ValueError("split fractions must add up to 1")

    rng = random.Random(seed)

    def split_class(rows: list[str], name: str) -> tuple[list[str], list[str], list[str]]:
        items = list(rows)
        rng.shuffle(items)
        total = len(items)
        train_end = round(total * train_fraction)
        dev_end = train_end + round(total * attack_dev_fraction)
        parts = (items[:train_end], items[train_end:dev_end], items[dev_end:])
        if any(not part for part in parts):
            raise ValueError(
                f"not enough {name} samples for three non-empty splits "
                f"(got {total}); add more lines or change the fractions"
            )
        return parts

    p_train, p_dev, p_test = split_class(phishing, "phishing")
    b_train, b_dev, b_test = split_class(benign, "legitimate")

    train = [Example(text, 1) for text in p_train] + [
        Example(text, 0) for text in b_train
    ]
    test = [Example(text, 1) for text in p_test] + [
        Example(text, 0) for text in b_test
    ]
    rng.shuffle(train)
    rng.shuffle(test)

    train_texts = {ex.text for ex in train}
    test_texts = {ex.text for ex in test}
    if train_texts & test_texts:
        raise ValueError("train and test sets overlap; remove duplicate samples")

    return DataSplit(
        train=tuple(train),
        attack_dev_phishing=tuple(p_dev),
        dev_benign=tuple(b_dev),
        test=tuple(test),
        seed=seed,
        test_fingerprint=fingerprint(test),
    )


def load_split(
    data_dir: str | Path = DATA_DIR,
    *,
    seed: int = 13,
    train_fraction: float = 0.5,
    attack_dev_fraction: float = 0.25,
    test_fraction: float = 0.25,
) -> DataSplit:
    phishing, benign = load_examples(data_dir)
    return split_data(
        phishing,
        benign,
        seed=seed,
        train_fraction=train_fraction,
        attack_dev_fraction=attack_dev_fraction,
        test_fraction=test_fraction,
    )
