"""Sparse character n-gram logistic regression detector.

Only the Python standard library is used. Features are hashed into a fixed
vector, so the model never needs a vocabulary file.
"""

from __future__ import annotations

import math
import random
import re
import zlib
from collections.abc import Sequence

_SPACE_RE = re.compile(r"[ \t\r\n]+")
_TOKEN_RE = re.compile(r"[a-z0-9@][a-z0-9@._%+\-]*")


def _sigmoid(value: float) -> float:
    if value >= 0.0:
        return 1.0 / (1.0 + math.exp(-value))
    exp_value = math.exp(value)
    return exp_value / (1.0 + exp_value)


class TextDetector:
    """A binary phishing text classifier.

    Score 1 means phishing. The model reads raw lower-cased text, including
    character n-grams, so obfuscation such as leetspeak or inserted symbols
    changes its input features.
    """

    def __init__(
        self,
        *,
        threshold: float = 0.5,
        dimensions: int = 1 << 18,
        ngrams: Sequence[int] = (2, 3, 4, 5),
    ) -> None:
        if dimensions < 2 or dimensions & (dimensions - 1):
            raise ValueError("dimensions must be a power of two")
        if not 0.0 < threshold < 1.0:
            raise ValueError("threshold must be between 0 and 1")
        self.threshold = float(threshold)
        self.dimensions = int(dimensions)
        self._mask = self.dimensions - 1
        self.ngrams = tuple(int(n) for n in ngrams)
        self.weights = [0.0] * self.dimensions
        self.bias = 0.0
        self.epochs = 0
        self.training_examples = 0

    def _vector(self, text: str) -> list[tuple[int, float]]:
        compact = _SPACE_RE.sub(" ", text.lower()).strip()
        padded = f" {compact} "
        features: set[str] = set()

        for n in self.ngrams:
            for start in range(len(padded) - n + 1):
                features.add(f"c{n}:{padded[start:start + n]}")
        for token in _TOKEN_RE.findall(compact):
            features.add("w:" + token)

        encoded = []
        for feature in sorted(features):
            raw = feature.encode("utf-8")
            index_hash = zlib.crc32(raw)
            sign_hash = zlib.crc32(raw, 0x9E3779B9)
            index = index_hash & self._mask
            sign = 1.0 if (sign_hash >> 31) & 1 else -1.0
            encoded.append((index, sign))
        return encoded

    def fit(
        self,
        texts: Sequence[str],
        labels: Sequence[int],
        *,
        epochs: int = 70,
        learning_rate: float = 0.18,
        l2: float = 0.0008,
        seed: int = 0,
    ) -> "TextDetector":
        """Train from scratch with sparse stochastic gradient descent."""

        if len(texts) != len(labels):
            raise ValueError("texts and labels must have the same length")
        if not texts:
            raise ValueError("cannot fit on an empty dataset")
        binary_labels = [1 if int(label) == 1 else 0 for label in labels]
        if len(set(binary_labels)) != 2:
            raise ValueError("training data must contain both classes")

        positive_count = sum(binary_labels)
        negative_count = len(binary_labels) - positive_count
        # Balance the classes even if the caller supplies an uneven dataset.
        class_weights = {
            1: len(binary_labels) / (2.0 * positive_count),
            0: len(binary_labels) / (2.0 * negative_count),
        }

        examples = [
            (self._vector(text), float(label), class_weights[label])
            for text, label in zip(texts, binary_labels)
        ]

        self.weights = [0.0] * self.dimensions
        self.bias = 0.0
        rng = random.Random(seed)
        order = list(range(len(examples)))

        for epoch in range(epochs):
            rng.shuffle(order)
            step = learning_rate / math.sqrt(1.0 + 0.08 * epoch)
            for index in order:
                vector, label, class_weight = examples[index]
                logit = self.bias
                for feature_index, sign in vector:
                    logit += self.weights[feature_index] * sign
                error = (_sigmoid(logit) - label) * class_weight
                self.bias -= step * error
                for feature_index, sign in vector:
                    weight = self.weights[feature_index]
                    weight -= step * (error * sign + l2 * weight)
                    self.weights[feature_index] = weight

        self.epochs = epochs
        self.training_examples = len(examples)
        return self

    def score(self, text: str) -> float:
        """Return P(phishing) for one sample."""

        logit = self.bias
        for feature_index, sign in self._vector(text):
            logit += self.weights[feature_index] * sign
        return _sigmoid(logit)

    def predict(self, text: str) -> int:
        """Return 1 for phishing and 0 for legitimate text."""

        return 1 if self.score(text) >= self.threshold else 0
