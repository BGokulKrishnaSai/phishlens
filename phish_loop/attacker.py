"""Query-based evasion attacker for phishing text.

The attacker rewrites words and URLs, asks the detector for a score, and keeps
the lowest-scoring candidate. It does not train the detector.
"""

from __future__ import annotations

import hashlib
import random
import re
from dataclasses import dataclass
from typing import Protocol

_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9]{2,}")
_URL_RE = re.compile(r"(?:https?://|www\.)[^\s]+", re.IGNORECASE)

_LEET = {
    "a": "4",
    "e": "3",
    "g": "9",
    "i": "1",
    "l": "1",
    "o": "0",
    "s": "5",
    "t": "7",
}
_HOMOGLYPHS = {
    "a": "\u0430",  # Cyrillic a
    "c": "\u0441",  # Cyrillic es
    "e": "\u0435",  # Cyrillic ie
    "i": "\u0456",  # Cyrillic i
    "o": "\u043e",  # Cyrillic o
    "p": "\u0440",  # Cyrillic er
    "s": "\u0455",  # Cyrillic dze
    "x": "\u0445",  # Cyrillic ha
    "y": "\u0443",  # Cyrillic u
}
_ZERO_WIDTH = ("\u200b", "\u200c", "\u2060", "\ufeff")
_SEPARATORS = (".", "-", "_", "*", " ", "/")


class Scorer(Protocol):
    threshold: float

    def score(self, text: str) -> float: ...


@dataclass(frozen=True)
class AttackResult:
    original: str
    text: str
    original_score: float
    score: float
    queries: int
    steps: int
    success: bool


class EvasionAttacker:
    """Rewrite a phishing sample until the detector marks it benign."""

    def __init__(
        self,
        *,
        max_queries: int = 24,
        seed: int = 0,
        target: float | None = None,
        candidates_per_step: int = 3,
    ) -> None:
        if max_queries < 2:
            raise ValueError("max_queries must be at least 2")
        if candidates_per_step < 1:
            raise ValueError("candidates_per_step must be at least 1")
        self.max_queries = int(max_queries)
        self.seed = int(seed)
        self.target = None if target is None else float(target)
        self.candidates_per_step = int(candidates_per_step)

    def attack(self, detector: Scorer, text: str, *, salt: int = 0) -> AttackResult:
        """Search for a low-scoring rewrite within the query budget.

        The search is a small hill climb. Each step mutates the current text
        in several ways and moves to the best candidate. Random choices are
        derived from seed, salt and text, so a call can be reproduced exactly.
        """

        target = detector.threshold if self.target is None else self.target
        rng = self._rng_for(text, salt)

        original_score = float(detector.score(text))
        best_text = text
        best_score = original_score
        queries = 1
        steps = 0

        if best_score < target:
            return AttackResult(
                original=text,
                text=best_text,
                original_score=original_score,
                score=best_score,
                queries=queries,
                steps=steps,
                success=True,
            )

        current_text = text
        while queries < self.max_queries:
            count = min(self.candidates_per_step, self.max_queries - queries)
            best_candidate: tuple[float, str] | None = None

            for _ in range(count):
                candidate = self._mutate(current_text, rng)
                candidate_score = float(detector.score(candidate))
                queries += 1

                if best_candidate is None or candidate_score < best_candidate[0]:
                    best_candidate = (candidate_score, candidate)
                if candidate_score < best_score:
                    best_score = candidate_score
                    best_text = candidate

            if best_candidate is None:
                break

            # Accept the best step even if it is slightly worse. Some edits
            # only help after a second edit is added.
            current_text = best_candidate[1]
            steps += 1
            if best_score < target:
                break

        return AttackResult(
            original=text,
            text=best_text,
            original_score=original_score,
            score=best_score,
            queries=queries,
            steps=steps,
            success=best_score < target,
        )

    def _rng_for(self, text: str, salt: int) -> random.Random:
        material = f"{self.seed}\x00{salt}\x00{text}".encode("utf-8")
        digest = hashlib.sha256(material).digest()
        return random.Random(int.from_bytes(digest[:8], "big"))

    def _mutate(self, text: str, rng: random.Random) -> str:
        for _ in range(8):
            operation = rng.choice(
                ("leet", "zero_width", "separator", "case", "homoglyph", "url_mask")
            )

            if operation == "url_mask":
                urls = list(_URL_RE.finditer(text))
                if not urls:
                    continue
                match = rng.choice(urls)
                replacement = self._mask_url(match.group(0), rng)
                if replacement != match.group(0):
                    return text[:match.start()] + replacement + text[match.end():]
                continue

            matches = list(_WORD_RE.finditer(text))
            if not matches:
                continue

            if operation in ("leet", "homoglyph"):
                alphabet = _LEET if operation == "leet" else _HOMOGLYPHS
                matches = [
                    match
                    for match in matches
                    if any(char in alphabet for char in match.group(0).lower())
                ]
                if not matches:
                    continue

            match = rng.choice(matches)
            word = match.group(0)
            replacement = self._rewrite_word(word, operation, rng)
            if replacement != word:
                return text[:match.start()] + replacement + text[match.end():]

        # Every rewrite needs a change. This fallback is rare.
        return text + rng.choice(_ZERO_WIDTH)

    @staticmethod
    def _rewrite_word(word: str, operation: str, rng: random.Random) -> str:
        if operation == "leet":
            positions = [i for i, char in enumerate(word) if char.lower() in _LEET]
            count = rng.randint(1, max(1, (len(positions) + 1) // 2))
            chosen = set(rng.sample(positions, min(count, len(positions))))
            return "".join(
                _LEET[char.lower()] if i in chosen else char
                for i, char in enumerate(word)
            )

        if operation == "homoglyph":
            positions = [
                i for i, char in enumerate(word) if char.lower() in _HOMOGLYPHS
            ]
            count = rng.randint(1, min(2, len(positions)))
            chosen = set(rng.sample(positions, count))
            return "".join(
                _HOMOGLYPHS[char.lower()] if i in chosen else char
                for i, char in enumerate(word)
            )

        if operation == "zero_width":
            count = rng.randint(1, max(1, len(word) // 3))
            positions = sorted(
                rng.sample(range(1, len(word)), min(count, len(word) - 1)),
                reverse=True,
            )
            chars = list(word)
            for position in positions:
                chars.insert(position, rng.choice(_ZERO_WIDTH))
            return "".join(chars)

        if operation == "separator":
            count = rng.randint(1, max(1, len(word) // 3))
            positions = sorted(
                rng.sample(range(1, len(word)), min(count, len(word) - 1)),
                reverse=True,
            )
            chars = list(word)
            for position in positions:
                chars.insert(position, rng.choice(_SEPARATORS))
            return "".join(chars)

        if operation == "case":
            for _ in range(4):
                chars = []
                for char in word:
                    if not char.isalpha():
                        chars.append(char)
                    elif rng.random() < 0.6:
                        chars.append(char.upper() if char.islower() else char.lower())
                    else:
                        chars.append(char)
                rewritten = "".join(chars)
                if rewritten != word:
                    return rewritten
            return word.swapcase()

        return word

    @staticmethod
    def _mask_url(url: str, rng: random.Random) -> str:
        options = []
        lowered = url.lower()
        if lowered.startswith("http://") or lowered.startswith("https://"):
            options.append("scheme")
        if "." in url:
            options.append("dot")
        if "@" in url:
            options.append("at")
        if not options:
            return url

        kind = rng.choice(options)
        if kind == "scheme":
            if lowered.startswith("https://"):
                return "hxxps://" + url[8:]
            return "hxxp://" + url[7:]
        if kind == "at":
            position = url.index("@")
            return url[:position] + " at " + url[position + 1:]
        dots = [i for i, char in enumerate(url) if char == "."]
        position = rng.choice(dots)
        return url[:position] + rng.choice(("[.]", " dot ")) + url[position + 1:]
