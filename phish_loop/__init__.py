"""Closed-loop adversarial training for a small phishing text detector."""

from .attacker import AttackResult, EvasionAttacker
from .data import DataSplit, Example, load_split, split_data
from .detector import TextDetector
from .loop import LoopReport, RoundReport, run_closed_loop

__all__ = [
    "AttackResult",
    "DataSplit",
    "EvasionAttacker",
    "Example",
    "LoopReport",
    "RoundReport",
    "TextDetector",
    "load_split",
    "run_closed_loop",
    "split_data",
]
