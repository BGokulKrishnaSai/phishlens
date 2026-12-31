import unittest

from phish_loop.attacker import EvasionAttacker


class KeywordDetector:
    """Toy detector: flags text until the sensitive words are broken up."""

    threshold = 0.5

    def score(self, text: str) -> float:
        lowered = text.lower()
        if "verify" in lowered or "account" in lowered:
            return 0.95
        return 0.1


class FixedDetector:
    threshold = 0.5

    def __init__(self, value: float = 0.9) -> None:
        self.value = value

    def score(self, text: str) -> float:
        return self.value


class EvasionAttackerTests(unittest.TestCase):
    def test_rewrites_text_until_detector_is_fooled(self):
        attacker = EvasionAttacker(max_queries=36, seed=3)
        result = attacker.attack(KeywordDetector(), "Please verify your account today.")

        self.assertTrue(result.success)
        self.assertNotEqual(result.text, result.original)
        self.assertLess(result.score, 0.5)
        self.assertLessEqual(result.queries, 36)
        self.assertGreater(result.steps, 0)

    def test_same_request_is_reproducible(self):
        attacker = EvasionAttacker(max_queries=24, seed=11)
        detector = KeywordDetector()
        first = attacker.attack(detector, "Verify your account now.", salt=5)
        second = attacker.attack(detector, "Verify your account now.", salt=5)

        self.assertEqual(first, second)

    def test_budget_is_respected_when_no_evasion_exists(self):
        attacker = EvasionAttacker(max_queries=10, seed=1, candidates_per_step=3)
        result = attacker.attack(FixedDetector(0.9), "This text cannot evade.")

        self.assertFalse(result.success)
        self.assertEqual(result.text, result.original)
        self.assertEqual(result.queries, 10)
        self.assertEqual(result.steps, 3)

    def test_already_benign_text_uses_one_query(self):
        attacker = EvasionAttacker(max_queries=10, seed=1)
        result = attacker.attack(FixedDetector(0.1), "Plain text")

        self.assertTrue(result.success)
        self.assertEqual(result.queries, 1)
        self.assertEqual(result.steps, 0)
        self.assertEqual(result.text, result.original)

    def test_invalid_settings_are_rejected(self):
        with self.assertRaises(ValueError):
            EvasionAttacker(max_queries=1)
        with self.assertRaises(ValueError):
            EvasionAttacker(candidates_per_step=0)


if __name__ == "__main__":
    unittest.main()
