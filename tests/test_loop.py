import tempfile
import unittest
from pathlib import Path

from phish_loop.data import load_split, split_data
from phish_loop.loop import run_closed_loop

PHISHING = [
    f"URGENT: verify account number {i} at http://evil-{i}.example/login now"
    for i in range(12)
]
BENIGN = [
    f"Hi team, the project meeting for group {i} moved to Thursday morning."
    for i in range(12)
]


class DataSplitTests(unittest.TestCase):
    def test_split_is_disjoint_stratified_and_reproducible(self):
        first = split_data(PHISHING, BENIGN, seed=5)
        second = split_data(PHISHING, BENIGN, seed=5)

        self.assertEqual(first, second)
        self.assertEqual(first.test_fingerprint, second.test_fingerprint)
        self.assertEqual(first.counts()["train"], {"total": 12, "phishing": 6, "benign": 6})
        self.assertEqual(first.counts()["test"], {"total": 6, "phishing": 3, "benign": 3})
        self.assertEqual(len(first.attack_dev_phishing), 3)
        self.assertEqual(len(first.dev_benign), 3)

        train_texts = {example.text for example in first.train}
        test_texts = {example.text for example in first.test}
        dev_texts = set(first.attack_dev_phishing) | set(first.dev_benign)
        self.assertFalse(train_texts & test_texts)
        self.assertFalse(train_texts & dev_texts)
        self.assertFalse(test_texts & dev_texts)

    def test_different_seed_changes_test_partition(self):
        first = split_data(PHISHING, BENIGN, seed=5)
        second = split_data(PHISHING, BENIGN, seed=6)
        self.assertNotEqual(
            {example.text for example in first.test},
            {example.text for example in second.test},
        )

    def test_too_few_samples_is_rejected(self):
        with self.assertRaises(ValueError):
            split_data(PHISHING[:2], BENIGN, seed=5)
        with self.assertRaises(ValueError):
            split_data(PHISHING, BENIGN, seed=5, train_fraction=0.8)


class ClosedLoopTests(unittest.TestCase):
    def _split(self):
        return split_data(PHISHING, BENIGN, seed=5)

    def test_loop_reports_monotonic_training_size_and_locked_test(self):
        split = self._split()
        report = run_closed_loop(
            split, rounds=2, budget=8, restarts=2, seed=5, epochs=30
        )

        self.assertEqual(len(report.history), 3)
        self.assertEqual([row.round for row in report.history], [0, 1, 2])
        self.assertEqual(report.test_fingerprint, split.test_fingerprint)
        self.assertEqual(report.attack_restarts, 2)
        self.assertEqual(report.dataset, split.counts())

        baseline = report.history[0]
        self.assertEqual(baseline.training_examples, len(split.train))
        self.assertEqual(baseline.misses_added, 0)
        for previous, current in zip(report.history, report.history[1:]):
            self.assertEqual(
                current.training_examples,
                previous.training_examples + current.misses_added,
            )
            self.assertGreaterEqual(current.misses_added, 0)
            self.assertLessEqual(current.misses_found, 3 * 2)

        for row in report.history:
            for value in (
                row.clean_test_accuracy,
                row.phishing_recall,
                row.benign_false_positive_rate,
                row.attacked_evasion_rate,
                row.evaded_by_any_restart,
            ):
                self.assertGreaterEqual(value, 0.0)
                self.assertLessEqual(value, 1.0)
            self.assertGreaterEqual(
                row.evaded_by_any_restart, row.attacked_evasion_rate
            )

    def test_loop_rejects_overlapping_test_set(self):
        split = self._split()
        leaked = type(split)(
            train=split.train + (split.test[0],),
            attack_dev_phishing=split.attack_dev_phishing,
            dev_benign=split.dev_benign,
            test=split.test,
            seed=split.seed,
            test_fingerprint=split.test_fingerprint,
        )
        with self.assertRaises(ValueError):
            run_closed_loop(leaked, rounds=0, restarts=1)

    def test_load_split_from_custom_corpus(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "phishing.txt").write_text("\n".join(PHISHING) + "\n", encoding="utf-8")
            (root / "legitimate.txt").write_text("\n".join(BENIGN) + "\n", encoding="utf-8")
            split = load_split(root, seed=5)
        self.assertEqual(split.counts()["train"]["total"], 12)


if __name__ == "__main__":
    unittest.main()
