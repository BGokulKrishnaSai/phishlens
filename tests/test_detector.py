import unittest

from phish_loop.detector import TextDetector

PHISHING = [
    "URGENT: verify your account now at http://evil-login.example/verify",
    "Your password expires today. Confirm your account at http://bad.example/login",
    "Your bank account is suspended. Click http://phish.example/account immediately.",
    "Security alert: confirm your password at http://evil.example/reset right now.",
]
BENIGN = [
    "Hi team, lunch tomorrow at noon in the cafe.",
    "The planning meeting moved to Thursday morning.",
    "Your book order shipped and will arrive on Friday.",
    "Thanks for the notes from the design review.",
]


class TextDetectorTests(unittest.TestCase):
    def test_fit_separates_tiny_corpus_and_is_deterministic(self):
        texts = PHISHING + BENIGN
        labels = [1] * len(PHISHING) + [0] * len(BENIGN)

        first = TextDetector(threshold=0.5).fit(texts, labels, epochs=60, seed=3)
        second = TextDetector(threshold=0.5).fit(texts, labels, epochs=60, seed=3)

        for text in texts:
            score = first.score(text)
            self.assertGreaterEqual(score, 0.0)
            self.assertLessEqual(score, 1.0)
            self.assertEqual(score, second.score(text))

        for text in PHISHING:
            self.assertEqual(first.predict(text), 1, text)
        for text in BENIGN:
            self.assertEqual(first.predict(text), 0, text)

    def test_invalid_training_data_is_rejected(self):
        detector = TextDetector()
        with self.assertRaises(ValueError):
            detector.fit([], [])
        with self.assertRaises(ValueError):
            detector.fit(["one", "two"], [1, 1])
        with self.assertRaises(ValueError):
            detector.fit(["one"], [1, 0])

    def test_threshold_changes_prediction(self):
        # With zero weights, bias=2 gives a fixed score of sigmoid(2) ~= 0.88.
        detector = TextDetector(threshold=0.9)
        detector.bias = 2.0
        self.assertEqual(detector.predict("any text"), 0)
        detector.threshold = 0.5
        self.assertEqual(detector.predict("any text"), 1)


if __name__ == "__main__":
    unittest.main()
