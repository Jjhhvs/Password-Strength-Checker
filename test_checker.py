"""
test_checker.py - Unit tests for the Password Strength Checker.

Run with:
    python -m unittest test_checker.py -v

Security note:
- Tests never print actual password values to stdout or log files.
"""

import unittest
from checker import evaluate_password, load_common_passwords


class TestPasswordStrengthChecker(unittest.TestCase):
    """Comprehensive tests for password analysis, entropy, classification, and errors."""

    @classmethod
    def setUpClass(cls):
        """Load the local common-password wordlist once for the test suite."""
        cls.common_passwords, cls.load_warning = load_common_passwords()

    def test_wordlist_loads_without_error(self):
        self.assertIsNone(self.load_warning)
        self.assertGreater(len(self.common_passwords), 20)

    def test_missing_wordlist_returns_warning(self):
        words, warning = load_common_passwords("non_existent_wordlist_12345.txt")
        self.assertEqual(words, set())
        self.assertIsNotNone(warning)

    def test_invalid_input_type_raises_error(self):
        with self.assertRaises(TypeError):
            evaluate_password(12345, self.common_passwords)

    def test_empty_password(self):
        result = evaluate_password("", self.common_passwords)
        self.assertEqual(result["length"], 0)
        self.assertFalse(result["has_min_length"])
        self.assertEqual(result["entropy"], 0.0)
        self.assertEqual(result["classification"], "Weak")

    def test_common_password_detected_case_insensitive(self):
        result = evaluate_password("Password123", self.common_passwords)
        self.assertTrue(result["is_common"])
        self.assertEqual(result["classification"], "Weak")
        self.assertTrue(
            any("common" in tip.lower() for tip in result["suggestions"])
        )

    def test_short_password_under_eight_chars_is_weak(self):
        result = evaluate_password("cat99", self.common_passwords)
        self.assertFalse(result["is_common"])
        self.assertFalse(result["has_min_length"])
        self.assertEqual(result["classification"], "Weak")

    def test_moderate_password(self):
        result = evaluate_password("Sunshine20", self.common_passwords)
        self.assertTrue(result["has_min_length"])
        self.assertTrue(result["has_upper"])
        self.assertTrue(result["has_lower"])
        self.assertTrue(result["has_digit"])
        self.assertFalse(result["has_special"])
        self.assertEqual(result["pool_size"], 62)
        self.assertEqual(result["classification"], "Moderate")

    def test_strong_password(self):
        result = evaluate_password("River!2026", self.common_passwords)
        self.assertFalse(result["is_common"])
        self.assertTrue(result["has_min_length"])
        self.assertEqual(result["variety_count"], 4)
        self.assertEqual(result["pool_size"], 94)
        self.assertGreaterEqual(result["entropy"], 60.0)
        self.assertEqual(result["classification"], "Strong")

    def test_exceptional_password(self):
        result = evaluate_password("K9$mP!7vQx2@Lz", self.common_passwords)
        self.assertFalse(result["is_common"])
        self.assertEqual(result["length"], 14)
        self.assertEqual(result["variety_count"], 4)
        self.assertGreaterEqual(result["entropy"], 80.0)
        self.assertEqual(result["classification"], "Exceptional")

    def test_privacy_result_never_contains_password(self):
        sample = "UniqueTest#9876"
        result = evaluate_password(sample, self.common_passwords)
        serialized = str(result)
        self.assertNotIn(sample, serialized)


if __name__ == "__main__":
    unittest.main()
