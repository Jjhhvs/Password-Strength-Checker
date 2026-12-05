"""Unit tests for the Password Strength Checker."""

import contextlib
import io
import unittest

from password_checker.checker import (
    analyze_password,
    calculate_entropy,
    check_character_types,
    load_common_passwords,
)


class TestPasswordChecker(unittest.TestCase):
    """Test cases covering all password strength requirements."""

    @classmethod
    def setUpClass(cls):
        cls.common_passwords = load_common_passwords()

    def test_common_passwords_file_loaded(self):
        self.assertGreater(len(self.common_passwords), 50)
        self.assertIn("password", self.common_passwords)

    def test_empty_password(self):
        report = analyze_password("", self.common_passwords)
        self.assertEqual(report["length"], 0)
        self.assertEqual(report["entropy"], 0.0)
        self.assertEqual(report["rating"], "Weak")
        self.assertFalse(report["is_common"])

    def test_character_types_detection(self):
        result = check_character_types("Ab1!")
        self.assertTrue(result["has_lowercase"])
        self.assertTrue(result["has_uppercase"])
        self.assertTrue(result["has_digit"])
        self.assertTrue(result["has_special"])

        lower_only = check_character_types("onlylower")
        self.assertTrue(lower_only["has_lowercase"])
        self.assertFalse(lower_only["has_uppercase"])
        self.assertFalse(lower_only["has_digit"])
        self.assertFalse(lower_only["has_special"])

    def test_common_password_is_weak_even_if_mixed_case(self):
        report = analyze_password("Password123", self.common_passwords)
        self.assertTrue(report["is_common"])
        self.assertEqual(report["rating"], "Weak")

    def test_short_password_is_weak(self):
        report = analyze_password("Ab1!x", self.common_passwords)
        self.assertEqual(report["length"], 5)
        self.assertEqual(report["rating"], "Weak")

    def test_repeated_characters_are_weak(self):
        report = analyze_password("aaaaaaaaaaaaaaaa", self.common_passwords)
        self.assertEqual(report["rating"], "Weak")

    def test_moderate_password(self):
        report = analyze_password("Summer2026", self.common_passwords)
        self.assertEqual(report["length"], 10)
        self.assertFalse(report["is_common"])
        self.assertEqual(report["rating"], "Moderate")

    def test_strong_password(self):
        report = analyze_password("Summer2026!", self.common_passwords)
        self.assertEqual(report["length"], 11)
        self.assertEqual(report["rating"], "Strong")

    def test_exceptional_password(self):
        report = analyze_password("Cyber#2026!Guard", self.common_passwords)
        self.assertGreaterEqual(report["entropy"], 80.0)
        self.assertEqual(report["rating"], "Exceptional")

    def test_entropy_increases_with_length_and_pool(self):
        short_entropy = calculate_entropy("abcd")
        long_entropy = calculate_entropy("abcdefgh")
        mixed_entropy = calculate_entropy("Abcd1234!")
        self.assertLess(short_entropy, long_entropy)
        self.assertLess(long_entropy, mixed_entropy)

    def test_suggestions_given_for_weak_password(self):
        report = analyze_password("abc", self.common_passwords)
        self.assertGreaterEqual(len(report["suggestions"]), 4)

    def test_password_is_never_printed_or_returned(self):
        secret_sample = "UniqueTest#98765"
        captured_stdout = io.StringIO()
        with contextlib.redirect_stdout(captured_stdout):
            report = analyze_password(secret_sample, self.common_passwords)

        self.assertEqual(captured_stdout.getvalue(), "")
        self.assertNotIn(secret_sample, str(report))


if __name__ == "__main__":
    unittest.main()
